package core

import (
	"bytes"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"

	"github.com/flynn/noise"
)

var suite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

// KeyPair is a static X25519 identity (server node or client device).
type KeyPair = noise.DHKey

// GenerateKeyPair makes a new static identity.
func GenerateKeyPair() (KeyPair, error) { return noise.DH25519.GenerateKeypair(rand.Reader) }

// pskFrom turns the ML-KEM shared secret into the Noise PSK. The salt binds the encapsulation key and the
// ciphertext too (as hybrid KEM combiners such as X-Wing do), so the PSK belongs to exactly this exchange.
func pskFrom(sharedSecret, encapsulationKey, ciphertext []byte) ([]byte, error) {
	h := sha256.New()
	h.Write(encapsulationKey)
	h.Write(ciphertext)
	return hkdf.Key(sha256.New, sharedSecret, h.Sum(nil), "wavex v1 mlkem psk", 32)
}

// MaxClockAhead: a handshake timestamp further ahead of the server's clock is refused. Otherwise a device whose
// clock was once wrong would leave a future timestamp behind, and every later handshake would look stale.
const MaxClockAhead = 3 * time.Minute

func newHandshake(initiator bool, static KeyPair, peer []byte) (*noise.HandshakeState, error) {
	return noise.NewHandshakeState(noise.Config{
		CipherSuite:           suite,
		Pattern:               noise.HandshakeIK,
		Initiator:             initiator,
		Prologue:              []byte(prologue),
		StaticKeypair:         static,
		PeerStatic:            peer,
		PresharedKeyPlacement: 2, // IKpsk2: the PSK (from ML-KEM) is set just before message 2
	})
}

// ClientHandshake is the initiator's state between sending init and reading the response.
type ClientHandshake struct {
	// Set by Finish: the resolvers the node told this device to use (inside the tunnel, so DNS never leaks), and
	// the device's IPv6 tunnel address if the node gave one.
	DNS       []netip.Addr
	TunnelIP6 netip.Addr

	hs        *noise.HandshakeState
	dk        *mlkem.DecapsulationKey768
	ek        []byte // dk's encapsulation key, as sent
	index     uint32
	serverPub []byte
	clientPub []byte
	mac1      [macSize]byte // of the init: binds a cookie reply to it
}

// NewInit builds the init packet for a server (identified by its static public key).
func NewInit(client KeyPair, serverPub []byte, localIndex uint32, now time.Time) ([]byte, *ClientHandshake, error) {
	return NewInitWithCookie(client, serverPub, localIndex, now, nil)
}

// NewInitWithCookie is NewInit carrying mac2 from a cookie the server sent (needed while it's under load).
func NewInitWithCookie(client KeyPair, serverPub []byte, localIndex uint32, now time.Time, cookie []byte) ([]byte, *ClientHandshake, error) {
	return newInit(client, serverPub, localIndex, now, cookie, nil)
}

// NewInitSmall is NewInitWithCookie for networks that drop large datagrams: the init comes back as fragments
// (send them all), and the node is asked to fragment its response too.
func NewInitSmall(client KeyPair, serverPub []byte, localIndex uint32, now time.Time, cookie []byte) ([][]byte, *ClientHandshake, error) {
	return NewInitWith(client, serverPub, localIndex, now, InitConfig{Cookie: cookie, Small: true})
}

// InitConfig is what a device may add to its init.
type InitConfig struct {
	Cookie     []byte // mac2, from the node's cookie reply while it is under load
	Small      bool   // send the init in fragments and ask for the response in fragments
	DeviceInfo string // what the device is, for the operator, e.g. "Windows 11 · WAVEX Connect 0.1.0"
}

// NewInitWith builds an init with the options in cfg. It returns one packet, or the fragments to send if cfg.Small.
func NewInitWith(client KeyPair, serverPub []byte, localIndex uint32, now time.Time, cfg InitConfig) ([][]byte, *ClientHandshake, error) {
	var opts []byte
	if cfg.Small {
		opts = appendOption(opts, OptSmallReplies, nil)
	}
	if info := cleanDeviceInfo(cfg.DeviceInfo); info != "" {
		opts = appendOption(opts, OptDeviceInfo, []byte(info))
	}
	init, ch, err := newInit(client, serverPub, localIndex, now, cfg.Cookie, opts)
	if err != nil {
		return nil, nil, err
	}
	if cfg.Small {
		return Fragment(init), ch, nil
	}
	return [][]byte{init}, ch, nil
}

func newInit(client KeyPair, serverPub []byte, localIndex uint32, now time.Time, cookie, options []byte) ([]byte, *ClientHandshake, error) {
	if len(serverPub) != 32 {
		return nil, nil, ErrKeyLength
	}
	hs, err := newHandshake(true, client, serverPub)
	if err != nil {
		return nil, nil, err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	ts := timestamp(now)
	ek := dk.EncapsulationKey().Bytes()
	payload := append(append(ts[:], ek...), options...)
	out := make([]byte, headerInit, headerInit+2048)
	putHeader(out, TypeInit, localIndex)
	out, _, _, err = hs.WriteMessage(out, payload)
	if err != nil {
		return nil, nil, err
	}
	out = appendMACs(out, serverPub, cookie)
	ch := &ClientHandshake{hs: hs, dk: dk, ek: ek, index: localIndex, serverPub: serverPub, clientPub: client.Public}
	copy(ch.mac1[:], out[len(out)-macsSize:len(out)-macSize])
	return out, ch, nil
}

// Finish reads the server's response and returns the established session and the tunnel address.
func (c *ClientHandshake) Finish(pkt []byte, now time.Time) (*Session, netip.Addr, error) {
	if len(pkt) < headerResp+mlkem.CiphertextSize768+macsSize {
		return nil, netip.Addr{}, ErrShort
	}
	if PacketType(pkt) != TypeResponse {
		return nil, netip.Addr{}, ErrType
	}
	if !validMAC1(pkt, c.clientPub) { // cheap: junk never reaches ML-KEM or X25519
		return nil, netip.Addr{}, ErrMAC
	}
	remote := binary.LittleEndian.Uint32(pkt[4:8])
	if binary.LittleEndian.Uint32(pkt[8:12]) != c.index {
		return nil, netip.Addr{}, ErrNoSession
	}
	ct := pkt[headerResp : headerResp+mlkem.CiphertextSize768]
	shared, err := c.dk.Decapsulate(ct)
	if err != nil {
		return nil, netip.Addr{}, ErrDecapsulate
	}
	psk, err := pskFrom(shared, c.ek, ct)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if err := c.hs.SetPresharedKey(psk); err != nil {
		return nil, netip.Addr{}, err
	}
	payload, send, recv, err := c.hs.ReadMessage(nil, pkt[headerResp+mlkem.CiphertextSize768:len(pkt)-macsSize])
	if err != nil {
		return nil, netip.Addr{}, err
	}
	var ip netip.Addr
	c.DNS, c.TunnelIP6 = c.DNS[:0], netip.Addr{}
	err = parseOptions(payload, func(typ byte, v []byte) error {
		switch {
		case typ == OptTunnelIPv4 && len(v) == 4 && !ip.IsValid():
			ip = netip.AddrFrom4([4]byte(v))
		case typ == OptTunnelIPv6 && len(v) == 16 && !c.TunnelIP6.IsValid():
			c.TunnelIP6 = netip.AddrFrom16([16]byte(v))
		case typ == OptDNS && (len(v) == 4 || len(v) == 16) && len(c.DNS) < MaxDNS:
			a, _ := netip.AddrFromSlice(v)
			c.DNS = append(c.DNS, a)
		}
		return nil // unknown options are skipped
	})
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if !ip.IsValid() {
		return nil, netip.Addr{}, ErrBadTunnelIP
	}
	return newSession(c.index, remote, send, recv, now), ip, nil
}

// Authorizer decides whether a client static key may connect, and which tunnel IP it gets.
type Authorizer interface {
	Authorize(clientPub [32]byte) (tunnelIP netip.Addr, ok bool)
}

// Responder handles init packets on the server. It remembers each client's newest handshake timestamp,
// so a captured init can't be replayed to reset a session.
type Responder struct {
	Static KeyPair
	Auth   Authorizer
	// DNS servers sent to every device in the response (IPv4 or IPv6, at most MaxDNS; more are ignored).
	DNS []netip.Addr
	// IPv6: the tunnel's IPv6 /64, if the node offers IPv6. Each device gets TunnelIPv6(IPv6, its IPv4 address).
	IPv6 netip.Prefix

	mu       sync.Mutex // the server reads on several cores
	last     map[[32]byte][12]byte
	secret   [32]byte // cookie secret, rotated every CookieLifetime
	secretAt time.Time
}

// Timestamps returns the newest handshake timestamp seen from each device, to be saved across a restart: without
// them, a handshake recorded before the restart could be replayed once after it.
func (r *Responder) Timestamps() map[[32]byte][12]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[[32]byte][12]byte, len(r.last))
	for k, v := range r.last {
		out[k] = v
	}
	return out
}

// RestoreTimestamps loads timestamps saved by Timestamps, keeping any newer one already seen.
func (r *Responder) RestoreTimestamps(m map[[32]byte][12]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		r.last = map[[32]byte][12]byte{}
	}
	for k, v := range m {
		if cur, ok := r.last[k]; !ok || bytes.Compare(v[:], cur[:]) > 0 {
			r.last[k] = v
		}
	}
}

// HandshakeResult is a new server-side session plus who it belongs to.
type HandshakeResult struct {
	Session  *Session
	Client   [32]byte
	TunnelIP netip.Addr
	Response []byte
	// SmallReplies: the device asked for the response in fragments (send Fragment(Response)).
	SmallReplies bool
	// DeviceInfo: what the device says it is (OS, client and version), for the operator's eyes; it is not
	// authenticated beyond being sent by the device's own key, so never base a decision on it.
	DeviceInfo string
}

// Respond validates an init packet and builds the response. localIndex names the new session.
func (r *Responder) Respond(pkt []byte, localIndex uint32, now time.Time) (*HandshakeResult, error) {
	if len(pkt) < headerInit+32+macsSize {
		return nil, ErrShort
	}
	if PacketType(pkt) != TypeInit {
		return nil, ErrType
	}
	if !validMAC1(pkt, r.Static.Public) { // also checked by Admit; never skip it
		return nil, ErrMAC
	}
	remote := binary.LittleEndian.Uint32(pkt[4:8])
	hs, err := newHandshake(false, r.Static, nil)
	if err != nil {
		return nil, err
	}
	payload, _, _, err := hs.ReadMessage(nil, pkt[headerInit:len(pkt)-macsSize])
	if err != nil {
		return nil, err // not for us, corrupt, or wrong server key
	}
	var client [32]byte
	copy(client[:], hs.PeerStatic())
	ip, ok := r.Auth.Authorize(client)
	if !ok {
		return nil, ErrUnknownPeer
	}
	if len(payload) < 12+mlkem.EncapsulationKeySize768 {
		return nil, ErrShort
	}
	ekBytes := payload[12 : 12+mlkem.EncapsulationKeySize768]
	small, info := false, ""
	if err := parseOptions(payload[12+mlkem.EncapsulationKeySize768:], func(typ byte, v []byte) error {
		switch typ {
		case OptSmallReplies:
			small = true
		case OptDeviceInfo:
			info = cleanDeviceInfo(string(v))
		}
		return nil
	}); err != nil {
		return nil, err
	}
	var ts [12]byte
	copy(ts[:], payload[:12])
	if ahead := timestamp(now.Add(MaxClockAhead)); bytes.Compare(ts[:], ahead[:]) > 0 {
		return nil, ErrClockAhead
	}
	r.mu.Lock()
	prev, seen := r.last[client]
	r.mu.Unlock()
	if seen && bytes.Compare(ts[:], prev[:]) <= 0 {
		return nil, ErrStaleInit
	}
	ek, err := mlkem.NewEncapsulationKey768(ekBytes)
	if err != nil {
		return nil, err
	}
	shared, ct := ek.Encapsulate()
	psk, err := pskFrom(shared, ekBytes, ct)
	if err != nil {
		return nil, err
	}
	if err := hs.SetPresharedKey(psk); err != nil {
		return nil, err
	}
	out := make([]byte, headerResp, headerResp+len(ct)+128)
	putHeader(out, TypeResponse, localIndex)
	binary.LittleEndian.PutUint32(out[8:12], remote)
	out = append(out, ct...)
	ip4 := ip.As4()
	assign := appendOption(make([]byte, 0, 24+18*MaxDNS), OptTunnelIPv4, ip4[:])
	if r.IPv6.IsValid() {
		ip6 := TunnelIPv6(r.IPv6, ip).As16()
		assign = appendOption(assign, OptTunnelIPv6, ip6[:])
	}
	for i, d := range r.DNS {
		if i == MaxDNS {
			break
		}
		assign = appendOption(assign, OptDNS, d.Unmap().AsSlice())
	}
	out, recv, send, err := hs.WriteMessage(out, assign) // responder: first CipherState decrypts what the client sends
	if err != nil {
		return nil, err
	}
	out = appendMACs(out, client[:], nil)
	r.mu.Lock()
	if r.last == nil {
		r.last = map[[32]byte][12]byte{}
	}
	if prev, seen := r.last[client]; seen && bytes.Compare(ts[:], prev[:]) <= 0 {
		r.mu.Unlock()
		return nil, ErrStaleInit // a parallel copy of the same init won the race
	}
	r.last[client] = ts // only after everything checked out
	r.mu.Unlock()
	return &HandshakeResult{Session: newSession(localIndex, remote, send, recv, now), Client: client, TunnelIP: ip, Response: out, SmallReplies: small, DeviceInfo: info}, nil
}
