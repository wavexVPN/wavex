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

func pskFrom(sharedSecret []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, sharedSecret, nil, "wavex v1 mlkem psk", 32)
}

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
	// DNS is set by Finish: the resolvers the node told this device to use (inside the tunnel), so DNS never leaks.
	DNS []netip.Addr

	hs        *noise.HandshakeState
	dk        *mlkem.DecapsulationKey768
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
	payload := append(ts[:], dk.EncapsulationKey().Bytes()...)
	out := make([]byte, headerInit, headerInit+2048)
	putHeader(out, TypeInit, localIndex)
	out, _, _, err = hs.WriteMessage(out, payload)
	if err != nil {
		return nil, nil, err
	}
	out = appendMACs(out, serverPub, cookie)
	ch := &ClientHandshake{hs: hs, dk: dk, index: localIndex, serverPub: serverPub, clientPub: client.Public}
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
	psk, err := pskFrom(shared)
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
	// tunnel IPv4 (4), then 0–MaxDNS DNS servers (4 each)
	if len(payload) < 4 || (len(payload)-4)%4 != 0 || len(payload) > 4+4*MaxDNS {
		return nil, netip.Addr{}, ErrBadTunnelIP
	}
	ip := netip.AddrFrom4([4]byte(payload[:4]))
	c.DNS = c.DNS[:0]
	for i := 4; i < len(payload); i += 4 {
		c.DNS = append(c.DNS, netip.AddrFrom4([4]byte(payload[i:i+4])))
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
	// DNS servers sent to every device in the response (IPv4, at most MaxDNS; more are ignored).
	DNS []netip.Addr

	mu       sync.Mutex // the server reads on several cores
	last     map[[32]byte][12]byte
	secret   [32]byte // cookie secret, rotated every CookieLifetime
	secretAt time.Time
}

// HandshakeResult is a new server-side session plus who it belongs to.
type HandshakeResult struct {
	Session  *Session
	Client   [32]byte
	TunnelIP netip.Addr
	Response []byte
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
	if len(payload) != 12+mlkem.EncapsulationKeySize768 {
		return nil, ErrShort
	}
	var ts [12]byte
	copy(ts[:], payload[:12])
	r.mu.Lock()
	prev, seen := r.last[client]
	r.mu.Unlock()
	if seen && bytes.Compare(ts[:], prev[:]) <= 0 {
		return nil, ErrStaleInit
	}
	ek, err := mlkem.NewEncapsulationKey768(payload[12:])
	if err != nil {
		return nil, err
	}
	shared, ct := ek.Encapsulate()
	psk, err := pskFrom(shared)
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
	assign := append(make([]byte, 0, 4+4*MaxDNS), ip4[:]...)
	for i, d := range r.DNS {
		if i == MaxDNS {
			break
		}
		if d.Is4() {
			d4 := d.As4()
			assign = append(assign, d4[:]...)
		}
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
	return &HandshakeResult{Session: newSession(localIndex, remote, send, recv, now), Client: client, TunnelIP: ip, Response: out}, nil
}
