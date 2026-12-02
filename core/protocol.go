// Package core is WAVEX Core, the protocol engine of WAVEX, a source-available VPN protocol. Open Networking. Private by Design.
//
// v1 wire protocol (UDP):
//
//	Handshake: Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, hybrid with ML-KEM-768 (FIPS 203).
//	Every message starts [type][version=1][0 0]: a receiver drops any other version or non-zero reserved bytes, so
//	a future version is rejected cleanly instead of misread.
//	  init     client → server   [type=1][1 0 0][sender u32] noise(e, es, s, ss){ timestamp(12) | mlkem encapsulation key(1184) | options } mac1 mac2
//	  response server → client   [type=2][1 0 0][sender u32][receiver u32] mlkem ciphertext(1088) noise(e, ee, se, psk){ options } mac1 mac2
//	  options: type(1) len(1) value: tunnel IPv4, tunnel IPv6, DNS servers (options.go); unknown types are skipped
//	  cookie   server → client   [type=4][1 0 0][receiver u32] nonce(24) xchacha20poly1305(cookie(16)), AD = the init's mac1
//	  mac1/mac2/cookies are WireGuard's DoS defence (see macs.go). The server switches to new keys only after the
//	  client's first data packet under them (key confirmation); the client sends a keepalive right after a handshake.
//	  The Noise PSK is HKDF(ML-KEM shared secret, salt = SHA-256(encapsulation key | ciphertext)): session keys
//	  need both X25519 and ML-KEM to be broken, and the PSK belongs to exactly this KEM exchange.
//	  The client's ML-KEM key travels encrypted (msg 1); the ciphertext is public by design.
//	Data:      [type=3][1 0 0][receiver u32][counter u64] ChaCha20-Poly1305(IP packet), header as AD.
//	           Out-of-order delivery is fine; a sliding window rejects replays. Empty payload = keepalive.
//
// Nothing here is bespoke cryptography: Noise (flynn/noise), ChaCha20-Poly1305, BLAKE2s, X25519 and the
// Go standard library's ML-KEM. The composition still needs an independent review before production.
package core

import (
	"encoding/binary"
	"errors"
	"time"
)

const (
	TypeInit     byte = 1
	TypeResponse byte = 2
	TypeData     byte = 3
	TypeCookie   byte = 4

	// Version is the wire version in every message's second byte. A new version may change anything after the
	// first four bytes; nodes can serve several versions side by side by dispatching on this byte.
	Version byte = 1

	headerInit = 8  // type + version + 2 reserved + sender index
	headerResp = 12 // + receiver index
	headerData = 16 // type + version + 2 + receiver index + counter

	// RekeyAfter is when the client starts a fresh handshake; RejectAfter is when a session is dead.
	RekeyAfter  = 2 * time.Minute
	RejectAfter = 3 * time.Minute
	// RekeyJitter: each session rekeys up to this much before RekeyAfter, at random.
	RekeyJitter = 20 * time.Second
	// KeepaliveEvery keeps NAT mappings open when the tunnel is idle.
	KeepaliveEvery = 25 * time.Second

	// MaxPacket bounds one UDP datagram (tunnel MTU + overhead fits easily).
	MaxPacket = 4096
	// MaxDNS is how many DNS servers a response can carry.
	MaxDNS = 4

	// TunnelMTU is WireGuard's: 1500 − IPv6 (40) − UDP (8) − WAVEX header (16) − AEAD tag (16).
	TunnelMTU = 1420

	prologue = "WAVEX v1"
)

// Goodbye is the payload of the data packet a device sends when it disconnects, so the gateway frees its session
// at once instead of when it expires. It is authenticated like any data; gateways before v0.3 drop it (it isn't an
// IP packet), so it's safe to send to every gateway.
var Goodbye = []byte{0xFF}

// IsGoodbye: this decrypted payload is a device's goodbye.
func IsGoodbye(plain []byte) bool { return len(plain) == 1 && plain[0] == 0xFF }

var (
	ErrShort        = errors.New("wavex: packet too short")
	ErrType         = errors.New("wavex: unexpected packet type")
	ErrUnknownPeer  = errors.New("wavex: peer is not authorized")
	ErrReplay       = errors.New("wavex: replayed or stale packet")
	ErrExpired      = errors.New("wavex: session expired")
	ErrStaleInit    = errors.New("wavex: handshake timestamp is not newer than the last one")
	ErrDecapsulate  = errors.New("wavex: ML-KEM decapsulation failed")
	ErrNoSession    = errors.New("wavex: no session for this index")
	ErrKeyLength    = errors.New("wavex: keys must be 32 bytes")
	ErrBadTunnelIP  = errors.New("wavex: invalid tunnel address in response")
	ErrNonceExhaust = errors.New("wavex: nonce space exhausted, rekey required")
	ErrMAC          = errors.New("wavex: handshake MAC is wrong")
	ErrClockAhead   = errors.New("wavex: the device's clock is ahead of the server's by more than MaxClockAhead")
)

// PacketType reports a datagram's message type, or 0 when it isn't a WAVEX v1 message (too short, another
// version, or reserved bytes set). Every parser goes through it.
func PacketType(b []byte) byte {
	if len(b) < 4 || b[1] != Version || b[2] != 0 || b[3] != 0 {
		return 0
	}
	return b[0]
}

func putHeader(b []byte, typ byte, idx uint32) {
	b[0], b[1], b[2], b[3] = typ, Version, 0, 0
	binary.LittleEndian.PutUint32(b[4:8], idx)
}

// timestamp is TAI64N-like: 8 bytes seconds + 4 bytes nanoseconds, big-endian so byte order == time order.
func timestamp(t time.Time) [12]byte {
	var ts [12]byte
	binary.BigEndian.PutUint64(ts[:8], uint64(t.Unix())+(1<<62))
	binary.BigEndian.PutUint32(ts[8:], uint32(t.Nanosecond()))
	return ts
}
