package core

import (
	"encoding/binary"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"
)

// maxCounter stops well before the 64-bit nonce wraps; a rekey happens long before in practice.
const maxCounter = 1 << 60

// Session is one direction-pair of transport keys after a handshake. Safe for concurrent use.
type Session struct {
	Local, Remote uint32 // our index (peers address us with it) and theirs
	Created       time.Time
	rekeyAt       time.Time // Created + RekeyAfter, minus up to RekeyJitter

	send, recv noise.Cipher

	counter atomic.Uint64 // next nonce: one atomic add per packet, no lock on the send path

	mu       sync.Mutex
	window   replayWindow
	lastRecv time.Time
}

func newSession(local, remote uint32, send, recv *noise.CipherState, now time.Time) *Session {
	// Jitter spreads rekeys out: devices that connected together (say, after a node restart) don't all rekey
	// in the same second every 2 minutes.
	jitter := time.Duration(rand.Int64N(int64(RekeyJitter)))
	return &Session{Local: local, Remote: remote, Created: now, rekeyAt: now.Add(RekeyAfter - jitter), send: send.Cipher(), recv: recv.Cipher(), lastRecv: now}
}

// Expired: past RejectAfter, the session must not be used in either direction.
func (s *Session) Expired(now time.Time) bool { return now.Sub(s.Created) > RejectAfter }

// NeedsRekey: the initiator should start a new handshake.
func (s *Session) NeedsRekey(now time.Time) bool { return now.After(s.rekeyAt) }

// Seal encrypts one IP packet (or nil for a keepalive) into a new data datagram.
func (s *Session) Seal(packet []byte, now time.Time) ([]byte, error) {
	return s.AppendSeal(make([]byte, 0, headerData+len(packet)+16), packet, now)
}

// AppendSeal is Seal writing into dst (reuse one buffer per goroutine: no allocation per packet).
// dst must not overlap packet.
func (s *Session) AppendSeal(dst, packet []byte, now time.Time) ([]byte, error) {
	if s.Expired(now) {
		return nil, ErrExpired
	}
	n := s.counter.Add(1) - 1 // every caller gets its own nonce, even on many cores at once
	if n >= maxCounter {
		return nil, ErrNonceExhaust
	}

	base := len(dst)
	out := append(dst, make([]byte, headerData)...)
	putHeader(out[base:], TypeData, s.Remote)
	binary.LittleEndian.PutUint64(out[base+8:base+16], n)
	return s.send.Encrypt(out, n, out[base:base+headerData], packet), nil
}

// Open authenticates and decrypts a data datagram addressed to this session. An empty result is a keepalive.
// pkt is left as it was.
func (s *Session) Open(pkt []byte, now time.Time) ([]byte, error) {
	return s.open(nil, pkt, now)
}

// OpenInPlace is Open decrypting into pkt itself (no allocation); pkt is overwritten either way.
func (s *Session) OpenInPlace(pkt []byte, now time.Time) ([]byte, error) {
	if len(pkt) < headerData {
		return nil, ErrShort
	}
	return s.open(pkt[headerData:headerData], pkt, now)
}

func (s *Session) open(dst, pkt []byte, now time.Time) ([]byte, error) {
	if len(pkt) < headerData+16 {
		return nil, ErrShort
	}
	if PacketType(pkt) != TypeData {
		return nil, ErrType
	}
	if s.Expired(now) {
		return nil, ErrExpired
	}
	n := binary.LittleEndian.Uint64(pkt[8:16])
	if n >= maxCounter {
		return nil, ErrReplay
	}
	plain, err := s.recv.Decrypt(dst, n, pkt[:headerData], pkt[headerData:])
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.window.check(n) { // after authentication, so forgeries can't move the window
		return nil, ErrReplay
	}
	s.lastRecv = now
	return plain, nil
}

// LastReceive is when the peer last sent us something valid (for "live session" counts).
func (s *Session) LastReceive() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastRecv
}

// ReceiverIndex reads the index a datagram is addressed to (data and response packets).
func ReceiverIndex(pkt []byte) (uint32, bool) {
	switch PacketType(pkt) {
	case TypeData:
		if len(pkt) >= headerData {
			return binary.LittleEndian.Uint32(pkt[4:8]), true
		}
	case TypeResponse:
		if len(pkt) >= headerResp {
			return binary.LittleEndian.Uint32(pkt[8:12]), true
		}
	}
	return 0, false
}
