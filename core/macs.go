package core

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

// Handshake MACs and cookies: WireGuard's denial-of-service defence (whitepaper §5.4.4 / §5.4.7), same scheme.
//
//	mac1 = MAC(HASH("mac1----" ‖ receiver's public key), message)   — checked before any public-key work:
//	       junk, scanners and anyone who doesn't know the server's key get silence for ~1 µs instead of an X25519.
//	mac2 = MAC(cookie, message ‖ mac1)                               — only demanded while the server is under load.
//	cookie = MAC(secret rotated every 2 min, source IP ‖ port): a client gets one in an encrypted cookie reply and
//	       proves with it that it really receives at its source address, so spoofed floods stop at the cookie.
//
// Both MACs are 16-byte keyed BLAKE2s, appended to init and response messages.
const (
	macSize  = 16
	macsSize = 2 * macSize

	// CookieLifetime is how long a client may use a cookie, and how often the server's cookie secret changes.
	CookieLifetime = 2 * time.Minute

	cookieNonce     = 24
	cookieReplySize = 8 + cookieNonce + macSize + 16 // header, nonce, sealed cookie + tag
)

func labelKey(label string, pub []byte) [32]byte {
	return blake2s.Sum256(append([]byte(label), pub...))
}

func mac(key, msg []byte) [macSize]byte {
	h, _ := blake2s.New128(key) // keys here are 16 or 32 bytes: never an error
	h.Write(msg)
	var out [macSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

// appendMACs adds mac1 (keyed by the receiver's public key) and mac2 (keyed by cookie; zeros without one).
func appendMACs(msg, receiverPub, cookie []byte) []byte {
	k := labelKey("mac1----", receiverPub)
	m1 := mac(k[:], msg)
	msg = append(msg, m1[:]...)
	if len(cookie) == 0 {
		return append(msg, make([]byte, macSize)...)
	}
	m2 := mac(cookie, msg)
	return append(msg, m2[:]...)
}

func validMAC1(pkt, ownPub []byte) bool {
	if len(pkt) < macsSize {
		return false
	}
	k := labelKey("mac1----", ownPub)
	m := mac(k[:], pkt[:len(pkt)-macsSize])
	return subtle.ConstantTimeCompare(m[:], pkt[len(pkt)-macsSize:len(pkt)-macSize]) == 1
}

func validMAC2(pkt, cookie []byte) bool {
	m := mac(cookie, pkt[:len(pkt)-macSize])
	return subtle.ConstantTimeCompare(m[:], pkt[len(pkt)-macSize:]) == 1
}

// cookieFor is the cookie a source address must present while the server is under load.
func (r *Responder) cookieFor(src []byte, now time.Time) [macSize]byte {
	r.mu.Lock()
	if now.Sub(r.secretAt) > CookieLifetime || r.secretAt.IsZero() {
		_, _ = rand.Read(r.secret[:])
		r.secretAt = now
	}
	secret := r.secret
	r.mu.Unlock()
	return mac(secret[:], src)
}

// Admit is the cheap gate in front of Respond. It answers in three ways:
//   - ok=false, reply=nil: drop silently (no valid mac1: junk, a scanner, or the wrong server key);
//   - ok=false, reply=cookie: under load and no valid mac2 — send the reply, do no public-key work;
//   - ok=true: go on to Respond.
//
// src identifies where the packet came from (IP and port bytes).
func (r *Responder) Admit(pkt, src []byte, underLoad bool, now time.Time) (reply []byte, ok bool) {
	if len(pkt) < headerInit+macsSize || PacketType(pkt) != TypeInit || !validMAC1(pkt, r.Static.Public) {
		return nil, false
	}
	if !underLoad {
		return nil, true
	}
	cookie := r.cookieFor(src, now)
	if validMAC2(pkt, cookie[:]) {
		return nil, true
	}
	key := labelKey("cookie--", r.Static.Public)
	aead, _ := chacha20poly1305.NewX(key[:])
	out := make([]byte, 8+cookieNonce, cookieReplySize)
	putHeader(out, TypeCookie, binary.LittleEndian.Uint32(pkt[4:8])) // addressed to the client's sender index
	_, _ = rand.Read(out[8 : 8+cookieNonce])
	mac1 := pkt[len(pkt)-macsSize : len(pkt)-macSize] // binds the reply to the init that asked for it
	return aead.Seal(out, out[8:8+cookieNonce], cookie[:], mac1), false
}

// ReadCookie opens a cookie reply to this handshake. Retry with NewInitWithCookie(…, cookie) for CookieLifetime.
func (c *ClientHandshake) ReadCookie(pkt []byte) ([]byte, error) {
	if len(pkt) != cookieReplySize || PacketType(pkt) != TypeCookie {
		return nil, ErrShort
	}
	if binary.LittleEndian.Uint32(pkt[4:8]) != c.index {
		return nil, ErrNoSession
	}
	key := labelKey("cookie--", c.serverPub)
	aead, _ := chacha20poly1305.NewX(key[:])
	return aead.Open(nil, pkt[8:8+cookieNonce], pkt[8+cookieNonce:], c.mac1[:])
}
