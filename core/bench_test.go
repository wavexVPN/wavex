package core

import (
	"crypto/rand"
	"net/netip"
	"testing"
	"time"
)

// Data plane: one full-size packet sealed by one side and opened by the other, per op.
func BenchmarkSealOpen(b *testing.B) {
	server, client, r := setup(b)
	now := time.Now()
	cs, ss := handshake(b, server, client, r, now)
	pkt := make([]byte, TunnelMTU)
	buf := make([]byte, 0, MaxPacket)
	b.SetBytes(int64(len(pkt)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, err := cs.AppendSeal(buf[:0], pkt, now) // how the server and client now use it: one buffer, no allocation
		if err != nil {
			b.Fatal(err)
		}
		if _, err := ss.OpenInPlace(out, now); err != nil {
			b.Fatal(err)
		}
	}
}

// A full handshake (client init + server response + client finish), X25519 and ML-KEM included.
func BenchmarkHandshake(b *testing.B) {
	server, client, _ := setup(b)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r := &Responder{Static: server, Auth: allowList{[32]byte(client.Public): netip.MustParseAddr("10.69.0.2")}}
		handshake(b, server, client, r, time.Now())
	}
}

// What the server spends on a junk handshake packet (the DoS cost per packet).
func BenchmarkRejectJunkInit(b *testing.B) {
	server, client, r := setup(b)
	init, _, _ := NewInit(client, server.Public, 1, time.Now())
	junk := make([]byte, len(init))
	copy(junk, init[:8])
	_, _ = rand.Read(junk[8:])
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, ok := r.Admit(junk, []byte{1, 2, 3, 4, 5, 6}, false, time.Now()); ok { // the server's gate in front of Respond
			b.Fatal("junk accepted")
		}
	}
}
