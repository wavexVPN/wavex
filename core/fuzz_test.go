package core

import (
	"testing"
	"time"
)

// Fuzz tests: every byte the server reads comes from the internet, so no input may panic (a panic drops every
// user on the node). Run one for longer with: go test -run=^$ -fuzz=FuzzServerHandshake -fuzztime=1m

// FuzzServerHandshake feeds arbitrary message-1 bodies to the server. mac1 is recomputed over the fuzzed body so
// the input gets past the cheap check and reaches the Noise and ML-KEM parsing behind it.
func FuzzServerHandshake(f *testing.F) {
	server, client, r := setup(f)
	now := time.Now()
	init, _, err := NewInit(client, server.Public, 7, now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(init[:len(init)-macsSize])
	f.Add([]byte{TypeInit, 0, 0, 0})
	f.Fuzz(func(t *testing.T, body []byte) {
		pkt := appendMACs(append([]byte(nil), body...), server.Public, nil)
		_, _ = r.Admit(pkt, []byte{203, 0, 113, 9}, true, now)
		_, _ = r.Admit(body, []byte{203, 0, 113, 9}, false, now) // raw bytes as they arrive, mac1 and all
		_, _ = r.Respond(pkt, 42, now)
		_, _ = r.Respond(body, 42, now)
		ReceiverIndex(body)
		PacketType(body)
	})
}

// FuzzDataPacket feeds arbitrary data packets to an established session, in both decrypt paths.
func FuzzDataPacket(f *testing.F) {
	server, client, r := setup(f)
	now := time.Now()
	cs, ss := handshake(f, server, client, r, now)
	good, err := cs.Seal([]byte("hello"), now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add([]byte{TypeData})
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_, _ = ss.Open(pkt, now)
		_, _ = ss.OpenInPlace(append([]byte(nil), pkt...), now)
	})
}

// FuzzClientResponse feeds arbitrary responses and cookie replies to a client waiting on its handshake
// (an attacker on the path controls these).
func FuzzClientResponse(f *testing.F) {
	server, client, r := setup(f)
	now := time.Now()
	init, ch, err := NewInit(client, server.Public, 7, now)
	if err != nil {
		f.Fatal(err)
	}
	res, err := r.Respond(init, 42, now)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(res.Response[:len(res.Response)-macsSize])
	f.Add([]byte{TypeCookie, 0, 0, 0})
	f.Fuzz(func(t *testing.T, body []byte) {
		_, _, _ = ch.Finish(appendMACs(append([]byte(nil), body...), client.Public, nil), now)
		_, _, _ = ch.Finish(body, now)
		_, _ = ch.ReadCookie(body)
	})
}

// Fragments arrive from anyone, before any authentication: no input may panic or grow the table without bound.
func FuzzReassembler(f *testing.F) {
	server, client, _ := setup(f)
	frags, _, err := NewInitSmall(client, server.Public, 7, time.Now(), nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(frags[0], frags[1])
	f.Add([]byte{TypeFragment, Version, 0, 0, 1, 0, 0, 0, 0, 2}, []byte{TypeFragment, Version, 0, 0, 1, 0, 0, 0, 1, 2, 7})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		var r Reassembler
		now := time.Now()
		r.Add("src", a, now)
		if msg, ok := r.Add("src", b, now); ok && len(msg) > maxReassembled {
			t.Fatalf("reassembled %d bytes", len(msg))
		}
	})
}
