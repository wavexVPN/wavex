package core

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type allowList map[[32]byte]netip.Addr

func (a allowList) Authorize(k [32]byte) (netip.Addr, bool) { ip, ok := a[k]; return ip, ok }

func setup(t testing.TB) (server, client KeyPair, r *Responder) {
	t.Helper()
	var err error
	if server, err = GenerateKeyPair(); err != nil {
		t.Fatal(err)
	}
	if client, err = GenerateKeyPair(); err != nil {
		t.Fatal(err)
	}
	return server, client, &Responder{Static: server, Auth: allowList{[32]byte(client.Public): netip.MustParseAddr("10.69.0.2")}}
}

func handshake(t testing.TB, server, client KeyPair, r *Responder, now time.Time) (*Session, *Session) {
	t.Helper()
	init, ch, err := NewInit(client, server.Public, 7, now)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Respond(init, 42, now)
	if err != nil {
		t.Fatalf("respond: %v", err)
	}
	cs, ip, err := ch.Finish(res.Response, now)
	if err != nil {
		t.Fatalf("finish: %v", err)
	}
	if ip != netip.MustParseAddr("10.69.0.2") || res.TunnelIP != ip {
		t.Fatalf("tunnel ip %v / %v", ip, res.TunnelIP)
	}
	if !bytes.Equal(res.Client[:], client.Public) {
		t.Fatal("server saw the wrong client key")
	}
	return cs, res.Session
}

func TestHandshakeAndData(t *testing.T) {
	server, client, r := setup(t)
	now := time.Now()
	cs, ss := handshake(t, server, client, r, now)

	for i, msg := range [][]byte{[]byte("ping from client"), nil, bytes.Repeat([]byte{0xab}, TunnelMTU)} {
		pkt, err := cs.Seal(msg, now)
		if err != nil {
			t.Fatal(err)
		}
		if idx, _ := ReceiverIndex(pkt); idx != ss.Local {
			t.Fatalf("data addressed to %d, server session is %d", idx, ss.Local)
		}
		got, err := ss.Open(pkt, now)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("msg %d: %v %q", i, err, got)
		}
	}
	back, _ := ss.Seal([]byte("pong"), now)
	if got, err := cs.Open(back, now); err != nil || string(got) != "pong" {
		t.Fatalf("server→client: %v %q", err, got)
	}
}

// Every message carries the version; another version or set reserved bytes is dropped by every parser, never misread.
func TestVersionByte(t *testing.T) {
	server, client, r := setup(t)
	now := time.Now()
	init, _, err := NewInit(client, server.Public, 7, now)
	if err != nil {
		t.Fatal(err)
	}
	if init[1] != Version || PacketType(init) != TypeInit {
		t.Fatalf("init header % x", init[:4])
	}
	for _, mutate := range []func(b []byte){
		func(b []byte) { b[1] = Version + 1 },
		func(b []byte) { b[2] = 1 },
		func(b []byte) { b[3] = 1 },
	} {
		bad := bytes.Clone(init)
		mutate(bad)
		if _, err := r.Respond(bad, 42, now); err == nil {
			t.Errorf("init with header % x accepted", bad[:4])
		}
	}
	cs, ss := handshake(t, server, client, r, now)
	pkt, _ := cs.Seal([]byte("v1"), now)
	pkt[1] = Version + 1
	if _, err := ss.Open(pkt, now); err == nil {
		t.Error("data packet of another version accepted")
	}
	if PacketType([]byte{TypeData, Version, 0}) != 0 {
		t.Error("a 3-byte datagram has a type")
	}
}

func TestReplayTamperAndReorder(t *testing.T) {
	server, client, r := setup(t)
	now := time.Now()
	cs, ss := handshake(t, server, client, r, now)

	a, _ := cs.Seal([]byte("a"), now)
	b, _ := cs.Seal([]byte("b"), now)
	if _, err := ss.Open(b, now); err != nil { // out of order is fine
		t.Fatal(err)
	}
	if _, err := ss.Open(a, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ss.Open(a, now); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay accepted: %v", err)
	}
	c, _ := cs.Seal([]byte("c"), now)
	c[len(c)-1] ^= 1
	if _, err := ss.Open(c, now); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	d, _ := cs.Seal([]byte("d"), now)
	d[9] ^= 1 // counter is authenticated as AD
	if _, err := ss.Open(d, now); err == nil {
		t.Fatal("tampered header accepted")
	}
	if _, err := ss.Open(a, now.Add(RejectAfter+time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired session used: %v", err)
	}
}

func TestRejections(t *testing.T) {
	server, client, r := setup(t)
	now := time.Now()

	// Unknown client.
	stranger, _ := GenerateKeyPair()
	init, _, _ := NewInit(stranger, server.Public, 1, now)
	if _, err := r.Respond(init, 1, now); !errors.Is(err, ErrUnknownPeer) {
		t.Fatalf("stranger: %v", err)
	}
	// Wrong server key: the init can't be read.
	other, _ := GenerateKeyPair()
	init, _, _ = NewInit(client, other.Public, 1, now)
	if _, err := r.Respond(init, 1, now); err == nil {
		t.Fatal("init for another server accepted")
	}
	// Replayed init (same or older timestamp) can't reset the session.
	init, _, _ = NewInit(client, server.Public, 1, now)
	if _, err := r.Respond(init, 1, now); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Respond(init, 2, now); !errors.Is(err, ErrStaleInit) {
		t.Fatalf("replayed init: %v", err)
	}
	// A swapped ML-KEM ciphertext breaks the PSK, so the response fails authentication.
	init, ch, _ := NewInit(client, server.Public, 3, now.Add(time.Second))
	res, err := r.Respond(init, 3, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	res.Response[headerResp+5] ^= 0xff
	if _, _, err := ch.Finish(res.Response, now); err == nil {
		t.Fatal("tampered ML-KEM ciphertext accepted")
	}
}

func TestReplayWindow(t *testing.T) {
	var w replayWindow
	for _, n := range []uint64{0, 1, 5, 3, 2, 4} {
		if !w.check(n) {
			t.Fatalf("%d rejected", n)
		}
	}
	if w.check(3) {
		t.Fatal("duplicate accepted")
	}
	if !w.check(5000) {
		t.Fatal("jump ahead rejected")
	}
	if w.check(6) {
		t.Fatal("counter far behind the window accepted")
	}
	if !w.check(4999) || w.check(4999) {
		t.Fatal("in-window reorder")
	}
}

func TestMACsAndCookies(t *testing.T) {
	server, client, r := setup(t)
	now := time.Now()
	src := []byte{203, 0, 113, 9, 0x13, 0x88}

	init, ch, _ := NewInit(client, server.Public, 5, now)
	if _, ok := r.Admit(init, src, false, now); !ok {
		t.Fatal("a normal init must pass when not under load")
	}
	junk := append([]byte{}, init...)
	junk[40] ^= 1 // any change breaks mac1
	if reply, ok := r.Admit(junk, src, true, now); ok || reply != nil {
		t.Fatal("junk must be dropped silently, even under load")
	}
	if _, err := r.Respond(junk, 1, now); !errors.Is(err, ErrMAC) {
		t.Fatalf("Respond must check mac1 itself: %v", err)
	}
	wrongServer, _ := GenerateKeyPair()
	other, _, _ := NewInit(client, wrongServer.Public, 5, now)
	if _, ok := r.Admit(other, src, false, now); ok {
		t.Fatal("an init for another server's key must be dropped")
	}

	// Under load: no mac2 → cookie reply, no public-key work; with the cookie → admitted.
	reply, ok := r.Admit(init, src, true, now)
	if ok || len(reply) != cookieReplySize {
		t.Fatalf("expected a cookie reply, got ok=%v len=%d", ok, len(reply))
	}
	cookie, err := ch.ReadCookie(reply)
	if err != nil {
		t.Fatalf("read cookie: %v", err)
	}
	retry, ch2, _ := NewInitWithCookie(client, server.Public, 6, now.Add(time.Millisecond), cookie)
	if _, ok := r.Admit(retry, src, true, now); !ok {
		t.Fatal("init with a valid cookie must be admitted under load")
	}
	if _, ok := r.Admit(retry, []byte{198, 51, 100, 7, 0x13, 0x88}, true, now); ok {
		t.Fatal("a cookie is bound to the address it was sent to")
	}
	res, err := r.Respond(retry, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	bad := append([]byte{}, res.Response...)
	bad[20] ^= 1
	if _, _, err := ch2.Finish(bad, now); !errors.Is(err, ErrMAC) {
		t.Fatalf("a tampered response must fail mac1: %v", err)
	}
	if _, _, err := ch2.Finish(res.Response, now); err != nil {
		t.Fatal(err)
	}
}

func TestInPlaceAndAppend(t *testing.T) {
	server, client, r := setup(t)
	now := time.Now()
	cs, ss := handshake(t, server, client, r, now)
	buf := make([]byte, 0, MaxPacket)
	for _, msg := range [][]byte{[]byte("hello"), bytes.Repeat([]byte{7}, TunnelMTU)} {
		pkt, err := cs.AppendSeal(buf[:0], msg, now)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ss.OpenInPlace(pkt, now)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("%v %d bytes", err, len(got))
		}
	}
}

// TestWireSizes pins the sizes the README documents (and that low-MTU paths care about).
func TestWireSizes(t *testing.T) {
	server, client, r := setup(t)
	now := time.Now()
	init, ch, err := NewInit(client, server.Public, 7, now)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Respond(init, 42, now)
	if err != nil {
		t.Fatal(err)
	}
	cs, _, err := ch.Finish(res.Response, now)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := cs.Seal(make([]byte, 100), now)
	if len(init) != 1332 || len(res.Response) != 1186 || len(data) != 100+32 || cookieReplySize != 64 {
		t.Fatalf("init %d, response %d, data overhead %d, cookie %d", len(init), len(res.Response), len(data)-100, cookieReplySize)
	}
}

// TestDNSPush: the node's resolvers reach the device inside the encrypted response, at most MaxDNS of them.
func TestDNSPush(t *testing.T) {
	server, client, r := setup(t)
	r.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("2606:4700::1111"),
		netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("8.8.4.4"), netip.MustParseAddr("1.0.0.1")}
	now := time.Now()
	init, ch, err := NewInit(client, server.Public, 7, now)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Respond(init, 42, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ip, err := ch.Finish(res.Response, now); err != nil || ip != netip.MustParseAddr("10.69.0.2") {
		t.Fatalf("finish: %v %v", ip, err)
	}
	// IPv4 and IPv6 servers both travel; the list stops at MaxDNS
	want := []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("2606:4700::1111"),
		netip.MustParseAddr("8.8.8.8")}
	if len(ch.DNS) != len(want) {
		t.Fatalf("dns %v, want %v", ch.DNS, want)
	}
	for i := range want {
		if ch.DNS[i] != want[i] {
			t.Fatalf("dns %v, want %v", ch.DNS, want)
		}
	}
	if len(res.Response) != 1186+6*3+18 {
		t.Fatalf("response %d bytes", len(res.Response))
	}
}

func TestOptions(t *testing.T) {
	b := appendOption(nil, OptTunnelIPv4, []byte{10, 69, 0, 2})
	b = appendOption(b, 200, []byte("a future option")) // unknown: skipped, not an error
	b = appendOption(b, OptDNS, []byte{1, 1, 1, 1})
	var got []byte
	if err := parseOptions(b, func(typ byte, v []byte) error { got = append(got, typ); return nil }); err != nil {
		t.Fatal(err)
	}
	if string(got) != string([]byte{OptTunnelIPv4, 200, OptDNS}) {
		t.Fatalf("options seen: %v", got)
	}
	for _, bad := range [][]byte{{OptDNS}, {OptDNS, 4, 1, 1}, make([]byte, maxOptions+1)} {
		if err := parseOptions(bad, func(byte, []byte) error { return nil }); err == nil {
			t.Errorf("malformed options % x accepted", bad[:min(len(bad), 4)])
		}
	}
}

// A device whose clock runs ahead is refused, so it can never leave a future timestamp behind that would lock it
// out once its clock is corrected.
func TestClockAhead(t *testing.T) {
	server, client, r := setup(t)
	now := time.Now()
	init, _, _ := NewInit(client, server.Public, 7, now.Add(MaxClockAhead+time.Minute))
	if _, err := r.Respond(init, 42, now); !errors.Is(err, ErrClockAhead) {
		t.Fatalf("future init: %v", err)
	}
	init, _, _ = NewInit(client, server.Public, 8, now) // the corrected clock still gets in
	if _, err := r.Respond(init, 43, now); err != nil {
		t.Fatalf("after correction: %v", err)
	}
	init, _, _ = NewInit(client, server.Public, 9, now.Add(-time.Hour)) // a clock behind is fine on first contact
	if _, err := (&Responder{Static: server, Auth: r.Auth}).Respond(init, 44, now); err != nil {
		t.Fatalf("clock behind: %v", err)
	}
}

// Timestamps saved before a restart stop a recorded init from being replayed after it.
func TestTimestampsSurviveRestart(t *testing.T) {
	server, client, r := setup(t)
	now := time.Now()
	init, _, _ := NewInit(client, server.Public, 7, now)
	if _, err := r.Respond(init, 42, now); err != nil {
		t.Fatal(err)
	}
	restarted := &Responder{Static: server, Auth: r.Auth}
	restarted.RestoreTimestamps(r.Timestamps())
	if _, err := restarted.Respond(init, 43, now); !errors.Is(err, ErrStaleInit) {
		t.Fatalf("replay after restart: %v", err)
	}
}

// The PSK depends on the exact ML-KEM ciphertext: a response with another ciphertext doesn't complete.
func TestCiphertextBound(t *testing.T) {
	server, client, r := setup(t)
	now := time.Now()
	init, ch, _ := NewInit(client, server.Public, 7, now)
	res, err := r.Respond(init, 42, now)
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(res.Response)
	bad[headerResp+5] ^= 1
	k := labelKey("mac1----", client.Public) // re-MAC so the change reaches ML-KEM instead of failing mac1
	m := mac(k[:], bad[:len(bad)-macsSize])
	copy(bad[len(bad)-macsSize:], m[:])
	if _, _, err := ch.Finish(bad, now); err == nil {
		t.Fatal("a changed ciphertext completed the handshake")
	}
}

func TestIPv6Option(t *testing.T) {
	server, client, r := setup(t)
	r.IPv6 = netip.MustParsePrefix("fd12:3456:789a::/64")
	now := time.Now()
	init, ch, _ := NewInit(client, server.Public, 7, now)
	res, err := r.Respond(init, 42, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ch.Finish(res.Response, now); err != nil {
		t.Fatal(err)
	}
	if ch.TunnelIP6 != netip.MustParseAddr("fd12:3456:789a::a45:2") {
		t.Fatalf("IPv6 tunnel address %v", ch.TunnelIP6)
	}
}

// The whole handshake in fragments of at most FragmentSize bytes, delivered out of order.
func TestSmallHandshake(t *testing.T) {
	server, client, r := setup(t)
	now := time.Now()
	frags, ch, err := NewInitSmall(client, server.Public, 7, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(frags) != 2 {
		t.Fatalf("%d init fragments", len(frags))
	}
	var srv, cli Reassembler
	var init []byte
	for _, f := range [][]byte{frags[1], frags[0]} {
		if len(f) > FragmentSize {
			t.Fatalf("fragment of %d bytes", len(f))
		}
		if msg, ok := srv.Add("1.2.3.4:5", f, now); ok {
			init = msg
		}
	}
	res, err := r.Respond(init, 42, now)
	if err != nil || !res.SmallReplies {
		t.Fatalf("respond: %v, small replies %v", err, res != nil && res.SmallReplies)
	}
	var resp []byte
	for _, f := range Fragment(res.Response) {
		if len(f) > FragmentSize {
			t.Fatalf("response fragment of %d bytes", len(f))
		}
		if msg, ok := cli.Add("node", f, now); ok {
			resp = msg
		}
	}
	if _, _, err := ch.Finish(resp, now); err != nil {
		t.Fatalf("finish: %v", err)
	}
	// a fragment set from long ago is not completed by a late fragment
	var late Reassembler
	late.Add("x", frags[0], now)
	if _, ok := late.Add("x", frags[1], now.Add(3*time.Second)); ok {
		t.Error("an expired fragment set was completed")
	}
	if _, ok := late.Add("x", []byte{TypeFragment, Version, 0, 0, 1, 0, 0, 0, 9, 9, 1}, now); ok {
		t.Error("a fragment with an impossible count was accepted")
	}
}

func TestDeviceInfo(t *testing.T) {
	server, client, r := setup(t)
	now := time.Now()
	pkts, _, err := NewInitWith(client, server.Public, 7, now, InitConfig{DeviceInfo: "Windows 11 \x1b[31m· WAVEX Connect 0.1.0" + strings.Repeat("x", 100)})
	if err != nil || len(pkts) != 1 {
		t.Fatal(err)
	}
	res, err := r.Respond(pkts[0], 42, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(res.DeviceInfo, "Windows 11 [31m· WAVEX Connect 0.1.0") || len(res.DeviceInfo) > maxDeviceInfo || strings.ContainsRune(res.DeviceInfo, 0x1b) {
		t.Fatalf("device info %q", res.DeviceInfo)
	}
}
