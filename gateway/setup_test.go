//go:build linux

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wavexvpn/wavex/core"
)

func TestDevices(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peers.json")
	_ = os.WriteFile(path, []byte(`{"peers":[]}`), 0o600)
	key := func() string {
		kp, _ := core.GenerateKeyPair()
		return core.EncodeKey(kp.Public)
	}
	k1 := key()
	ip, err := addDevice(path, "phone", k1, nil)
	if err != nil || ip.String() != "10.69.0.2" {
		t.Fatalf("first device: %v %v", ip, err)
	}
	if ip, _ := addDevice(path, "laptop", key(), nil); ip.String() != "10.69.0.3" {
		t.Fatalf("second device: %v", ip)
	}
	if _, err := addDevice(path, "phone", key(), nil); err == nil {
		t.Error("a duplicate name was accepted")
	}
	if _, err := addDevice(path, "tablet", k1, nil); err == nil {
		t.Error("a duplicate key was accepted")
	}
	for _, bad := range []string{"", "../x", "a b", strings.Repeat("x", 33)} {
		if _, err := addDevice(path, bad, key(), nil); err == nil {
			t.Errorf("name %q was accepted", bad)
		}
	}
	if err := removeDevice(path, "phone"); err != nil {
		t.Fatal(err)
	}
	if ip, _ := addDevice(path, "tablet", key(), nil); ip.String() != "10.69.0.2" {
		t.Errorf("a freed address is reused first, got %v", ip)
	}
	if err := removeDevice(path, "nobody"); err == nil {
		t.Error("removing an unknown device succeeded")
	}
	// the file stays what the server reads: every entry has a key and an IPv4 address
	var doc peerDoc
	if err := readJSON(path, &doc); err != nil || len(doc.Peers) != 2 {
		t.Fatalf("peers file: %+v %v", doc, err)
	}
}

func TestNextFreeStopsBeforeBroadcast(t *testing.T) {
	n := netip.MustParsePrefix("10.0.0.0/30") // .0 network, .1 node, .2 device, .3 broadcast
	ip, err := nextFree(n, nil)
	if err != nil || ip.String() != "10.0.0.2" {
		t.Fatalf("got %v %v", ip, err)
	}
	if _, err := nextFree(n, map[netip.Addr]bool{ip: true}); err == nil {
		t.Error("handed out the broadcast address")
	}
}

// render shows the rules as the commands `firewall up` runs for a rule that isn't there yet.
func render(rules [][2]string) string {
	var b strings.Builder
	for _, r := range rules {
		add := "-I"
		if strings.HasPrefix(r[1], "-t nat") || strings.HasPrefix(r[1], "-t mangle") {
			add = "-A"
		}
		b.WriteString(r[0] + " " + strings.Join(ruleArgs(r[1], add), " ") + "\n")
	}
	return b.String()
}

func TestFirewallRules(t *testing.T) {
	u := render(firewallRules("eth0", false, "", ""))
	for _, want := range []string{
		"iptables -t nat -A POSTROUTING -s 10.69.0.0/16 -o eth0 -j MASQUERADE",
		"iptables -I FORWARD -s 10.69.0.0/16 -j ACCEPT",
		"iptables -I FORWARD -s 10.69.0.0/16 -d 169.254.0.0/16 -j DROP",
		"iptables -I FORWARD -s 10.69.0.0/16 -d 192.168.0.0/16 -j DROP",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("missing %q", want)
		}
	}
	// DROPs come after the ACCEPT in the list, so -I puts them above it
	if strings.Index(u, "-d 169.254.0.0/16 -j DROP") < strings.Index(u, "-s 10.69.0.0/16 -j ACCEPT") {
		t.Error("metadata DROP would end up below the ACCEPT")
	}
	lan := render(firewallRules("eth0", true, "", ""))
	if strings.Contains(lan, "192.168.0.0/16") || !strings.Contains(lan, "169.254.0.0/16 -j DROP") {
		t.Error("-allow-lan opens private networks but never the metadata service")
	}
	if strings.Contains(u, "ip6tables") {
		t.Error("IPv6 rules without an IPv6 prefix")
	}
	u6 := render(firewallRules("eth0", false, "fd12:3456:789a::/64", "eth1"))
	for _, want := range []string{
		"ip6tables -t nat -A POSTROUTING -s fd12:3456:789a::/64 -o eth1 -j MASQUERADE",
		"ip6tables -I FORWARD -s fd12:3456:789a::/64 -d fc00::/7 -j DROP",
		"ip6tables -I FORWARD -s fd12:3456:789a::/64 -d fd00:ec2::254/128 -j DROP",
	} {
		if !strings.Contains(u6, want) {
			t.Errorf("IPv6 rules miss %q", want)
		}
	}
	if p := randomULA(); !strings.HasPrefix(p, "fd") || !strings.HasSuffix(p, "::/64") || p == randomULA() {
		t.Errorf("ULA prefix %q", p)
	}
	if strings.Contains(u+u6, "%!") {
		t.Error("formatting error in a rule")
	}
}

func TestRunArgs(t *testing.T) {
	a := runArgs(setupInfo{Port: 443, DNS: "1.1.1.1", IPv6Prefix: "fd12:3456:789a::/64", RateMbit: 50, Metrics: "127.0.0.1:9101"})
	for _, want := range []string{"-listen :443", "-dns 1.1.1.1", "-addr6 fd12:3456:789a::/64", "-rate 50", "-metrics 127.0.0.1:9101"} {
		if !strings.Contains(a, want) {
			t.Errorf("run args %q miss %q", a, want)
		}
	}
}

func TestUsableTunnelIP(t *testing.T) {
	s := &server{pool: netip.MustParsePrefix("10.69.0.0/16"), self: netip.MustParseAddr("10.69.0.1")}
	for ip, want := range map[string]bool{
		"10.69.0.2": true, "10.69.255.254": true,
		"10.69.0.1": false, "10.69.0.0": false, "10.69.255.255": false, // the node, network, broadcast
		"10.70.0.2": false, "192.168.1.2": false, "::1": false,
	} {
		if got := s.usableTunnelIP(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: got %v", ip, got)
		}
	}
}

func TestRateLimit(t *testing.T) {
	if newRateLimit(0) != nil || !newRateLimit(0).allow(1<<20, time.Now()) {
		t.Fatal("0 must mean no limit")
	}
	r := newRateLimit(8) // 1 MB/s, burst 256 KB
	now := time.Now()
	sent := 0
	for r.allow(1400, now) {
		sent += 1400
	}
	if sent < 248_000 || sent > 250_000 { // 250 KB of 1,400-byte packets
		t.Fatalf("burst %d bytes", sent)
	}
	if !r.allow(1400, now.Add(10*time.Millisecond)) { // 10 ms refills 10 KB
		t.Fatal("no refill")
	}
}

func TestMetrics(t *testing.T) {
	var b strings.Builder
	writeMetrics(&b, Status{Connected: 3, Authorized: 5, Handshakes: 7, Rejected: 2, RxBytes: 100})
	for _, want := range []string{"wavex_devices_connected 3", "wavex_devices_authorized 5", `wavex_handshakes_total{result="ok"} 7`,
		`wavex_handshakes_total{result="rejected"} 2`, "wavex_receive_bytes_total 100", "# TYPE wavex_receive_bytes_total counter"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("metrics miss %q", want)
		}
	}
}
