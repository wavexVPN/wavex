//go:build linux

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	ip, err := addDevice(path, "phone", k1)
	if err != nil || ip.String() != "10.69.0.2" {
		t.Fatalf("first device: %v %v", ip, err)
	}
	if ip, _ := addDevice(path, "laptop", key()); ip.String() != "10.69.0.3" {
		t.Fatalf("second device: %v", ip)
	}
	if _, err := addDevice(path, "phone", key()); err == nil {
		t.Error("a duplicate name was accepted")
	}
	if _, err := addDevice(path, "tablet", k1); err == nil {
		t.Error("a duplicate key was accepted")
	}
	for _, bad := range []string{"", "../x", "a b", strings.Repeat("x", 33)} {
		if _, err := addDevice(path, bad, key()); err == nil {
			t.Errorf("name %q was accepted", bad)
		}
	}
	if err := removeDevice(path, "phone"); err != nil {
		t.Fatal(err)
	}
	if ip, _ := addDevice(path, "tablet", key()); ip.String() != "10.69.0.2" {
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

func TestNATRulesAreIdempotent(t *testing.T) {
	u := natUnitContent("eth0", false, "", "")
	for _, want := range []string{
		"iptables -t nat -C POSTROUTING -s 10.69.0.0/16 -o eth0 -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING",
		"iptables -C FORWARD -s 10.69.0.0/16 -j ACCEPT 2>/dev/null || iptables -I FORWARD -s 10.69.0.0/16 -j ACCEPT",
		"iptables -t nat -D POSTROUTING -s 10.69.0.0/16 -o eth0 -j MASQUERADE 2>/dev/null; true",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("missing %q", want)
		}
	}
	// DROPs come after the ACCEPT in the script, so -I puts them above it
	if strings.Index(u, "-I FORWARD -s 10.69.0.0/16 -d 169.254.0.0/16 -j DROP") < strings.Index(u, "-I FORWARD -s 10.69.0.0/16 -j ACCEPT") {
		t.Error("metadata DROP would end up below the ACCEPT")
	}
	if !strings.Contains(u, "-d 192.168.0.0/16 -j DROP") || strings.Contains(natUnitContent("eth0", true, "", ""), "192.168.0.0/16") {
		t.Error("private networks: blocked by default, allowed with -allow-lan")
	}
	if !strings.Contains(natUnitContent("eth0", true, "", ""), "169.254.0.0/16 -j DROP") {
		t.Error("metadata must stay blocked with -allow-lan")
	}
	if strings.Contains(u, "ip6tables") {
		t.Error("IPv6 rules without an IPv6 prefix")
	}
	u6 := natUnitContent("eth0", false, "fd12:3456:789a::/64", "eth1")
	for _, want := range []string{
		"ip6tables -t nat -C POSTROUTING -s fd12:3456:789a::/64 -o eth1 -j MASQUERADE",
		"ip6tables -I FORWARD -s fd12:3456:789a::/64 -d fc00::/7 -j DROP",
		"ip6tables -I FORWARD -s fd12:3456:789a::/64 -d fd00:ec2::254/128 -j DROP",
	} {
		if !strings.Contains(u6, want) {
			t.Errorf("IPv6 unit misses %q", want)
		}
	}
	if p := randomULA(); !strings.HasPrefix(p, "fd") || !strings.HasSuffix(p, "::/64") || p == randomULA() {
		t.Errorf("ULA prefix %q", p)
	}
	if strings.Contains(u, "%!") || strings.Contains(u6, "%!") {
		t.Error("formatting error in the unit")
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
