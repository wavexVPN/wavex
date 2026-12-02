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
	u := natUnitContent("eth0")
	for _, want := range []string{
		"iptables -t nat -C POSTROUTING -s 10.69.0.0/16 -o eth0 -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING",
		"iptables -C FORWARD -s 10.69.0.0/16 -j ACCEPT 2>/dev/null || iptables -I FORWARD -s 10.69.0.0/16 -j ACCEPT",
		"iptables -t nat -D POSTROUTING -s 10.69.0.0/16 -o eth0 -j MASQUERADE 2>/dev/null; true",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(u, "%!") {
		t.Error("formatting error in the unit")
	}
}
