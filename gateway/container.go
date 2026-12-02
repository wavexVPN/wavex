//go:build linux

package main

import (
	"cmp"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/wavexvpn/wavex/core"
)

// `wavex-gateway container` is the Docker image's entrypoint: setup without systemd. It reads its settings from the
// environment (and gateway.json from an earlier start, so a volume keeps them), creates the node key and device
// list on first start, applies the firewall rules inside the container, and becomes the server.
//
//	WAVEX_ENDPOINT   address devices connect to (required on first start), e.g. vpn.example.com
//	WAVEX_PORT       UDP port (51900)            WAVEX_DNS      DNS servers for devices (1.1.1.1,9.9.9.9)
//	WAVEX_ALLOW_LAN  1: devices may reach private networks behind the server
//	WAVEX_IPV6       on: IPv6 inside the tunnel  WAVEX_RATE     Mbit/s per device (0: none)
//	WAVEX_METRICS    Prometheus address, e.g. :9101
//	WAVEX_TELEMETRY  off: no anonymous daily ping
func containerCmd() {
	if err := container(); err != nil {
		fail(err)
	}
}

func container() error {
	var info setupInfo
	_ = readJSON(setupFile, &info)
	env := func(k string) (string, bool) { v := os.Getenv(k); return v, v != "" }
	if v, ok := env("WAVEX_ENDPOINT"); ok {
		info.Endpoint = v
	}
	if v, ok := env("WAVEX_PORT"); ok {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("WAVEX_PORT: %q is not a port", v)
		}
		info.Port = p
		if host, _, err := net.SplitHostPort(info.Endpoint); err == nil && os.Getenv("WAVEX_ENDPOINT") == "" {
			info.Endpoint = host // the saved endpoint, with the new port added below
		}
	}
	info.Port = cmp.Or(info.Port, 51900)
	if v, ok := env("WAVEX_DNS"); ok {
		info.DNS = v
	}
	info.DNS = cmp.Or(info.DNS, "1.1.1.1,9.9.9.9")
	if v, ok := env("WAVEX_ALLOW_LAN"); ok {
		info.AllowLAN = v == "1" || v == "true" || v == "yes"
	}
	if v, ok := env("WAVEX_RATE"); ok {
		r, err := strconv.Atoi(v)
		if err != nil || r < 0 {
			return fmt.Errorf("WAVEX_RATE: %q is not Mbit/s", v)
		}
		info.RateMbit = r
	}
	if v, ok := env("WAVEX_METRICS"); ok {
		info.Metrics = v
	}
	switch os.Getenv("WAVEX_IPV6") {
	case "on":
		info.IPv6Prefix = cmp.Or(info.IPv6Prefix, randomULA())
	case "off":
		info.IPv6Prefix = ""
	}
	if info.Endpoint == "" {
		return errors.New("set WAVEX_ENDPOINT to the address devices connect to, e.g. -e WAVEX_ENDPOINT=vpn.example.com")
	}
	if _, _, err := net.SplitHostPort(info.Endpoint); err != nil {
		info.Endpoint = net.JoinHostPort(info.Endpoint, fmt.Sprint(info.Port))
	}
	if _, err := parseDNS(info.DNS); err != nil {
		return err
	}
	if err := os.MkdirAll(etcDir, 0o700); err != nil {
		return err
	}
	kp, err := core.WriteKeyFile(serverKey)
	if err != nil {
		return err
	}
	if _, err := os.Stat(peersFile); err != nil {
		if err := writeFileAtomic(peersFile, []byte(`{"peers":[]}`+"\n"), 0o600); err != nil {
			return err
		}
	}
	if err := writeJSON(setupFile, info); err != nil {
		return err
	}
	if err := enableForwarding(info.IPv6Prefix != ""); err != nil {
		return fmt.Errorf("%w\nstart the container with --sysctl net.ipv4.ip_forward=1 (and net.ipv6.conf.all.forwarding=1 for IPv6)", err)
	}
	firewallCmd([]string{"up"}) // exits on failure
	log.Printf("WAVEX gateway: endpoint %s, node key %s", info.Endpoint, core.EncodeKey(kp.Public))
	log.Printf("add a device: docker exec <container> wavex-gateway add phone -o - > phone.wavex")
	self, err := os.Executable()
	if err != nil {
		return err
	}
	args := append([]string{"wavex-gateway", "run"}, strings.Fields(runArgs(info))...)
	return syscall.Exec(self, args, os.Environ()) // the server replaces this process (PID 1 in the container)
}
