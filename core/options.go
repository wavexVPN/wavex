package core

import (
	"errors"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Options carry what the handshake tells each side, as type ‖ length ‖ value items inside the encrypted Noise
// payloads. A receiver skips types it doesn't know, so new options (IPv6, client capabilities, …) can be added
// without a new protocol version and without breaking older devices or servers.
const (
	OptTunnelIPv4 byte = 1  // the device's tunnel address (4 bytes)
	OptTunnelIPv6 byte = 2  // the device's IPv6 tunnel address (16 bytes)
	OptDNS        byte = 3  // a DNS server for the device, IPv4 (4 bytes) or IPv6 (16); at most MaxDNS
	OptDeviceInfo byte = 17 // init: what the device is (OS, client, version) as text, at most maxDeviceInfo bytes

	maxOptions    = 512 // bytes of options a payload may carry
	maxDeviceInfo = 64
)

var ErrOptions = errors.New("wavex: malformed handshake options")

func appendOption(b []byte, typ byte, value []byte) []byte {
	return append(append(b, typ, byte(len(value))), value...)
}

// parseOptions calls fn for each option in b, in order. It fails on a truncated item or too much data, so the
// payload is well-formed before anything in it is used.
func parseOptions(b []byte, fn func(typ byte, value []byte) error) error {
	if len(b) > maxOptions {
		return ErrOptions
	}
	for len(b) > 0 {
		if len(b) < 2 || len(b) < 2+int(b[1]) {
			return ErrOptions
		}
		if err := fn(b[0], b[2:2+int(b[1])]); err != nil {
			return err
		}
		b = b[2+int(b[1]):]
	}
	return nil
}

// TunnelIPv6 is a device's IPv6 tunnel address: the network's /64 prefix with the device's IPv4 tunnel address as
// its last four bytes (10.69.0.2 in fd12:3456:789a::/64 is fd12:3456:789a::a45:2). One device list serves both.
func TunnelIPv6(prefix netip.Prefix, v4 netip.Addr) netip.Addr {
	b := prefix.Masked().Addr().As16()
	v := v4.As4()
	copy(b[12:], v[:])
	return netip.AddrFrom16(b)
}

// cleanDeviceInfo keeps device info to printable text of at most maxDeviceInfo bytes, so it is safe to show in a
// terminal or a log line whatever a device sends.
func cleanDeviceInfo(s string) string {
	var b strings.Builder
	for _, r := range s {
		if !unicode.IsPrint(r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxDeviceInfo {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
