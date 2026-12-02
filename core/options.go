package core

import "errors"

// Options carry what the handshake tells each side, as type ‖ length ‖ value items inside the encrypted Noise
// payloads. A receiver skips types it doesn't know, so new options (IPv6, client capabilities, …) can be added
// without a new protocol version and without breaking older devices or servers.
const (
	OptTunnelIPv4 byte = 1 // the device's tunnel address (4 bytes)
	OptTunnelIPv6 byte = 2 // the device's IPv6 tunnel address (16 bytes)
	OptDNS        byte = 3 // a DNS server for the device, IPv4 (4 bytes) or IPv6 (16); at most MaxDNS

	maxOptions = 512 // bytes of options a payload may carry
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
