package core

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// EncodeKey / DecodeKey: keys travel and are stored as standard base64 (like WireGuard).
func EncodeKey(k []byte) string { return base64.StdEncoding.EncodeToString(k) }

func DecodeKey(s string) ([32]byte, error) {
	var k [32]byte
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return k, fmt.Errorf("wavex: invalid key %q", s)
	}
	copy(k[:], b)
	return k, nil
}

// KeyPairFromPrivate rebuilds a static key pair from its private half.
func KeyPairFromPrivate(priv [32]byte) (KeyPair, error) {
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{Private: priv[:], Public: pub}, nil
}

// LoadKeyFile reads a base64 private key (root-only file) and derives the public key.
func LoadKeyFile(path string) (KeyPair, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return KeyPair{}, err
	}
	priv, err := DecodeKey(string(b))
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPairFromPrivate(priv)
}

// WriteKeyFile creates a new private key file (0600) unless one exists, and returns the key pair.
func WriteKeyFile(path string) (KeyPair, error) {
	if kp, err := LoadKeyFile(path); err == nil {
		return kp, nil
	}
	kp, err := GenerateKeyPair()
	if err != nil {
		return kp, err
	}
	return kp, os.WriteFile(path, []byte(EncodeKey(kp.Private)+"\n"), 0o600)
}
