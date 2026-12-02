# Changelog

## Unreleased

First public version of WAVEX.

- **Protocol v1**: Noise IKpsk2 with X25519, hybrid with ML-KEM-768; ChaCha20-Poly1305 data packets with 32 bytes
  of overhead; DoS cookies; roaming; DNS servers pushed in the handshake; a version byte in every message.
- **WAVEX Gateway**: multi-core server (2,000 devices on one server in tests), several UDP ports at once, systemd
  sandbox, logging off by default with timed debug logging.
- **Run your own server**: `install.sh`, `wavex-gateway setup`, and `add` / `remove` / `list` for devices, with
  device files for the client.
- **WAVEX CLI** for Linux: `wavex up -config NAME.wavex`.
- Repository laid out by component: `core/`, `gateway/`, `cli/`, `tools/`. The SDK and the apps have their own
  repositories.
