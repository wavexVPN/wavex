# Changelog

## Unreleased

First public version of WAVEX.

- **Protocol v1**: Noise IKpsk2 with X25519, hybrid with ML-KEM-768; ChaCha20-Poly1305 data packets with 32 bytes
  of overhead; DoS cookies; roaming; DNS servers pushed in the handshake; a version byte in every message.
- **WAVEX Gateway**: multi-core server (2,000 devices on one server in tests), several UDP ports at once, systemd
  sandbox, logging off by default with timed debug logging.
- **Run your own server**: `install.sh`, `wavex-gateway setup`, and `add` / `remove` / `list` for devices, with
  device files for the client.
- **WAVEX CLI** for Linux: `wavex up -config NAME.wavex`. Follows the device to a new network address without a
  new handshake, and notices within seconds when the server stops answering (5-9 s back after a server restart).
- **Debian and Ubuntu packages**: `wavex-gateway` and `wavex`, for amd64 and arm64. Upgrades restart the server;
  `apt remove` takes the server down cleanly, `apt purge` also deletes its key and devices.
- Devices can't reach the cloud metadata service or, unless `setup -allow-lan`, the private networks behind the
  server. A device list that gives two devices one address, or an address outside the tunnel network, is refused.
- `wavex-gateway uninstall`; `debug on` survives restarts and reboots until it expires.
- Repository laid out by component: `core/`, `gateway/`, `cli/`, `tools/`. The SDK and the apps have their own
  repositories.
