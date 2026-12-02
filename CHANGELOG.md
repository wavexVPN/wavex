# Changelog

## Unreleased

- **Goodbye on disconnect**: a device that disconnects sends one authenticated packet, and the gateway frees its
  session at once, so live counts drop straight away. Older gateways ignore it.
- A device counts as live while heard from in the last 70 s (was 3 minutes): one that vanishes without a goodbye
  drops off the count in about a minute. Idle devices keep sending keepalives every 25 s, so they stay counted.

## v0.2.0

- **Licence: Business Source License 1.1** from this version ([LICENSE](LICENSE)). Free for your own use, your
  organization's and anyone's free of charge; selling a service or product built on WAVEX needs a commercial
  licence. Each version becomes Apache-2.0 four years after its release (this one on 2030-12-02). v0.1.0 stays
  Apache-2.0. Also [TRADEMARKS.md](TRADEMARKS.md) and a [contributor agreement](CLA.md).
- **Anonymous telemetry**: a gateway pings `telemetry.wavevpn.me` a few minutes after it starts and daily: version,
  OS, architecture, device counts, a random install id; never addresses or keys. Off with `setup -telemetry off`,
  `run -telemetry=false` or `WAVEX_TELEMETRY=off`. See [Telemetry](README.md#telemetry).
- **apt and dnf/yum repository** (since v0.1.0's packages workflow): `apt install wavex-gateway`,
  `dnf install wavex-gateway`, with `.rpm` packages for Fedora, RHEL, Rocky, Alma and Amazon Linux.

## v0.1.0 — 2026-12-02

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
- **Protocol hardening before 1.0** (wire format):
  - the ML-KEM encapsulation key and ciphertext are bound into the PSK;
  - handshake payloads carry typed options that receivers skip when unknown, so IPv6 and later features need no
    new version;
  - a timestamp more than 3 minutes ahead of the server is refused, so a wrong device clock can't lock the device
    out later;
  - handshake timestamps are kept across server restarts (`/var/lib/wavex`), closing the one replay after a restart.
- **IPv6 inside the tunnel**: each server gets a random private /64 (kept across setups); devices get the
  matching IPv6 address, with the same isolation, LAN and metadata protection, and NAT66 to the internet.
  Without IPv6 on the server, the client blocks IPv6 on `-route-all` so nothing leaks, and restores the
  network when it disconnects.
- **Small handshakes** for networks that drop large datagrams: after two unanswered attempts the device sends its
  init in fragments of at most 700 bytes and gets the response the same way (tested on a path dropping
  datagrams of 1,240 bytes and more).
- **Device info**: each device reports its OS and client version inside the encrypted handshake; `users` and
  `monitor` show it (cleaned to printable text, at most 64 bytes). A device's MAC address can't be shown: it never
  leaves the local network.
- **Per-device speed limits**: `setup -rate MBIT` for every device, `add NAME -rate MBIT` (or `rate_mbit` in
  peers.json) for one; changes apply to connected devices at once.
- **Prometheus metrics**: `setup -metrics 127.0.0.1:9101` (off by default; counts only, nothing that identifies a
  device).
- **Docker image** `ghcr.io/wavexvpn/wavex-gateway`, configured from the environment (`wavex-gateway container`).
- `setup` keeps every setting from the last run unless its flag is given, and removes the firewall rules of the
  old settings when `-allow-lan` or the IPv6 prefix changes. The rules come from `wavex-gateway firewall up|down`.
- The CLI on `-route-all` follows the network's gateway when the device changes networks.
- The send path takes a nonce with one atomic add instead of a lock.
- The client backs off (up to every 2 minutes) when the server stops answering for long, as it does for a device
  that was removed, and says so in its log.
- Repository laid out by component: `core/`, `gateway/`, `cli/`, `tools/`. The SDK and the apps have their own
  repositories.
