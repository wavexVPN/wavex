# WAVEX roadmap

**Open Networking. Private by Design.**

WAVEX is meant to become more than a VPN protocol: a private networking technology for VPNs, enterprise access,
site-to-site links and private infrastructure, that anyone can run, inspect and build on. This page is the order
we intend to build it in, and why. Status is kept honest: **done** means built and tested, nothing more.

## The order, and why

1. **Trust before reach.** Once WAVEX is public, people deploy it. Its specification, release pipeline and security
   process must be in place before that, and an independent audit must come before anyone is told it is safe for
   production.
2. **Clients before control planes.** A protocol without apps on people's devices has no users. WAVEX Connect and
   the SDK come before management features.
3. **One server before many.** Self-hosting a single gateway well comes before fleets, federation and mesh, which
   are built on top of it.

## Phase 0 — Foundation · done

| | Status |
|---|---|
| Protocol v1: Noise IK + ML-KEM-768 hybrid, one round trip, DoS cookies, roaming, DNS push | done |
| Version byte in every message; other versions and reserved bits are rejected | done |
| WAVEX Gateway: multi-core, 2,000 devices on one server at ~8% CPU, sandboxed service | done |
| Anyone can run a server: one-line install, `setup`, `add` / `remove` / `list`, device files | done |
| Debian and Ubuntu packages (`apt install`), clean remove and purge | done |
| Devices kept off the server's LAN and the cloud metadata service | done |
| Per-device speed limits, Prometheus metrics, Docker image | done |
| Small handshakes (700-byte fragments) for networks that drop large datagrams | done |
| IPv6 inside the tunnel, and IPv6 blocked (no leak) when a server has none | done |
| Hardening before 1.0: ML-KEM ciphertext bound into the PSK, extensible handshake options, clock tolerance, handshake timestamps kept across restarts | done |
| Operator commands: status, users, monitor, logs, debug logging with automatic switch-off | done |
| Licence (Apache-2.0 for v0.1.0; BSL 1.1 from v0.2.0), CI (vet, race tests, fuzzing), release workflow with checksums | done |

## Phase 1 — Trust · next

| | Why |
|---|---|
| **Specification for independent implementations** (`spec/`), with **test vectors** | Someone must be able to build a compatible WAVEX from the document alone. The vectors prove it. |
| Signed releases (Sigstore), SBOM, reproducible builds | Users can check that a binary is what this repository builds. *(Pipeline written; first signed release pending.)* |
| Continuous fuzzing (OSS-Fuzz) | Every parser that reads the network is fuzzed around the clock, not only on push. |
| Formal model of the handshake (Tamarin or ProVerif) | Proves secrecy, authentication and forward secrecy of the hybrid design. |
| **Independent cryptographic audit** | Required before WAVEX is called production-ready. Published in full. |
| Bug bounty and researcher recognition | After the audit, so the easy findings are already fixed. |
| Interoperability test suite | Once a second implementation exists (see the Rust note below). |

## Phase 2 — WAVEX Connect and the SDK

In their own repositories: [wavex-sdk](https://github.com/wavexVPN/wavex-sdk) and
[wavex-connect](https://github.com/wavexVPN/wavex-connect).

| | Notes |
|---|---|
| SDK engine API: `Connect(config)`, `Disconnect()`, `Status()`, events | One engine, shared by every app and by third parties. |
| Bindings: C ABI, Kotlin (Android), Swift (iOS, macOS), Windows | Through gomobile and a C library over WAVEX Core. |
| WAVEX Connect apps: Windows (Wintun), macOS and iOS (NetworkExtension), Android (VpnService), Linux | iOS extensions have a 50 MB memory ceiling; the engine must fit. |
| Built-in network security: kill switch, DNS protection, IPv6 leak protection, split tunnelling | Required in every app before release. |

## Phase 3 — Gateway reach and speed

| | Notes |
|---|---|
| TLS or QUIC on port 443 as a fallback transport | Works on networks that block UDP or VPNs. The biggest practical gap versus WireGuard. |
| Batched sends (UDP GSO), offloads | Receiving is batched already; sending is the remaining gap to kernel speed. |
| Fair sharing between devices | Per-device speed limits are done; fair queueing under congestion is next. |
| `.rpm` packages, an APT repository | Debian and Ubuntu packages and the Docker image are done; a signed APT repository makes upgrades automatic. |
| High availability: several gateways per network, client failover | Needs the client side from Phase 2. |

## Phase 4 — Control plane and enterprise

| | Notes |
|---|---|
| **Self-hosted control plane** with a REST API: devices, gateways, keys, policies | Self-hostable, so no one depends on WAVEINNO to run a network. |
| Zero-configuration enrollment and intelligent gateway selection | Latency, loss, load and availability measured, not guessed from distance. |
| Multi-tenant networking | Several organisations on one infrastructure, isolated. |
| Zero Trust access: policy by user, device, identity | Needs identity providers (OIDC, SAML) in the control plane. |
| Audit logs, webhooks | Device registration, key rotation, policy and admin changes. |
| Terraform provider, Kubernetes operator, CLI | All on top of the REST API. |
| Python SDK | A client for the REST API (automation), not a protocol implementation. |

## Phase 5 — Beyond VPN

| | Notes |
|---|---|
| Mesh: device-to-device and site-to-site | Needs NAT traversal (hole punching, relays) and control-plane coordination. |
| Federated gateway network | Many providers run WAVEX gateways; users aren't tied to one. |
| Application-aware routing | Per-application or per-destination policy; needs platform support in each app. |
| Privacy-preserving diagnostics | Opt-in connection health without traffic or browsing data. |
| Protocol v2 | Device identity protected against quantum attackers too (today only X25519 hides it), and a versioned extension framework for new algorithms and transports. |

## Notes

- **Rust.** A Rust implementation would be the natural second, independent implementation, which is what the
  interoperability suite needs. It would be a reimplementation from the spec, not a wrapper.
- **Licences.** WAVEX is BSL 1.1 from v0.2.0 (Apache-2.0 four years after each release; v0.1.0 is Apache-2.0),
  and its Go dependencies are BSD-3-Clause. A future Linux kernel module would have to be GPL-2.0, so it would be
  licensed separately, as WireGuard does.
- **What we will not claim** until it is true: that WAVEX is audited, formally verified, or faster than a
  protocol we haven't measured it against.

## Community

How decisions are made, and how to propose a change to the protocol: [GOVERNANCE.md](GOVERNANCE.md). We will add
good first issues, public release notes ([CHANGELOG.md](CHANGELOG.md)), contributor recognition and regular
developer meetings as contributors arrive, and an independent technical steering group once there are maintainers
from outside WAVEINNO.
