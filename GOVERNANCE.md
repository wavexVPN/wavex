# Governance

WAVEX is a source-available project started by WAVEINNO (Business Source License 1.1; each version becomes
Apache-2.0 four years after its release). Today WAVEINNO's maintainers review and merge changes. The
aim is an independent technical steering group once people outside WAVEINNO maintain parts of the project.

## Roles

- **Contributors**: anyone who opens an issue, a pull request or an RFC.
- **Maintainers**: review and merge changes, cut releases, and decide on RFCs. Listed in the repository's settings
  and in release notes.

## Changing the protocol: RFCs

Anything that changes what goes on the wire, what a device or server must do to be compatible, or a security
property needs an RFC before code:

1. Copy `rfcs/0000-template.md` to `rfcs/0000-your-title.md` and open a pull request. Explain the problem, the
   design, its security argument, the alternatives, and how it stays compatible (or which version it starts).
2. Discussion stays open for at least two weeks, longer for cryptographic changes.
3. Maintainers accept, ask for changes, or decline, with the reasons written in the pull request. Accepted RFCs get
   a number and are merged.
4. A wire change ships under a new protocol version (the second byte of every message). Servers can serve several
   versions at once, so devices are never cut off by an upgrade.

Bug fixes, performance work and documentation don't need an RFC: open a pull request.

## Releases

Releases are tagged `vX.Y.Z` and built, checksummed and signed by the release workflow; nothing is built on a
maintainer's machine. Changes are listed in [CHANGELOG.md](CHANGELOG.md).
