# Security

WAVEX is pre-1.0 and **has not yet had an independent security audit**. The primitives are standard; the
composition is new. Please don't rely on it where a failure would put people at risk until the audit in the
[roadmap](ROADMAP.md) is done and published.

## Reporting a vulnerability

**Please don't open a public issue.** Report privately through GitHub: the repository's **Security** tab →
**Report a vulnerability**. Include what you found, how to reproduce it, the version (`wavex-gateway version`) and
the impact you expect.

What happens next:

1. We acknowledge your report, aiming for three working days.
2. We confirm the issue, agree on a disclosure date with you, and fix it.
3. We publish a GitHub security advisory with the fix and credit you, unless you prefer not to be named.

In scope: the protocol design, WAVEX Core, Gateway and Connect, `install.sh`, and the release pipeline.

## Supported versions

Security fixes go into the latest release. Until 1.0, upgrade to the latest release to get them.

## Verifying a release

Every release has `SHA256SUMS`, signed with Sigstore by the release workflow, and an SBOM (`wavex.spdx.json`).

```sh
sha256sum -c --ignore-missing SHA256SUMS
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/wavexVPN/wavex/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Builds are reproducible: the same tag built with the same Go version (see `go.mod`) gives the same binaries.
