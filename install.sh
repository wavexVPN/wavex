#!/bin/sh
# Install a WAVEX server on Linux (systemd) from the GitHub release, checksum-verified.
#
#   curl -fsSL https://raw.githubusercontent.com/wavexVPN/wavex/main/install.sh | sudo sh
#   curl -fsSL …/install.sh | sudo sh -s -- -endpoint vpn.example.com -port 443
#
# Arguments after `--` go to `wavex-gateway setup`. WAVEX_VERSION=v1.2.3 pins a release (default: the latest);
# WAVEX_BASE_URL downloads from a mirror instead of GitHub.
set -eu

repo="wavexVPN/wavex"
version="${WAVEX_VERSION:-latest}"

say() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
die() { printf 'wavex install: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run as root: curl -fsSL … | sudo sh"
[ "$(uname -s)" = "Linux" ] || die "the WAVEX server runs on Linux"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"

case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) die "unsupported CPU $(uname -m) (amd64 and arm64 are built)" ;;
esac

if [ -n "${WAVEX_BASE_URL:-}" ]; then
  base="$WAVEX_BASE_URL"
elif [ "$version" = "latest" ]; then
  base="https://github.com/$repo/releases/latest/download"
else
  base="https://github.com/$repo/releases/download/$version"
fi

if command -v apt-get >/dev/null 2>&1; then
  missing=""
  command -v iptables >/dev/null 2>&1 || missing="$missing iptables"
  command -v ip >/dev/null 2>&1 || missing="$missing iproute2"
  command -v curl >/dev/null 2>&1 || missing="$missing curl"
  if [ -n "$missing" ]; then
    say "Installing$missing"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $missing >/dev/null
  fi
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
file="wavex-gateway-linux-$arch"
say "Downloading $file ($version)"
curl -fsSL -o "$tmp/$file" "$base/$file" || die "download failed: $base/$file"
curl -fsSL -o "$tmp/SHA256SUMS" "$base/SHA256SUMS" || die "download failed: $base/SHA256SUMS"
(cd "$tmp" && grep " $file\$" SHA256SUMS | sha256sum -c --status) || die "checksum mismatch: refusing to install"

install -m 0755 "$tmp/$file" /usr/local/bin/wavex-gateway
say "Installed $(/usr/local/bin/wavex-gateway version)"
exec /usr/local/bin/wavex-gateway setup "$@"
