#!/bin/sh
# Debian packages from binaries already built for one architecture:
#
#   packaging/deb/build.sh VERSION ARCH BINDIR OUTDIR      e.g.  packaging/deb/build.sh v0.1.0 amd64 dist dist
#
# BINDIR holds wavex-gateway-linux-ARCH and wavex-linux-ARCH. Writes wavex-gateway_VERSION_ARCH.deb and
# wavex_VERSION_ARCH.deb to OUTDIR. Needs dpkg-deb (Debian, Ubuntu, or the GitHub runner).
set -eu

version=${1#v}
arch=$2
bindir=$3
outdir=$4
here=$(cd "$(dirname "$0")" && pwd)

# package NAME BINARY DEPENDS SUMMARY DESCRIPTION
package() {
  name=$1 binary=$2 depends=$3 summary=$4 description=$5
  root=$(mktemp -d)
  install -D -m 0755 "$bindir/$binary-linux-$arch" "$root/usr/bin/$binary"
  install -d "$root/usr/share/doc/$name" "$root/DEBIAN"
  cat > "$root/usr/share/doc/$name/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: WAVEX
Source: https://github.com/wavexVPN/wavex

Files: *
Copyright: WAVEINNO and the WAVEX contributors
License: BUSL-1.1
 Business Source License 1.1: https://github.com/wavexVPN/wavex/blob/main/LICENSE
 Free for your own and non-commercial use; each version becomes Apache-2.0 four years after its release.
EOF
  cat > "$root/DEBIAN/control" <<EOF
Package: $name
Version: $version
Architecture: $arch
Maintainer: WAVEX maintainers <nazrul.devs@gmail.com>
Depends: $depends
Section: net
Priority: optional
Homepage: https://github.com/wavexVPN/wavex
Description: $summary
$description
EOF
  if [ -d "$here/$name" ]; then
    for script in "$here/$name"/*; do
      install -m 0755 "$script" "$root/DEBIAN/"
    done
  fi
  dpkg-deb --root-owner-group --build "$root" "$outdir/${name}_${version}_${arch}.deb" >/dev/null
  rm -rf "$root"
  echo "$outdir/${name}_${version}_${arch}.deb"
}

package wavex-gateway wavex-gateway "iptables, iproute2, systemd" \
  "WAVEX gateway: run your own post-quantum VPN server" \
  " WAVEX is a source-available VPN protocol with a hybrid X25519 + ML-KEM-768 handshake.
 This package is the server and its operator command. After installing, run
 'sudo wavex-gateway setup', then 'sudo wavex-gateway add NAME' for each device."

package wavex wavex "iproute2" \
  "WAVEX command-line client" \
  " Connects a Linux machine to a WAVEX gateway: 'sudo wavex up -config NAME.wavex'.
 For servers, routers and testing; the desktop and mobile apps are WAVEX Connect."
