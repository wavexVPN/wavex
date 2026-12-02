#!/bin/sh
# RPM packages (Fedora, RHEL, Rocky, Alma, Amazon Linux) from binaries already built for one architecture:
#
#   packaging/rpm/build.sh VERSION ARCH BINDIR OUTDIR      e.g.  packaging/rpm/build.sh v0.1.0 amd64 dist dist
#
# BINDIR holds wavex-gateway-linux-ARCH and wavex-linux-ARCH. Writes wavex-gateway-VERSION-1.RPMARCH.rpm and
# wavex-VERSION-1.RPMARCH.rpm to OUTDIR. Needs rpmbuild (the "rpm" package on Debian/Ubuntu, "rpm-build" on Fedora).
# The install scripts do what the .deb ones in packaging/deb do.
set -eu

version=$(echo "${1#v}" | tr - '~')   # 0.2.0-rc1 -> 0.2.0~rc1, which sorts before 0.2.0
arch=$2
bindir=$(cd "$3" && pwd)
outdir=$(cd "$4" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
case $arch in
  amd64) rpmarch=x86_64 ;;
  arm64) rpmarch=aarch64 ;;
  *) echo "unknown architecture: $arch" >&2; exit 1 ;;
esac

# package NAME REQUIRES SUMMARY DESCRIPTION [SCRIPTS]
package() {
  name=$1 requires=$2 summary=$3 description=$4 scripts=${5:-}
  top=$(mktemp -d)
  cat > "$top/$name.spec" <<SPEC
Name: $name
Version: $version
Release: 1
Summary: $summary
License: BUSL-1.1
URL: https://github.com/wavexVPN/wavex
Requires: $requires
# prebuilt static Go binaries: nothing to strip or debug-split
%global debug_package %{nil}
%global __os_install_post %{nil}
%define _build_id_links none

%description
$description

%install
install -D -m 0755 $bindir/$name-linux-$arch %{buildroot}/usr/bin/$name

%files
/usr/bin/$name
$scripts
SPEC
  rpmbuild -bb --quiet --target "$rpmarch" --define "_topdir $top" --define "_rpmdir $outdir" \
    --define "_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm" "$top/$name.spec" >/dev/null
  rm -rf "$top"
  echo "$outdir/$name-$version-1.$rpmarch.rpm"
}

# %post: the .deb postinst, run as on "configure". %preun: removing (not upgrading) stops the server and removes
# what setup added. Unlike a .deb purge, erasing never deletes the node key and devices in /etc/wavex.
gateway_scripts="%post
set -- configure
$(sed 1d "$here/../deb/wavex-gateway/postinst")

%preun
if [ \"\$1\" -eq 0 ]; then
  /usr/bin/wavex-gateway uninstall >/dev/null 2>&1 || true
fi"

package wavex-gateway "(iptables-nft or iptables), iproute, systemd" \
  "WAVEX gateway: run your own post-quantum VPN server" \
  "WAVEX is a source-available VPN protocol with a hybrid X25519 + ML-KEM-768 handshake.
This package is the server and its operator command. After installing, run
'sudo wavex-gateway setup', then 'sudo wavex-gateway add NAME' for each device." \
  "$gateway_scripts"

package wavex "iproute" \
  "WAVEX command-line client" \
  "Connects a Linux machine to a WAVEX gateway: 'sudo wavex up -config NAME.wavex'.
For servers, routers and testing; the desktop and mobile apps are WAVEX Connect."
