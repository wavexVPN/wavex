#!/bin/sh
# Adds the .deb and .rpm files in PKGDIR to the apt and dnf/yum repository in SITE (the gh-pages branch, served at
# BASEURL) and signs it again:
#
#   packaging/repo/update.sh SITE PKGDIR BASEURL     e.g.  packaging/repo/update.sh site dist https://wavexvpn.github.io/wavex
#
# Needs apt-ftparchive (apt-utils), createrepo_c, rpmsign (rpm) and gpg with the WAVEX packages signing key
# (WAVEX_SIGNING_KEY = its fingerprint, or the only secret key in the keyring). Older versions stay in the repository.
set -eu

site=$(cd "$1" && pwd)
pkgdir=$(cd "$2" && pwd)
baseurl=${3%/}
key=${WAVEX_SIGNING_KEY:-$(gpg --batch --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')}
[ -n "$key" ] || { echo "no signing key" >&2; exit 1; }
sign() { gpg --batch --yes --local-user "$key" "$@"; }

gpg --batch --armor --export "$key" > "$site/wavex.asc"
touch "$site/.nojekyll"
cp "$(dirname "$0")/index.html" "$site/index.html"

# apt: pool/main holds every .deb; dists/stable is the signed index
mkdir -p "$site/apt/pool/main"
cp "$pkgdir"/*.deb "$site/apt/pool/main/"
cd "$site/apt"
rm -f dists/stable/Release dists/stable/InRelease dists/stable/Release.gpg
for arch in amd64 arm64; do
  mkdir -p "dists/stable/main/binary-$arch"
  apt-ftparchive --arch "$arch" packages pool > "dists/stable/main/binary-$arch/Packages"
  gzip -9nf -k "dists/stable/main/binary-$arch/Packages"
done
apt-ftparchive -o APT::FTPArchive::Release::Origin=WAVEX -o APT::FTPArchive::Release::Label=WAVEX \
  -o APT::FTPArchive::Release::Suite=stable -o APT::FTPArchive::Release::Codename=stable \
  -o APT::FTPArchive::Release::Architectures="amd64 arm64" -o APT::FTPArchive::Release::Components=main \
  -o APT::FTPArchive::Release::Description="WAVEX packages" release dists/stable > "$pkgdir/Release"
mv "$pkgdir/Release" dists/stable/Release
sign --clearsign -o dists/stable/InRelease dists/stable/Release
sign --detach-sign --armor -o dists/stable/Release.gpg dists/stable/Release

# dnf/yum: one repository per architecture, packages and metadata signed
for rpmarch in x86_64 aarch64; do
  set -- "$pkgdir"/*."$rpmarch".rpm
  [ -e "$1" ] || continue
  rpm --define "_gpg_name $key" --define "__gpg $(command -v gpg)" --addsign "$@" >/dev/null
  mkdir -p "$site/rpm/$rpmarch"
  cp "$@" "$site/rpm/$rpmarch/"
  createrepo_c --quiet --update "$site/rpm/$rpmarch"
  sign --detach-sign --armor -o "$site/rpm/$rpmarch/repodata/repomd.xml.asc" "$site/rpm/$rpmarch/repodata/repomd.xml"
done
cat > "$site/rpm/wavex.repo" <<REPO
[wavex]
name=WAVEX
baseurl=$baseurl/rpm/\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=$baseurl/wavex.asc
REPO
echo "repository updated: $(ls "$site/apt/pool/main" | wc -l) .deb, $(ls "$site"/rpm/*/*.rpm 2>/dev/null | wc -l) .rpm"
