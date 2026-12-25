#!/usr/bin/env bash
# Test the apt repository: make one from the given packages with a throwaway key, then install and
# upgrade with apt in a clean container, and check that apt refuses a changed repository.
#
# Usage: scripts/test-apt-repository.sh PACKAGES_DIR [image]
#   PACKAGES_DIR  the kubidm-unixd, libpam-kubidm and libnss-kubidm packages of a version with "~",
#                 such as target/debian-drop-in after scripts/test-unix-drop-in.sh
#   image         container image, default debian:bookworm
# Requires: apt-utils, dpkg-dev, gpg, docker (or CONTAINER_ENGINE=podman).
set -euo pipefail

packages="$(realpath "${1:?usage: $0 PACKAGES_DIR [image]}")"
image="${2:-debian:bookworm}"
engine="${CONTAINER_ENGINE:-docker}"
cd "$(git rev-parse --show-toplevel)"

work="$(mktemp -d)"
trap 'GNUPGHOME="${work}/gpg" gpgconf --kill all; rm -rf "${work}"' EXIT
mkdir -m 700 "${work}/gpg"
mkdir "${work}/debs"
chmod 755 "${work}"
export GNUPGHOME="${work}/gpg"
gpg --batch --quiet --passphrase '' --quick-gen-key 'Throwaway <throwaway@example.com>' ed25519 sign never
gpg --armor --export > "${work}/key.asc"
APT_SIGNING_KEY="$(gpg --armor --export-secret-keys)"
export APT_SIGNING_KEY APT_KEYRING="${work}/key.asc"

# The same packages twice: as they are for "testing", and as an older stable release.
old=1.0.0-1
for deb in "${packages}"/*.deb; do
    cp "${deb}" "${work}/debs/"
    version="$(dpkg-deb -f "${deb}" Version)"
    case "${version}" in *~*) ;; *) echo "error: ${deb} is not a prerelease" >&2; exit 1 ;; esac
    dpkg-deb -R "${deb}" "${work}/tree"
    sed -i "s/${version}/${old}/g" "${work}/tree/DEBIAN/control"
    dpkg-deb --root-owner-group -Zgzip -b "${work}/tree" "${work}/debs/old-$(basename "${deb}")" > /dev/null
    rm -rf "${work}/tree"
done
scripts/make-apt-repository.sh "${work}/debs" "${work}/apt"

# A key that is not the one of the repository must not sign it.
gpg --batch --quiet --passphrase '' --quick-gen-key 'Other <other@example.com>' ed25519 sign never
other="$(gpg --list-keys --with-colons other@example.com | awk -F: '$1 == "fpr" { print $10; exit }')"
gpg --armor --export "${other}" > "${work}/other.asc"
if APT_KEYRING="${work}/other.asc" scripts/make-apt-repository.sh "${work}/debs" "${work}/wrong" 2> /dev/null; then
    echo "FAIL: signed with a key that is not the published one" >&2
    exit 1
fi

"${engine}" run --rm -i -e VERSION="${version}" -e OLD="${old}" \
    -v "${work}/apt:/apt:ro" -v "${work}/other.asc:/other.asc:ro" "${image}" bash -s <<'EOF'
set -euo pipefail
fail() { echo "FAIL: $*" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
versions() { dpkg-query -W -f '${Version}\n' kubidm-unixd libpam-kubidm libnss-kubidm | sort -u; }
use() { sed 's,^URIs: .*,URIs: file:/apt,' "/apt/$1" > /etc/apt/sources.list.d/kubidm.sources; }
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod +x /usr/sbin/policy-rc.d

# What the packages need from the distribution. After that, only our repository is configured.
apt-get update -qq
apt-get install -y -qq libpam-runtime tpm-udev > /dev/null
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*

mkdir -p /etc/apt/keyrings
cp /apt/kubidm.asc /etc/apt/keyrings/
use kubidm.sources
apt-get update -qq
apt-get install -y -qq kubidm-unixd > /dev/null
[ "$(versions)" = "${OLD}" ] || fail "stable installed $(versions)"

use kubidm-testing.sources
apt-get update -qq
apt-get install -y -qq --only-upgrade kubidm-unixd > /dev/null
[ "$(versions)" = "${VERSION}" ] || fail "testing installed $(versions)"

# None of these may be accepted. apt-get update only warns when the old lists are still there.
refused() {
    rm -rf /var/lib/apt/lists/*
    if apt-get update -qq > /tmp/log 2>&1 && ! grep -qE '^(E|W):' /tmp/log; then fail "$1"; fi
    apt-cache policy kubidm-unixd | grep -q '/apt' && fail "$1: still offers the packages"
    echo "refused: $1"
}
cp /other.asc /etc/apt/keyrings/kubidm.asc
refused "another key"
cp /apt/kubidm.asc /etc/apt/keyrings/
mkdir /changed
cp -r /apt /changed/apt
sed -i 's,file:/apt,file:/changed/apt,' /etc/apt/sources.list.d/kubidm.sources
find /changed/apt/dists/testing/main -type f -name 'Packages*' -delete
find /changed/apt/dists/testing/main -type f -path '*by-hash*' -exec sh -c 'echo changed > "$1"' _ {} \;
refused "a changed list of packages"
echo "OK: apt repository checks passed on $(. /etc/os-release; echo "$PRETTY_NAME")"
EOF
