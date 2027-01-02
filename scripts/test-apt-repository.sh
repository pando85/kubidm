#!/usr/bin/env bash
# Test the apt repository: make one from the given packages with a throwaway key, then install and
# upgrade with apt in a clean container, and check that apt refuses a changed repository. Then
# change the key as the packaging page of the book describes.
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

# The change of the key: first the hosts get the new one, then it signs.
cat "${work}/key.asc" "${work}/other.asc" > "${work}/announce.asc"
sleep 1 # The version of the keyring package is the time in seconds.
APT_KEYRING="${work}/announce.asc" scripts/make-apt-repository.sh "${work}/debs" "${work}/apt-announce"
cat "${work}/other.asc" "${work}/key.asc" > "${work}/change.asc"
APT_KEYRING="${work}/change.asc" APT_SIGNING_KEY="$(gpg --armor --export-secret-keys "${other}")" \
    scripts/make-apt-repository.sh "${work}/debs" "${work}/apt-change"

# shellcheck source=scripts/container-pull-lib.sh disable=SC1091
source scripts/container-pull-lib.sh
ensure_image "${image}"

"${engine}" run --rm -i -e VERSION="${version}" -e OLD="${old}" \
    -v "${work}/apt:/apt:ro" -v "${work}/apt-announce:/apt-announce:ro" -v "${work}/apt-change:/apt-change:ro" \
    -v "${work}/other.asc:/other.asc:ro" "${image}" bash -s <<'EOF'
set -euo pipefail
fail() { echo "FAIL: $*" >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
versions() { dpkg-query -W -f '${Version}\n' kubidm-unixd libpam-kubidm libnss-kubidm | sort -u; }
offered() { grep -qF "$1" <<<"$(apt-cache policy kubidm-unixd)"; }
use() { sed 's,^URIs: .*,URIs: file:/apt,' "/apt/$1" > /etc/apt/sources.list.d/kubidm.sources; }
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod +x /usr/sbin/policy-rc.d

# What the packages need from the distribution. After that, only our repository is configured.
apt-get update -qq
apt-get install -y -qq libpam-runtime tpm-udev > /dev/null
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*

key=/usr/share/keyrings/kubidm-archive-keyring.asc
cp /apt/kubidm-archive-keyring.asc "${key}"
use kubidm.sources
apt-get update -qq
apt-get install -y -qq kubidm-archive-keyring kubidm-unixd > /dev/null
[ "$(versions)" = "${OLD}" ] || fail "stable installed $(versions)"

use kubidm-testing.sources
apt-get update -qq
apt-get install -y -qq --only-upgrade kubidm-unixd > /dev/null
[ "$(versions)" = "${VERSION}" ] || fail "testing installed $(versions)"

# None of these may be accepted. apt-get update only warns when the old lists are still there.
refused() {
    rm -rf /var/lib/apt/lists/*
    if apt-get update -qq > /tmp/log 2>&1 && ! grep -qE '^(E|W|Err|Error|Warning):' /tmp/log; then fail "$1"; fi
    if offered /apt; then fail "$1: still offers the packages"; fi
    echo "refused: $1"
}
cp "${key}" /tmp/key.asc
cp /other.asc "${key}"
refused "another key"
cp /tmp/key.asc "${key}"
mkdir /changed
cp -r /apt /changed/apt
sed -i 's,file:/apt,file:/changed/apt,' /etc/apt/sources.list.d/kubidm.sources
find /changed/apt/dists/testing/main -type f -name 'Packages*' -delete
find /changed/apt/dists/testing/main -type f -path '*by-hash*' -exec sh -c 'echo changed > "$1"' _ {} \;
refused "a changed list of packages"

# A new key reaches a host with an upgrade, before the repository is signed with it.
sed -i 's,file:/changed/apt,file:/apt-change,' /etc/apt/sources.list.d/kubidm.sources
refused "a new key that this host did not get"
sed -i 's,file:/apt-change,file:/apt-announce,' /etc/apt/sources.list.d/kubidm.sources
apt-get update -qq
apt-get upgrade -y -qq > /dev/null
sed -i 's,file:/apt-announce,file:/apt-change,' /etc/apt/sources.list.d/kubidm.sources
rm -rf /var/lib/apt/lists/*
apt-get update -qq > /tmp/log 2>&1 || fail "the new key is refused: $(cat /tmp/log)"
grep -qE '^(E|W|Err|Error|Warning):' /tmp/log && fail "the new key is refused: $(cat /tmp/log)"
offered /apt-change || fail "no packages with the new key"
echo "OK: apt repository checks passed on $(. /etc/os-release; echo "$PRETTY_NAME")"
EOF
