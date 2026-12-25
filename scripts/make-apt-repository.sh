#!/usr/bin/env bash
# Make and sign the apt repository that is published at https://pando85.github.io/kubidm/apt/.
#
# Usage: scripts/make-apt-repository.sh PACKAGES_DIR OUTPUT_DIR
#   APT_SIGNING_KEY  the armored private key. It must be the key of the public keyring.
#   APT_KEYRING      default platform/debian/kubidm-archive-keyring.asc
#
# "stable" gets the stable releases in PACKAGES_DIR, "testing" gets all of them. Which releases
# are in that directory is the choice of the caller, see select-apt-releases.py.
# Requires apt-utils, dpkg-dev and gpg.
set -euo pipefail

packages="$(realpath "${1:?usage: $0 PACKAGES_DIR OUTPUT_DIR}")"
out="${2:?usage: $0 PACKAGES_DIR OUTPUT_DIR}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
keyring="$(realpath "${APT_KEYRING:-${repo_root}/platform/debian/kubidm-archive-keyring.asc}")"
: "${APT_SIGNING_KEY:?is not set}"
url=https://pando85.github.io/kubidm/apt
architectures=(amd64 arm64)

GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'gpgconf --kill all; rm -rf "${GNUPGHOME}"' EXIT
fingerprint() { gpg --batch --with-colons "$@" | awk -F: '$1 == "fpr" { print $10; exit }'; }
expected="$(fingerprint --show-keys "${keyring}")"
gpg --batch --quiet --import <<< "${APT_SIGNING_KEY}"
[ "$(fingerprint --list-secret-keys)" = "${expected}" ] ||
    { echo "error: the signing key is not the key in ${keyring}" >&2; exit 1; }

[ ! -e "${out}" ] || { echo "error: ${out} exists" >&2; exit 1; }
mkdir -p "${out}"
cd "${out}"

for deb in "${packages}"/*.deb; do
    name="$(dpkg-deb -f "${deb}" Package)" version="$(dpkg-deb -f "${deb}" Version)"
    arch="$(dpkg-deb -f "${deb}" Architecture)"
    case "${version}" in *~*) pool=pool/testing ;; *) pool=pool/stable ;; esac
    # An upload to a GitHub release changes "~" in a file name, so it comes from the package.
    mkdir -p "${pool}"
    cp "${deb}" "${pool}/${name}_${version}_${arch}.deb"
done
mkdir -p pool/stable pool/testing

for suite in stable testing; do
    for arch in "${architectures[@]}"; do
        index="dists/${suite}/main/binary-${arch}"
        mkdir -p "${index}"
        dpkg-scanpackages --multiversion --arch "${arch}" pool/stable > "${index}/Packages"
        if [ "${suite}" = testing ]; then
            dpkg-scanpackages --multiversion --arch "${arch}" pool/testing >> "${index}/Packages"
        fi
        gzip -9nk "${index}/Packages"
        # Caches can serve an old index next to a new Release file. By its hash, apt gets the right one.
        mkdir -p "${index}/by-hash/SHA256"
        for file in "${index}/Packages" "${index}/Packages.gz"; do
            cp "${file}" "${index}/by-hash/SHA256/$(sha256sum "${file}" | cut -d' ' -f1)"
        done
    done
    release="$(apt-ftparchive \
        -o APT::FTPArchive::Release::Origin=Kubidm \
        -o APT::FTPArchive::Release::Label=Kubidm \
        -o APT::FTPArchive::Release::Suite="${suite}" \
        -o APT::FTPArchive::Release::Codename="${suite}" \
        -o APT::FTPArchive::Release::Architectures="${architectures[*]}" \
        -o APT::FTPArchive::Release::Components=main \
        -o APT::FTPArchive::Release::Acquire-By-Hash=yes \
        release "dists/${suite}")"
    echo "${release}" > "dists/${suite}/Release"
    gpg --batch --yes --local-user "${expected}" --digest-algo SHA512 \
        --clearsign -o "dists/${suite}/InRelease" "dists/${suite}/Release"
    gpg --batch --yes --local-user "${expected}" --digest-algo SHA512 --armor \
        --detach-sign -o "dists/${suite}/Release.gpg" "dists/${suite}/Release"

    file=kubidm.sources
    [ "${suite}" = stable ] || file="kubidm-${suite}.sources"
    cat > "${file}" <<EOF
Types: deb
URIs: ${url}
Suites: ${suite}
Components: main
Signed-By: /etc/apt/keyrings/kubidm.asc
EOF
done
cp "${keyring}" kubidm.asc
chmod 644 kubidm.asc
