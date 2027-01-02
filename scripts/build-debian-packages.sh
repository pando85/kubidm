#!/usr/bin/env bash
# Build Kubidm's Debian packages for the architecture of this machine.
#
# Usage: scripts/build-debian-packages.sh [--no-build] [-o DIR] [CRATE...]
#   --no-build  package what is in target/release (built with KUBIDM_BUILD_PROFILE=release_debian)
#   -o DIR      where the packages go, default target/debian
#   CRATE       default: all four of nss_kubidm pam_kubidm kubidm_unix_int kubidm_tools
#
# Build on the oldest Debian version that has to run the packages: they need its glibc or a newer
# one. Requires cargo-deb 3 or later and dpkg-deb.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

build=1
out=target/debian
crates=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --no-build) build=0 ;;
        -o) out="$2"; shift ;;
        -*) echo "error: unknown option $1" >&2; exit 1 ;;
        *) crates+=("$1") ;;
    esac
    shift
done
[ "${#crates[@]}" -gt 0 ] || crates=(nss_kubidm pam_kubidm kubidm_unix_int kubidm_tools)

version="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\(.*\)"$/\1/p' Cargo.toml)"
[ -n "${version}" ] || { echo "error: no workspace version in Cargo.toml" >&2; exit 1; }
# dpkg sorts "~" before the end of the version, so 1.13.0~rc.4 is older than 1.13.0.
deb_version="${version/-/\~}-1"

if [ "${build}" = 1 ]; then
    KUBIDM_BUILD_PROFILE=release_debian cargo build --locked --release "${crates[@]/#/--package=}"
fi

mkdir -p "${out}" target/debian
# The Cargo.toml files name this changelog.
cat > target/debian/changelog <<EOF
kubidm (${deb_version}) unstable; urgency=medium

  * See https://github.com/pando85/kubidm/blob/master/CHANGELOG.md

 -- Alexander Gil Casas <pando855@gmail.com>  $(date -R -u -d "@$(git log -1 --format=%ct)")
EOF

# The shell completions of the Unix tools, which the build script of their crate writes somewhere
# below target/release/build.
if [[ " ${crates[*]} " == *" kubidm_unix_int "* ]]; then
    mkdir -p target/debian/completions
    for program in kubidm-unix kubidm_ssh_authorizedkeys; do
        for name in "${program}.bash" "_${program}" "${program}.fish"; do
            file="$(find target/release/build -type f -path "*/completions/${name}" -print -quit)"
            [ -n "${file}" ] || { echo "error: the build made no completion ${name}" >&2; exit 1; }
            cp "${file}" "target/debian/completions/${name}"
        done
    done
fi

for crate in "${crates[@]}"; do
    deb="$(cargo deb --no-build --strip --multiarch=foreign --deb-version "${deb_version}" \
        -p "${crate}" -o "${out}/" | tail -n1)"
    if [ "${crate}" = kubidm_unix_int ]; then
        # The daemon and its PAM and NSS modules share a socket protocol, so they are upgraded
        # together. cargo-deb can't write "this same version" as a dependency.
        tree="$(mktemp -d)"
        dpkg-deb -R "${deb}" "${tree}"
        sed -i -E "/^Depends:/s/\b(libpam-kubidm|libnss-kubidm)\b/\1 (= ${deb_version})/g" "${tree}/DEBIAN/control"
        [ "$(grep -oF "(= ${deb_version})" "${tree}/DEBIAN/control" | wc -l)" = 2 ] ||
            { echo "error: could not pin the PAM and NSS packages" >&2; exit 1; }
        dpkg-deb -Zxz --root-owner-group -b "${tree}" "${deb}" > /dev/null
        rm -rf "${tree}"
    fi
    echo "${deb}"
done
