#!/usr/bin/env bash
# Make the release archive of the command line tool: DIR/kubidm-VERSION-TARGET.tar.gz.
#
# Usage: scripts/package-cli-archive.sh VERSION TARGET BUILD_DIR DIR
#
# Run it in the root of the repository. BUILD_DIR has the built `kubidm`, such as target/release.
# The Release workflow publishes the archive, and the AUR package kubidm-clients-bin installs it.
set -euo pipefail

version="${1:?usage: $0 VERSION TARGET BUILD_DIR DIR}"
target="${2:?}"
build="${3:?}"
out="${4:?}"

name="kubidm-${version}-${target}"
staging="$(mktemp -d)"
trap 'rm -rf "${staging}"' EXIT
mkdir -p "${staging}/${name}/completions" "${out}"

install -m 0755 "${build}/kubidm" "${staging}/${name}/kubidm"
# The build script of the tool writes them below the build directory.
for file in kubidm.bash _kubidm kubidm.fish; do
    found="$(find "${build}/build" -type f -path "*/completions/${file}" -print -quit)"
    [ -n "${found}" ] || { echo "error: no completion file ${file} below ${build}/build" >&2; exit 1; }
    install -m 0644 "${found}" "${staging}/${name}/completions/${file}"
done
install -m 0644 examples/config "${staging}/${name}/config"
cp LICENSE.md README.md "${staging}/${name}/"

tar -C "${staging}" -czf "${out}/${name}.tar.gz" "${name}"
