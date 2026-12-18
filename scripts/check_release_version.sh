#!/usr/bin/env bash
# Verify that a release tag matches the Cargo workspace version.
#
# Usage: scripts/check_release_version.sh vX.Y.Z[-pre]
#
# Kubidm vMAJOR.MINOR tracks the upstream Kanidm series it is storage-compatible with, PATCH is
# Kubidm's own. The tag must be `v` + `[workspace.package].version` from the root Cargo.toml, so a
# tag can only be released after the version bump has been reviewed and merged.
#
# Prints the version (without the leading `v`) on success.
set -euo pipefail

tag="${1:?usage: $0 <tag>}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if ! [[ "${tag}" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$ ]]; then
    echo "error: tag '${tag}' is not of the form vMAJOR.MINOR.PATCH[-PRERELEASE]" >&2
    exit 1
fi

cargo_version="$(python3 -c 'import sys, tomllib; print(tomllib.load(open(sys.argv[1], "rb"))["workspace"]["package"]["version"])' \
    "${repo_root}/Cargo.toml")"

if [ "v${cargo_version}" != "${tag}" ]; then
    echo "error: tag '${tag}' does not match the Cargo workspace version '${cargo_version}'" >&2
    echo "Bump [workspace.package].version in Cargo.toml (and the pinned workspace crates) first." >&2
    exit 1
fi

echo "${cargo_version}"
