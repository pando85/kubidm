#!/usr/bin/env bash
# Load the images that the drop-in tests run on, and check that each was built from the commit of
# this run (GITHUB_SHA). A missing archive fails here: it must never leave the tests to pull an
# image of the same name from a registry.
#
# Usage: ci-load-test-image.sh <directory of kubidm-NAME.tar archives> NAME...
set -euo pipefail

dir="$1"
shift
: "${GITHUB_SHA:?}"

for name in "$@"; do
    archive="${dir}/kubidm-${name}.tar"
    if [[ ! -f "${archive}" ]]; then
        echo "::error::no ${name} image in this run: see its build job"
        exit 1
    fi
    image="kubidm/${name}:devel"
    docker load --input "${archive}"
    revision="$(docker image inspect \
        --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "${image}")"
    echo "${image}: built from ${revision}"
    if [[ "${revision}" != "${GITHUB_SHA}" ]]; then
        echo "::error::${image} was built from '${revision}', not from ${GITHUB_SHA}"
        exit 1
    fi
done
