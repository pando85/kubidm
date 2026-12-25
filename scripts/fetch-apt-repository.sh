#!/usr/bin/env bash
# Put the newest published apt repository into the website. The deployment of the site replaces
# all of it, so a failure here must stop the deployment.
#
# Usage: scripts/fetch-apt-repository.sh OUTPUT_DIR    (needs gh, gpgv, and GITHUB_REPOSITORY)
set -euo pipefail

out="${1:?usage: $0 OUTPUT_DIR}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
keyring="${APT_KEYRING:-${repo_root}/platform/debian/kubidm-archive-keyring.asc}"
asset=kubidm-apt.tar.gz
site="${APT_SITE:-https://pando85.github.io/kubidm/apt}"

# Leaving the packages out is only right before the first ones. After that, hosts depend on them.
without_packages() {
    local status
    status="$(curl -sSL -o /dev/null -w '%{http_code}' --retry 3 "${site}/dists/stable/InRelease")"
    [ "${status}" = 404 ] ||
        { echo "error: $1, but the site has an apt repository (HTTP ${status})" >&2; exit 1; }
    echo "$1, so the site gets no apt repository."
    exit 0
}

if [ ! -f "${keyring}" ]; then
    without_packages "There is no signing key"
fi

# Each archive has all the releases that the repository keeps, so the last one published counts.
# Only tags of releases: a rule lets nobody but administrators create those. Under another tag,
# anyone with write access could attest an archive with other keys and package sources in it.
tag="$(gh api "repos/${GITHUB_REPOSITORY}/releases?per_page=100" --jq "
    [.[] | select(.draft | not) | select(.tag_name | test(\"^v[0-9]+[.][0-9]+[.][0-9]+(-(alpha|beta|rc)[.][0-9]+)?$\"))
    | select(any(.assets[]; .name == \"${asset}\"))]
    | max_by(.published_at) | .tag_name // empty")"
if [ -z "${tag}" ]; then
    without_packages "None of the last 100 releases has an apt repository"
fi

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
gh release download "${tag}" --repo "${GITHUB_REPOSITORY}" --pattern "${asset}" --dir "${work}"
gh attestation verify "${work}/${asset}" --repo "${GITHUB_REPOSITORY}" --source-ref "refs/tags/${tag}" \
    --signer-workflow "${GITHUB_REPOSITORY}/.github/workflows/release.yml"
mkdir "${work}/apt"
tar -xzf "${work}/${asset}" -C "${work}/apt" --no-same-owner

gpg --batch --dearmor < "${keyring}" > "${work}/keyring.gpg"
for suite in stable testing; do
    gpgv --keyring "${work}/keyring.gpg" "${work}/apt/dists/${suite}/InRelease"
done

[ ! -e "${out}" ] || { echo "error: ${out} exists" >&2; exit 1; }
cp -R "${work}/apt" "${out}"
echo "Added the apt repository of ${tag}."
