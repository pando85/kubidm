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

if [ ! -f "${keyring}" ]; then
    echo "There is no signing key yet, so there is no apt repository."
    exit 0
fi

# Each archive has all the releases that the repository keeps, so the last one published counts.
tag="$(gh api "repos/${GITHUB_REPOSITORY}/releases?per_page=100" --jq "
    [.[] | select(.draft | not) | select(any(.assets[]; .name == \"${asset}\"))]
    | max_by(.published_at) | .tag_name // empty")"
if [ -z "${tag}" ]; then
    echo "No release has an apt repository yet."
    exit 0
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
