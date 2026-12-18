#!/usr/bin/env bash
# Push an OCI image layout tarball (docker buildx `--output type=oci`) to a registry, tag it and
# print its digest to $GITHUB_OUTPUT.
#
# Environment:
#   ARCHIVE            path to the OCI layout tarball
#   IMAGE              image name without tag, e.g. ghcr.io/pando85/kubidmd
#   TAGS               whitespace/comma separated tags; full references (image:tag) are accepted
#   REGISTRY_USERNAME  registry user
#   REGISTRY_PASSWORD  registry password/token
#
# Why the retries: BuildKit emits OCI 1.1 attestation manifests (SBOM/provenance) whose `subject`
# points at the platform manifest. GHCR does not implement the referrers API, so oras falls back to
# the referrers tag schema, and GHCR's manifest store is eventually consistent: a manifest pushed a
# moment earlier (the subject, a child of the index or the index itself) can briefly answer 404.
# oras then aborts with "Error response from registry: sha256:...: not found". Every step below is
# idempotent (existing blobs/manifests are skipped), so retrying with backoff converges.
set -euo pipefail

: "${ARCHIVE:?}" "${IMAGE:?}" "${TAGS:?}" "${REGISTRY_USERNAME:?}" "${REGISTRY_PASSWORD:?}"

retry() {
    local attempt=1 max_attempts=6 delay=5
    until "$@"; do
        if [ "${attempt}" -ge "${max_attempts}" ]; then
            echo "::error::command failed after ${attempt} attempts: $*"
            return 1
        fi
        echo "::warning::attempt ${attempt}/${max_attempts} failed, retrying in ${delay}s: $*"
        sleep "${delay}"
        attempt=$((attempt + 1))
        delay=$((delay * 2))
    done
}

registry="${IMAGE%%/*}"
printf '%s' "${REGISTRY_PASSWORD}" |
    oras login --username "${REGISTRY_USERNAME}" --password-stdin "${registry}"

# All refs in the layout point at the same root (image index), whatever tags it was built with.
digest="$(tar -xOf "${ARCHIVE}" index.json |
    jq -er '[.manifests[].digest] | unique |
        if length == 1 then .[0] else error("expected exactly one root manifest") end')"
echo "Pushing ${IMAGE}@${digest}"

# Push the whole graph by digest first (one node at a time so a referrer is never pushed in
# parallel with its subject), wait until the root is readable, then move the tags.
retry oras copy --concurrency 1 --from-oci-layout "${ARCHIVE}@${digest}" "${IMAGE}@${digest}"
retry oras manifest fetch --descriptor "${IMAGE}@${digest}" >/dev/null

tags=()
for ref in ${TAGS//,/ }; do
    tags+=("${ref##*:}")
done
if [ "${#tags[@]}" -eq 0 ]; then
    echo "::error::no tags to push"
    exit 1
fi
retry oras tag "${IMAGE}@${digest}" "${tags[@]}"

echo "digest=${digest}" >>"${GITHUB_OUTPUT}"
{
    echo "### ${IMAGE}"
    echo
    echo "- Digest: \`${digest}\`"
    echo "- Tags: ${tags[*]}"
} >>"${GITHUB_STEP_SUMMARY}"
