#!/usr/bin/env bash
# Merge single-platform OCI image layout tarballs (docker buildx `--output type=oci`, one per
# architecture) into one OCI layout tarball whose root is a multi-platform image index.
#
# Usage: merge-oci-layouts.sh OUTPUT.tar INPUT.tar [INPUT.tar...]
#
# Each input root must be an image index, which is what buildx writes when attestations (SBOM,
# provenance) are enabled: one image manifest plus its attestation manifest. The output index
# lists the children of every input index, so the attestation manifests keep pointing at their
# platform manifest (`vnd.docker.reference.digest`), exactly as a multi-platform buildx build
# would. Blobs are content addressed, so layouts are merged by copying them side by side.
#
# Environment:
#   EXPECTED_PLATFORMS  optional, space separated `os/arch` list the merged index must contain
#                       exactly (attestation manifests, `unknown/unknown`, are not counted)
set -euo pipefail

if [ "$#" -lt 2 ]; then
    echo "usage: $0 OUTPUT.tar INPUT.tar [INPUT.tar...]" >&2
    exit 2
fi

output="$1"
shift

index_type="application/vnd.oci.image.index.v1+json"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
layout="${work}/layout"
mkdir -p "${layout}/blobs/sha256"
printf '{"imageLayoutVersion":"1.0.0"}' >"${layout}/oci-layout"

children='[]'
annotations='null'
for archive in "$@"; do
    src="${work}/src"
    rm -rf "${src}"
    mkdir -p "${src}"
    tar -xf "${archive}" -C "${src}"

    root="$(jq -er '[.manifests[].digest] | unique |
        if length == 1 then .[0] else error("expected exactly one root manifest") end' \
        "${src}/index.json")"
    root_blob="${src}/blobs/${root/://}"
    if ! jq -e --arg t "${index_type}" '.mediaType == $t' "${root_blob}" >/dev/null; then
        echo "::error::${archive}: root ${root} is not an image index (were attestations disabled?)"
        exit 1
    fi
    echo "${archive}: root ${root}"
    jq -r '.manifests[] | "  \(.digest) \(.platform.os // "?")/\(.platform.architecture // "?")"' \
        "${root_blob}"

    cp -f "${src}"/blobs/sha256/* "${layout}/blobs/sha256/"
    children="$(jq -c --argjson acc "${children}" '$acc + .manifests' "${root_blob}")"
    if [ "${annotations}" = "null" ]; then
        annotations="$(jq -c '.annotations // null' "${root_blob}")"
    fi
done

platforms="$(jq -r '[.[] | .platform | select(. != null) | "\(.os)/\(.architecture)" |
    select(. != "unknown/unknown")] | sort | join(" ")' <<<"${children}")"
duplicates="$(jq -r '[.[] | .platform | select(. != null) | "\(.os)/\(.architecture)" |
    select(. != "unknown/unknown")] | group_by(.) | map(select(length > 1) | .[0]) | join(" ")' \
    <<<"${children}")"
if [ -n "${duplicates}" ]; then
    echo "::error::platforms present more than once: ${duplicates}"
    exit 1
fi
if [ -n "${EXPECTED_PLATFORMS:-}" ]; then
    expected="$(tr ' ' '\n' <<<"${EXPECTED_PLATFORMS}" | sed '/^$/d' | sort | paste -sd ' ')"
    if [ "${platforms}" != "${expected}" ]; then
        echo "::error::merged platforms '${platforms}' differ from the expected '${expected}'"
        exit 1
    fi
fi

index="${work}/index-blob.json"
jq -cn --arg t "${index_type}" --argjson m "${children}" --argjson a "${annotations}" \
    '{schemaVersion: 2, mediaType: $t, manifests: $m} + (if $a == null then {} else {annotations: $a} end)' |
    tr -d '\n' >"${index}"
digest="sha256:$(sha256sum "${index}" | cut -d' ' -f1)"
size="$(stat -c %s "${index}")"
mv "${index}" "${layout}/blobs/sha256/${digest#sha256:}"

jq -cn --arg t "${index_type}" --arg d "${digest}" --argjson s "${size}" \
    '{schemaVersion: 2, mediaType: $t, manifests: [{mediaType: $t, digest: $d, size: $s}]}' \
    >"${layout}/index.json"

tar -cf "${output}" -C "${layout}" oci-layout index.json blobs
echo "Merged ${#} layouts into ${output}: ${digest} (${platforms})"
