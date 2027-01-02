#!/usr/bin/env bash
# Validate the server configuration produced by every Helm chart value set with the
# server's own parser: `kubidmd configtest` in the server image.
#
# For each charts/kubidm/ci/*-values.yaml the chart is rendered and the container is
# started the way the StatefulSet starts it: same user/group, read-only root
# filesystem, the generated server.toml at /config (or, for value sets that bring
# their own configuration, ci/upstream-server.toml at /config or /data/server.toml),
# a certificate at /tls when the StatefulSet mounts one, the metrics token at
# /metrics-token, the backup encryption secret at /backup-encryption, the previous ones
# at /backup-encryption-previous and the branding images at /branding when mounted, and
# every literal environment variable of the pod.
#
#   KUBIDM_SERVER_IMAGE  image to test (default ghcr.io/pando85/kubidmd:devel)
#   CHART                chart directory (default charts/kubidm)
set -Eeuo pipefail

IMAGE="${KUBIDM_SERVER_IMAGE:-ghcr.io/pando85/kubidmd:devel}"
CHART="${CHART:-charts/kubidm}"
SAMPLE_CONFIG="${CHART}/ci/upstream-server.toml"
RELEASE=ci

for tool in helm yq docker openssl; do
    command -v "${tool}" >/dev/null || {
        echo "${tool} is required" >&2
        exit 1
    }
done

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/helm-configtest.XXXXXX")"
trap 'rm -rf "${WORK_DIR}" 2>/dev/null || true' EXIT

# One self-signed certificate for every run, as tls.existingSecret, cert-manager or the
# chart's own self-signed Secret would provide.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj "/CN=idm.example.com" -keyout "${WORK_DIR}/tls.key" -out "${WORK_DIR}/tls.crt" 2>/dev/null
chmod 0444 "${WORK_DIR}/tls.key" "${WORK_DIR}/tls.crt"

failed=0
for values in "${CHART}"/ci/*-values.yaml; do
    name="$(basename "${values}" -values.yaml)"
    run_dir="${WORK_DIR}/${name}"
    mkdir -p "${run_dir}/data" "${run_dir}/config" "${run_dir}/metrics-token"
    chmod 0777 "${run_dir}/data"
    echo "::group::configtest ${values}"

    helm template "${RELEASE}" "${CHART}" -f "${values}" >"${run_dir}/rendered.yaml"
    sts() { yq e "select(.kind == \"StatefulSet\") | $1" "${run_dir}/rendered.yaml"; }
    mounted() { [[ -n "$(sts ".spec.template.spec.containers[0].volumeMounts[] | select(.mountPath == \"$1\") | .name")" ]]; }

    yq e "select(.kind == \"ConfigMap\" and .metadata.name == \"${RELEASE}-kubidm-config\") | .data[\"server.toml\"]" \
        "${run_dir}/rendered.yaml" >"${run_dir}/config/server.toml"
    if [[ ! -s "${run_dir}/config/server.toml" ]]; then
        if mounted /config; then
            echo "configuration from an existing ConfigMap: using ${SAMPLE_CONFIG}"
            cp "${SAMPLE_CONFIG}" "${run_dir}/config/server.toml"
        else
            echo "configuration from the volume: using ${SAMPLE_CONFIG} as /data/server.toml"
            cp "${SAMPLE_CONFIG}" "${run_dir}/data/server.toml"
        fi
    fi
    for toml in "${run_dir}/config/server.toml" "${run_dir}/data/server.toml"; do
        if [[ -s "${toml}" ]]; then
            chmod 0444 "${toml}"
            echo "--- ${toml#"${run_dir}"}"
            cat "${toml}"
        fi
    done

    args=(
        --rm
        --read-only
        --tmpfs /tmp
        --user "$(sts '.spec.template.spec.securityContext.runAsUser'):$(sts '.spec.template.spec.securityContext.runAsGroup')"
        --mount "type=bind,src=${run_dir}/data,dst=/data"
    )
    if mounted /config; then
        args+=(--mount "type=bind,src=${run_dir}/config,dst=/config,readonly")
    fi
    if mounted /tls; then
        args+=(--mount "type=bind,src=${WORK_DIR}/tls.crt,dst=/tls/tls.crt,readonly")
        args+=(--mount "type=bind,src=${WORK_DIR}/tls.key,dst=/tls/tls.key,readonly")
    fi
    if mounted /metrics-token; then
        echo "configtest-metrics-token" >"${run_dir}/metrics-token/token"
        chmod 0444 "${run_dir}/metrics-token/token"
        args+=(--mount "type=bind,src=${run_dir}/metrics-token,dst=/metrics-token,readonly")
    fi
    if mounted /backup-encryption; then
        mkdir -p "${run_dir}/backup-encryption"
        echo "configtest backup encryption secret" >"${run_dir}/backup-encryption/secret"
        chmod 0444 "${run_dir}/backup-encryption/secret"
        args+=(--mount "type=bind,src=${run_dir}/backup-encryption,dst=/backup-encryption,readonly")
    fi
    if mounted /backup-encryption-previous; then
        mkdir -p "${run_dir}/backup-encryption-previous"
        while IFS= read -r file; do
            echo "configtest previous secret ${file}" >"${run_dir}/backup-encryption-previous/${file}"
            chmod 0444 "${run_dir}/backup-encryption-previous/${file}"
        done < <(sts '.spec.template.spec.volumes[] | select(.name == "backup-encryption-previous") | .projected.sources[].secret.items[].path')
        args+=(--mount "type=bind,src=${run_dir}/backup-encryption-previous,dst=/backup-encryption-previous,readonly")
    fi
    if mounted /branding; then
        mkdir -p "${run_dir}/branding"
        while IFS= read -r image; do
            echo '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>' >"${run_dir}${image}"
        done < <(sts '.spec.template.spec.containers[0].env[] | select(has("value")) | .value | select(test("^/branding/"))')
        args+=(--mount "type=bind,src=${run_dir}/branding,dst=/branding,readonly")
    fi
    while IFS= read -r env; do
        [[ -n "${env}" ]] && args+=(-e "${env}")
    done < <(sts '.spec.template.spec.containers[0].env[] | select(has("value")) | .name + "=" + .value')

    if docker run "${args[@]}" "${IMAGE}" /sbin/kubidmd configtest; then
        echo "PASS: ${values}"
    else
        echo "::error file=${values}::kubidmd configtest failed for ${values}"
        failed=1
    fi
    echo "::endgroup::"
done

exit "${failed}"
