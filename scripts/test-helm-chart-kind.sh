#!/usr/bin/env bash
# End-to-end test of the Helm chart (charts/kubidm) on a Kubernetes cluster, run in CI
# on kind (.github/workflows/helm-kind.yml). It needs a disposable cluster: it creates
# and leaves namespaces behind. Do not point it at a cluster you care about.
#
#   1. Fresh install: install the chart with its defaults (generated server.toml,
#      self-signed certificate, volumeClaimTemplate), wait until ready, run `helm test`,
#      recover the admin account through the admin socket, then upgrade with a changed
#      setting and check that the rollout happens and the certificate is kept.
#   2. Upgrade from Kanidm: deploy upstream Kanidm 1.12 with plain manifests the way the
#      upstream container is documented (server.toml and certificates in the /data PVC,
#      domain and origin in KANIDM_* variables), seed data with the upstream CLI, stop
#      it and install the chart on the same PVC (existingClaim + fromPersistentVolume).
#      The data must be there and the upstream CLI must log in with the old password.
#
# Requires kubectl (current context = the test cluster), helm, docker and jq.
#
#   KUBIDM_IMAGE_REPOSITORY  chart image.repository (default ghcr.io/pando85/kubidmd)
#   KUBIDM_IMAGE_TAG         chart image.tag (default devel)
#   KANIDM_SERVER_IMAGE      upstream server image (default docker.io/kanidm/server:1.12.4)
#   KANIDM_TOOLS_IMAGE       upstream CLI image (default docker.io/kanidm/tools:1.12.4)
#   ARTIFACT_DIR             where diagnostics are written on failure (default ./helm-kind-artifacts)
set -Eeuo pipefail

CHART="${CHART:-charts/kubidm}"
KUBIDM_IMAGE_REPOSITORY="${KUBIDM_IMAGE_REPOSITORY:-ghcr.io/pando85/kubidmd}"
KUBIDM_IMAGE_TAG="${KUBIDM_IMAGE_TAG:-devel}"
KANIDM_SERVER_IMAGE="${KANIDM_SERVER_IMAGE:-docker.io/kanidm/server:1.12.4}"
KANIDM_TOOLS_IMAGE="${KANIDM_TOOLS_IMAGE:-docker.io/kanidm/tools:1.12.4}"
ARTIFACT_DIR="${ARTIFACT_DIR:-${PWD}/helm-kind-artifacts}"
TIMEOUT="${TIMEOUT:-10m}"

FRESH_NS=kubidm-fresh
MIGRATION_NS=kanidm-migration
DOMAIN=idm.kind.test
ORIGIN="https://${DOMAIN}:8443"
GROUP=kind_migration_group
PERSON=kind_migration_user

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/helm-kind.XXXXXX")"
PORT_FORWARD_PID=""
mkdir -p "${ARTIFACT_DIR}"

log() { echo "[helm-kind] $*"; }
phase() { echo; echo "=== $* ==="; }

dump_diagnostics() {
    local ns
    log "collecting diagnostics in ${ARTIFACT_DIR}"
    kubectl get all,pvc,pv,configmap,secret -A -o wide >"${ARTIFACT_DIR}/resources.txt" 2>&1 || true
    kubectl get events -A --sort-by=.lastTimestamp >"${ARTIFACT_DIR}/events.txt" 2>&1 || true
    for ns in "${FRESH_NS}" "${MIGRATION_NS}"; do
        kubectl -n "${ns}" describe pods >"${ARTIFACT_DIR}/${ns}-describe.txt" 2>&1 || true
        for pod in $(kubectl -n "${ns}" get pods -o name 2>/dev/null); do
            kubectl -n "${ns}" logs --all-containers --prefix "${pod}" \
                >"${ARTIFACT_DIR}/${ns}-${pod#pod/}.log" 2>&1 || true
            kubectl -n "${ns}" logs --all-containers --prefix --previous "${pod}" \
                >"${ARTIFACT_DIR}/${ns}-${pod#pod/}.previous.log" 2>/dev/null || true
        done
    done
    tail -n 60 "${ARTIFACT_DIR}"/*.log 2>/dev/null || true
}

stop_port_forward() {
    if [[ -n "${PORT_FORWARD_PID}" ]]; then
        kill "${PORT_FORWARD_PID}" 2>/dev/null || true
        wait "${PORT_FORWARD_PID}" 2>/dev/null || true
        PORT_FORWARD_PID=""
    fi
}

on_exit() {
    local rc=$?
    stop_port_forward
    if [[ ${rc} -ne 0 ]]; then
        echo "::error::helm chart kind test failed (exit ${rc})"
        dump_diagnostics
    fi
    rm -rf "${WORK_DIR}"
}
trap on_exit EXIT

# port_forward <namespace> <service> <local port>
port_forward() {
    stop_port_forward
    kubectl -n "$1" port-forward "svc/$2" "$3:8443" >"${ARTIFACT_DIR}/port-forward-$1.log" 2>&1 &
    PORT_FORWARD_PID=$!
    for _ in $(seq 1 30); do
        if curl -fsk -o /dev/null "https://127.0.0.1:$3/status"; then
            return 0
        fi
        sleep 1
    done
    echo "port-forward to $1/$2 did not come up" >&2
    return 1
}

# Upstream kanidm CLI from the tools image, against a port-forwarded server.
TOKENS="${WORK_DIR}/tokens"
# shellcheck source=scripts/container-pull-lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/container-pull-lib.sh"
ensure_image "${KANIDM_TOOLS_IMAGE}"
kanidm_cli() {
    local url="$1"
    shift
    docker run --rm --network host \
        --mount "type=bind,src=${TOKENS},dst=/root/.cache/kanidm_tokens" \
        "${KANIDM_TOOLS_IMAGE}" kanidm -H "${url}" --accept-invalid-certs --skip-hostname-verification "$@" </dev/null
}

# ---------------------------------------------------------------------------
phase "1. fresh install of ${KUBIDM_IMAGE_REPOSITORY}:${KUBIDM_IMAGE_TAG}"
# ---------------------------------------------------------------------------
helm install kubidm "${CHART}" --namespace "${FRESH_NS}" --create-namespace \
    --set "image.repository=${KUBIDM_IMAGE_REPOSITORY}" \
    --set "image.tag=${KUBIDM_IMAGE_TAG}" \
    --set "domain=${DOMAIN}" \
    --set ldap.enabled=true \
    --wait --timeout "${TIMEOUT}"
kubectl -n "${FRESH_NS}" get pods -o wide
helm test kubidm --namespace "${FRESH_NS}" --timeout 5m

# Probes hit /healthz and /readyz; check that the server serves them as the chart expects.
port_forward "${FRESH_NS}" kubidm 18443
curl -fsSk https://127.0.0.1:18443/healthz | tee "${ARTIFACT_DIR}/fresh-healthz.json"
echo
curl -fsSk https://127.0.0.1:18443/readyz | tee "${ARTIFACT_DIR}/fresh-readyz.json"
echo
stop_port_forward

# The admin socket lives in /data: it must work with the read-only root filesystem.
kubectl -n "${FRESH_NS}" exec kubidm-0 -- kubidmd scripting recover-account admin \
    | jq -e 'select(.status == "ok") | .output | length > 0' >/dev/null

log "upgrade with a changed setting: the config checksum must roll the pod, the certificate must be kept"
cert_before="$(kubectl -n "${FRESH_NS}" get secret kubidm-tls -o jsonpath='{.data.tls\.crt}')"
uid_before="$(kubectl -n "${FRESH_NS}" get pod kubidm-0 -o jsonpath='{.metadata.uid}')"
helm upgrade kubidm "${CHART}" --namespace "${FRESH_NS}" --reuse-values \
    --set config.logLevel=debug \
    --wait --timeout "${TIMEOUT}"
kubectl -n "${FRESH_NS}" rollout status statefulset/kubidm --timeout "${TIMEOUT}"
uid_after="$(kubectl -n "${FRESH_NS}" get pod kubidm-0 -o jsonpath='{.metadata.uid}')"
cert_after="$(kubectl -n "${FRESH_NS}" get secret kubidm-tls -o jsonpath='{.data.tls\.crt}')"
[[ "${uid_before}" != "${uid_after}" ]] || {
    echo "the pod was not replaced after a configuration change" >&2
    exit 1
}
[[ "${cert_before}" == "${cert_after}" ]] || {
    echo "the self-signed certificate changed on upgrade" >&2
    exit 1
}
helm test kubidm --namespace "${FRESH_NS}" --timeout 5m
log "fresh install: OK"

# ---------------------------------------------------------------------------
phase "2. upgrade from Kanidm (${KANIDM_SERVER_IMAGE}) on the same PVC"
# ---------------------------------------------------------------------------
kubectl create namespace "${MIGRATION_NS}"
kubectl -n "${MIGRATION_NS}" apply -f - <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: kanidm-data
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 1Gi
---
# Upstream examples/server_container.toml; domain and origin come from KANIDM_* variables.
apiVersion: v1
kind: ConfigMap
metadata:
  name: kanidm-bootstrap
data:
  server.toml: |
    version = "2"
    bindaddress = "0.0.0.0:8443"
    db_path = "/data/kanidm.db"
    tls_chain = "/data/chain.pem"
    tls_key = "/data/key.pem"

    [online_backup]
    path = "/data/kanidm/backups/"
    schedule = "00 22 * * *"
---
# Evaluation quickstart: put server.toml in the volume, then kanidmd cert-generate.
apiVersion: batch/v1
kind: Job
metadata:
  name: kanidm-bootstrap
spec:
  backoffLimit: 0
  template:
    spec:
      restartPolicy: Never
      initContainers:
        - name: server-toml
          image: docker.io/library/busybox:1.37
          command: [cp, /bootstrap/server.toml, /data/server.toml]
          volumeMounts:
            - { name: data, mountPath: /data }
            - { name: bootstrap, mountPath: /bootstrap }
      containers:
        - name: cert-generate
          image: ${KANIDM_SERVER_IMAGE}
          command: [/sbin/kanidmd, cert-generate]
          env:
            - { name: KANIDM_DOMAIN, value: "${DOMAIN}" }
            - { name: KANIDM_ORIGIN, value: "${ORIGIN}" }
          volumeMounts:
            - { name: data, mountPath: /data }
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: kanidm-data
        - name: bootstrap
          configMap:
            name: kanidm-bootstrap
---
apiVersion: v1
kind: Service
metadata:
  name: kanidm
spec:
  selector:
    app: kanidm
  ports:
    - { name: https, port: 8443, targetPort: 8443 }
EOF
kubectl -n "${MIGRATION_NS}" wait --for=condition=complete job/kanidm-bootstrap --timeout "${TIMEOUT}"

kubectl -n "${MIGRATION_NS}" apply -f - <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: kanidm
spec:
  replicas: 1
  strategy:
    type: Recreate
  selector:
    matchLabels:
      app: kanidm
  template:
    metadata:
      labels:
        app: kanidm
    spec:
      containers:
        - name: kanidmd
          image: ${KANIDM_SERVER_IMAGE}
          env:
            - { name: KANIDM_DOMAIN, value: "${DOMAIN}" }
            - { name: KANIDM_ORIGIN, value: "${ORIGIN}" }
          ports:
            - { name: https, containerPort: 8443 }
          readinessProbe:
            httpGet: { path: /status, port: https, scheme: HTTPS }
            periodSeconds: 5
          volumeMounts:
            - { name: data, mountPath: /data }
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: kanidm-data
EOF
kubectl -n "${MIGRATION_NS}" rollout status deployment/kanidm --timeout "${TIMEOUT}"

log "seed data with the upstream CLI"
idm_admin_pw="$(kubectl -n "${MIGRATION_NS}" exec deploy/kanidm -- kanidmd scripting recover-account idm_admin \
    | jq -er 'select(.status == "ok") | .output')"
echo '{}' >"${TOKENS}"
chmod 666 "${TOKENS}"
port_forward "${MIGRATION_NS}" kanidm 18444
KANIDM_URL=https://127.0.0.1:18444
kanidm_cli "${KANIDM_URL}" login -D idm_admin --password "${idm_admin_pw}"
kanidm_cli "${KANIDM_URL}" -D idm_admin group create "${GROUP}"
kanidm_cli "${KANIDM_URL}" -D idm_admin person create "${PERSON}" "Kind Migration User"
kanidm_cli "${KANIDM_URL}" -D idm_admin group add-members "${GROUP}" "${PERSON}"
kanidm_cli "${KANIDM_URL}" -D idm_admin -o json group get "${GROUP}" | tee "${WORK_DIR}/group-before.json"
group_uuid="$(jq -er '.attrs.uuid[0]' "${WORK_DIR}/group-before.json")"
log "seeded group ${GROUP} (${group_uuid}) with member ${PERSON}"
stop_port_forward

log "stop Kanidm"
kubectl -n "${MIGRATION_NS}" scale deployment/kanidm --replicas 0
for _ in $(seq 1 60); do
    [[ -z "$(kubectl -n "${MIGRATION_NS}" get pods -l app=kanidm -o name)" ]] && break
    sleep 5
done
[[ -z "$(kubectl -n "${MIGRATION_NS}" get pods -l app=kanidm -o name)" ]]

log "install the chart on the Kanidm PVC"
# local-path volumes (kind) do not support fsGroup: run as root like the upstream image,
# as values.yaml and the migration guide document for such volume drivers.
cat >"${WORK_DIR}/migration-values.yaml" <<EOF
image:
  repository: ${KUBIDM_IMAGE_REPOSITORY}
  tag: ${KUBIDM_IMAGE_TAG}
persistence:
  existingClaim: kanidm-data
config:
  fromPersistentVolume: true
env:
  - name: KANIDM_DOMAIN
    value: "${DOMAIN}"
  - name: KANIDM_ORIGIN
    value: "${ORIGIN}"
podSecurityContext:
  runAsUser: 0
  runAsGroup: 0
  runAsNonRoot: false
  seccompProfile:
    type: RuntimeDefault
EOF
helm install kubidm "${CHART}" --namespace "${MIGRATION_NS}" \
    -f "${WORK_DIR}/migration-values.yaml" \
    --wait --timeout "${TIMEOUT}"
kubectl -n "${MIGRATION_NS}" get pods -o wide
helm test kubidm --namespace "${MIGRATION_NS}" --timeout 5m

log "verify the Kanidm data with the upstream CLI and the pre-migration password"
echo '{}' >"${TOKENS}"
port_forward "${MIGRATION_NS}" kubidm 18445
KUBIDM_URL=https://127.0.0.1:18445
kanidm_cli "${KUBIDM_URL}" login -D idm_admin --password "${idm_admin_pw}"
kanidm_cli "${KUBIDM_URL}" -D idm_admin -o json group get "${GROUP}" | tee "${WORK_DIR}/group-after.json"
[[ "$(jq -er '.attrs.uuid[0]' "${WORK_DIR}/group-after.json")" == "${group_uuid}" ]] || {
    echo "group ${GROUP} has a different uuid after the migration" >&2
    exit 1
}
jq -e --arg p "${PERSON}" '.attrs.member | any(startswith($p + "@"))' "${WORK_DIR}/group-after.json" >/dev/null || {
    echo "${PERSON} is no longer a member of ${GROUP}" >&2
    exit 1
}
stop_port_forward

# The legacy command name keeps working in the chart's pod.
kubectl -n "${MIGRATION_NS}" exec kubidm-0 -- kanidmd scripting recover-account admin \
    | jq -e 'select(.status == "ok") | .output | length > 0' >/dev/null
log "upgrade from Kanidm: OK"
