#!/usr/bin/env bash
# Kanidm -> Kubidm container image swap ("drop-in contract") end-to-end test.
#
# An operator running upstream Kanidm 1.12.x in containers must be able to
# replace the upstream images with the Kubidm images and change NOTHING else:
# same /data volume, unchanged /data/server.toml, same KANIDM_* environment,
# same docker run arguments/command, same healthcheck, same `docker exec`
# administration commands and the same upstream clients.
#
# Flow:
#   1. Upstream baseline: deploy docker.io/kanidm/server as documented
#      (evaluation quickstart / server configuration chapters of the 1.12 book),
#      seed realistic data with the upstream tools image and record baselines.
#      Every baseline step is fatal: if the upstream->upstream run is not green
#      the test itself is broken.
#   2. Swap: stop the container and start KUBIDM_SERVER_IMAGE with the identical
#      docker run argument array. Verify health, admin commands, data, logins,
#      API tokens, OAuth2/OIDC, LDAP and RADIUS. These checks are non-fatal so a
#      single run reports every gap.
#   3. Restart once more with the explicit documented command and re-verify.
#   4. Tools/RADIUS image swap: run the Kubidm tools/radius images with exactly
#      the arguments, mounts and environment used for the upstream images.
#
# Every input is overridable through the environment, see the CONFIG section.
# Run "upstream -> upstream" to validate the test itself:
#   KUBIDM_SERVER_IMAGE=docker.io/kanidm/server:1.12.4 \
#   KUBIDM_TOOLS_IMAGE=docker.io/kanidm/tools:1.12.4 \
#   KUBIDM_RADIUS_IMAGE=docker.io/kanidm/radius:1.12.4 \
#   scripts/test-kanidm-image-swap.sh

set -Eeuo pipefail
# shellcheck source=scripts/container-pull-lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/container-pull-lib.sh"
# Keep the original stdout/stderr: setup steps redirect into setup.log and the
# error handler must still reach the console.
exec 3>&1 4>&2

# ----------------------------------------------------------------------------
# CONFIG
# ----------------------------------------------------------------------------
UPSTREAM_SERVER_IMAGE="${UPSTREAM_SERVER_IMAGE:-docker.io/kanidm/server:1.12.4}"
UPSTREAM_TOOLS_IMAGE="${UPSTREAM_TOOLS_IMAGE:-docker.io/kanidm/tools:1.12.4}"
UPSTREAM_RADIUS_IMAGE="${UPSTREAM_RADIUS_IMAGE:-docker.io/kanidm/radius:1.12.4}"
KUBIDM_SERVER_IMAGE="${KUBIDM_SERVER_IMAGE:-kubidm/server:devel}"
KUBIDM_TOOLS_IMAGE="${KUBIDM_TOOLS_IMAGE:-kubidm/tools:devel}"
KUBIDM_RADIUS_IMAGE="${KUBIDM_RADIUS_IMAGE:-kubidm/radius:devel}"
# Image providing ldapsearch. If unset, one is built from LDAP_CLIENT_BASE_IMAGE.
LDAP_CLIENT_IMAGE="${LDAP_CLIENT_IMAGE:-}"
LDAP_CLIENT_BASE_IMAGE="${LDAP_CLIENT_BASE_IMAGE:-docker.io/library/alpine:3.22}"
SWAP_DOMAIN="${SWAP_DOMAIN:-idm.swap.test}"
# always | missing | never
PULL_POLICY="${PULL_POLICY:-missing}"
ENABLE_LDAP="${ENABLE_LDAP:-1}"
ENABLE_RADIUS="${ENABLE_RADIUS:-1}"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-180}"
# Keep containers, volume, network and work dir after the run (debugging).
KEEP_ENV="${KEEP_ENV:-0}"
WORK_DIR="${WORK_DIR:-}"
ARTIFACT_DIR="${ARTIFACT_DIR:-}"
# Diagnostics only: when the swapped server does not start with the identical
# docker run arguments, retry with this command (e.g. "/sbin/kubidmd server")
# and with every KANIDM_* server variable duplicated under this prefix (e.g.
# "KUBIDM_"), so the remaining checks still report the gaps behind the first
# one. The start failure itself is still recorded as FAIL.
SERVER_FALLBACK_CMD="${SERVER_FALLBACK_CMD:-}"
SERVER_FALLBACK_ENV_PREFIX="${SERVER_FALLBACK_ENV_PREFIX:-}"

ORIGIN="https://${SWAP_DOMAIN}:8443"
LDAP_URI="ldaps://${SWAP_DOMAIN}:3636"
BASE_DN="dc=${SWAP_DOMAIN//./,dc=}"

DEMO_USER="demo_user"
DEMO_USER_PW="Swap-Test-Demo-User-Pw-91827-q"
DEMO_UNIX_PW="Swap-Test-Unix-Pw-55621-xk"
DEMO_SSH_KEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF+yF/WzWp0Xt7pC4o3zwg65lOi0/isjNED62k9oHhFX demo@swap.test"
DEMO_GROUP="demo_group"
DEMO_SVC="demo_svc"
DEMO_RP="demo_rp"
DEMO_RP_CLIENTS="demo_rp_clients"
RADIUS_GROUP="radius_access_allowed"
RADIUS_NAS_SECRET="testing123"
RADIUS_VLAN="10"

RUN_ID="kis-$(date +%s)-$$"
NET="${RUN_ID}-net"
VOL="${RUN_ID}-data"
SERVER="${RUN_ID}-server"
LABEL="io.kubidm.image-swap-test=${RUN_ID}"

if [[ -z "${WORK_DIR}" ]]; then
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kanidm-image-swap.XXXXXX")"
fi
mkdir -p "${WORK_DIR}"
WORK_DIR="$(cd "${WORK_DIR}" && pwd)"
if [[ -z "${ARTIFACT_DIR}" ]]; then
    ARTIFACT_DIR="${WORK_DIR}/artifacts"
fi
mkdir -p "${ARTIFACT_DIR}/checks" "${ARTIFACT_DIR}/containers"
ARTIFACT_DIR="$(cd "${ARTIFACT_DIR}" && pwd)"
STATE="${WORK_DIR}/state"
BASE="${STATE}/baseline"
CLI_DIR="${WORK_DIR}/cli"
CA="${WORK_DIR}/ca.pem"
CLIENT_CONFIG="${CLI_DIR}/client.toml"
RADIUS_DATA_DIR="${WORK_DIR}/radius-data"
SETUP_LOG="${ARTIFACT_DIR}/setup.log"
mkdir -p "${STATE}" "${BASE}" "${CLI_DIR}"
: >"${SETUP_LOG}"

HTTPS_PORT=""
SERVER_UP=0
START_EXTRA_ARGS=()
CURRENT_STEP="init"
CHECK_NO=0
CHECK_LOG=""
PASSES=0
FAILS=0
SKIPS=0
RESULTS_FILE="${ARTIFACT_DIR}/results.tsv"
: >"${RESULTS_FILE}"

# The documented server environment: settings the operator keeps in KANIDM_*
# variables instead of server.toml (honoured by kanidmd 1.12 via clap env).
SERVER_ENV=(
    -e "KANIDM_DOMAIN=${SWAP_DOMAIN}"
    -e "KANIDM_ORIGIN=${ORIGIN}"
    -e "KANIDM_LOG_LEVEL=info"
    -e "KANIDM_LDAPBINDADDRESS=0.0.0.0:3636"
)
# The exact docker run arguments of the deployment. Only the image changes.
SERVER_RUN_ARGS=(
    -d
    --name "${SERVER}"
    --label "${LABEL}"
    --network "${NET}"
    --network-alias "${SWAP_DOMAIN}"
    -p "127.0.0.1::8443"
    -p "127.0.0.1::3636"
    -v "${VOL}:/data"
    "${SERVER_ENV[@]}"
)
# Documented explicit command (server_configuration.md / systemd-style units).
SERVER_EXPLICIT_CMD=(/sbin/kanidmd server -c /data/server.toml)

# ----------------------------------------------------------------------------
# Output / result helpers
# ----------------------------------------------------------------------------
if [[ -t 1 ]]; then
    C_RED=$'\033[31m'
    C_GRN=$'\033[32m'
    C_YEL=$'\033[33m'
    C_BLD=$'\033[1m'
    C_RST=$'\033[0m'
else
    C_RED=""
    C_GRN=""
    C_YEL=""
    C_BLD=""
    C_RST=""
fi

log() { echo "[image-swap] $*"; }
phase() { echo; echo "${C_BLD}=== $* ===${C_RST}"; }

slugify() {
    echo "$1" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' '-' | sed -e 's/^-//' -e 's/-$//' | cut -c1-80
}

record() {
    # record <PASS|FAIL|SKIP> <name> [log-file] [reason]
    local status="$1" name="$2" logf="${3:-}" reason="${4:-}"
    printf '%s\t%s\t%s\n' "${status}" "${name}" "${logf#"${ARTIFACT_DIR}/"}" >>"${RESULTS_FILE}"
    case "${status}" in
        PASS)
            PASSES=$((PASSES + 1))
            echo "${C_GRN}PASS${C_RST}: ${name}"
            ;;
        SKIP)
            SKIPS=$((SKIPS + 1))
            echo "${C_YEL}SKIP${C_RST}: ${name} (${reason})"
            ;;
        *)
            FAILS=$((FAILS + 1))
            echo "${C_RED}FAIL${C_RST}: ${name}"
            if [[ -n "${logf}" && -s "${logf}" ]]; then
                echo "      --- last lines of ${logf#"${ARTIFACT_DIR}/"} ---"
                tail -n 25 "${logf}" | sed 's/^/      | /'
            fi
            ;;
    esac
}

# new_check_log <name>: sets CHECK_LOG (must run in the main shell).
new_check_log() {
    CHECK_NO=$((CHECK_NO + 1))
    CHECK_LOG="$(printf '%s/checks/%03d-%s.log' "${ARTIFACT_DIR}" "${CHECK_NO}" "$(slugify "$1")")"
}

# check <name> <command...>
# Runs the command in a background subshell so `set -e` applies inside it
# (errexit is disabled for functions invoked from a condition), captures its
# output into a per-check log and records PASS/FAIL without aborting the run.
check() {
    local name="$1"
    shift
    local logf rc=0
    new_check_log "${name}"
    logf="${CHECK_LOG}"
    (
        trap - ERR
        set -euo pipefail
        "$@"
    ) >"${logf}" 2>&1 </dev/null &
    wait $! || rc=$?
    if [[ "${rc}" -eq 0 ]]; then
        record PASS "${name}" "${logf}"
    else
        echo "exit code: ${rc}" >>"${logf}"
        record FAIL "${name}" "${logf}"
    fi
    return 0
}

# Like check, but skipped when the swapped server is not serving requests.
check_srv() {
    if [[ "${SERVER_UP}" -ne 1 ]]; then
        record SKIP "$1" "" "server is not serving requests"
        return 0
    fi
    check "$@"
}

# step <description> <command...>: fatal setup step (upstream baseline).
step() {
    CURRENT_STEP="$1"
    shift
    log "setup: ${CURRENT_STEP}"
    echo "### ${CURRENT_STEP}" >>"${SETUP_LOG}"
    "$@" >>"${SETUP_LOG}" 2>&1
}

dump_container_logs() {
    local c
    for c in $(docker ps -aq --filter "label=${LABEL}" 2>/dev/null); do
        local name
        name="$(docker inspect -f '{{.Name}}' "${c}" 2>/dev/null | sed 's#^/##')"
        docker logs "${c}" >"${ARTIFACT_DIR}/containers/${name}.log" 2>&1 || true
    done
}

on_error() {
    local line="$1" cmd="$2"
    # Only the main shell reports; subshells just propagate the failure.
    if [[ "${BASHPID}" != "$$" ]]; then
        exit 1
    fi
    trap - ERR
    exec 1>&3 2>&4
    echo
    echo "${C_RED}FAIL: setup step '${CURRENT_STEP}' (line ${line}: ${cmd})${C_RST}"
    echo "The upstream baseline could not be established; this is a test/environment problem, not a Kubidm gap."
    echo "--- last lines of setup.log ---"
    tail -n 60 "${SETUP_LOG}" || true
    dump_container_logs
    if docker inspect "${SERVER}" >/dev/null 2>&1; then
        echo "--- last lines of server container log ---"
        docker logs --tail 60 "${SERVER}" 2>&1 || true
    fi
    exit 2
}
trap 'on_error "${LINENO}" "${BASH_COMMAND}"' ERR

cleanup() {
    local rc=$?
    set +e
    dump_container_logs
    if [[ "${KEEP_ENV}" == "1" ]]; then
        log "KEEP_ENV=1: leaving containers (label ${LABEL}), volume ${VOL}, network ${NET} and ${WORK_DIR}"
    else
        docker ps -aq --filter "label=${LABEL}" | xargs -r docker rm -f >/dev/null 2>&1
        docker volume rm -f "${VOL}" >/dev/null 2>&1
        docker network rm "${NET}" >/dev/null 2>&1
        case "${ARTIFACT_DIR}" in
            "${WORK_DIR}"/*) ;;
            *) rm -rf "${WORK_DIR}" ;;
        esac
    fi
    log "artifacts: ${ARTIFACT_DIR}"
    exit "${rc}"
}
trap cleanup EXIT

# ----------------------------------------------------------------------------
# Docker / client helpers
# ----------------------------------------------------------------------------
# The one of container-pull-lib.sh, with PULL_POLICY.
ensure_image() {
    local image="$1"
    case "${PULL_POLICY}" in
        always) pull_image "${image}" ;;
        missing) docker image inspect "${image}" >/dev/null 2>&1 || pull_image "${image}" ;;
        never) docker image inspect "${image}" >/dev/null ;;
        *)
            echo "invalid PULL_POLICY=${PULL_POLICY}" >&2
            return 1
            ;;
    esac
}

# HTTPS client on the host, reaching the published port with the real origin
# URL (SNI, Host header and certificate name all match ORIGIN).
api() {
    curl -sS --fail-with-body --max-time 30 --cacert "${CA}" \
        --connect-to "${SWAP_DOMAIN}:8443:127.0.0.1:${HTTPS_PORT}" "$@"
}

new_tokens_file() {
    local f
    f="$(mktemp "${CLI_DIR}/tokens.XXXXXX")"
    echo '{}' >"${f}"
    chmod 666 "${f}"
    echo "${f}"
}

# tools <image> <style> <tokens-file> [extra docker args...] -- <kanidm args...>
# Runs the CLI exactly like the upstream "Tools Container" documentation:
# token cache bind mounted at /root/.cache/kanidm_tokens and the client config
# supplied in one of the documented legacy ways:
#   data-config: system config of the container profile (/data/config)
#   home-config: ~/.config/kanidm
#   env:         KANIDM_URL / KANIDM_CA_PATH
tools() {
    local image="$1" style="$2" tokens="$3"
    shift 3
    local args=(
        --rm -i
        --label "${LABEL}"
        --network "${NET}"
        --mount "type=bind,src=${CA},target=/etc/kanidm/ca.pem,readonly"
        --mount "type=bind,src=${tokens},target=/root/.cache/kanidm_tokens"
    )
    case "${style}" in
        data-config) args+=(--mount "type=bind,src=${CLIENT_CONFIG},target=/data/config,readonly") ;;
        home-config) args+=(--mount "type=bind,src=${CLIENT_CONFIG},target=/root/.config/kanidm,readonly") ;;
        env) args+=(-e "KANIDM_URL=${ORIGIN}" -e "KANIDM_CA_PATH=/etc/kanidm/ca.pem") ;;
        *)
            echo "unknown tools style ${style}" >&2
            return 1
            ;;
    esac
    while [[ $# -gt 0 && "$1" != "--" ]]; do
        args+=("$1")
        shift
    done
    [[ "${1:-}" == "--" ]] && shift
    docker run "${args[@]}" "${image}" kanidm "$@" </dev/null
}

# Upstream CLI as idm_admin; data verification always goes through the
# unmodified upstream client so it isolates server-side regressions.
ADMIN_TOKENS=""
uadm() {
    tools "${UPSTREAM_TOOLS_IMAGE}" data-config "${ADMIN_TOKENS}" -e KANIDM_NAME=idm_admin -- "$@"
}

admin_bearer() {
    jq -r '.instances[""].tokens | to_entries | map(select(.key | startswith("idm_admin"))) | .[0].value // empty' "${ADMIN_TOKENS}"
}

expect_eq() {
    # expect_eq <what> <expected> <actual>
    if [[ "$2" != "$3" ]]; then
        echo "MISMATCH ${1}: expected '${2}' got '${3}'"
        return 1
    fi
    echo "ok ${1}: ${3}"
}

expect_same_file() {
    # expect_same_file <what> <baseline> <actual>
    if ! diff -u "$2" "$3"; then
        echo "MISMATCH ${1}: baseline (-) vs current (+) above"
        return 1
    fi
    echo "ok ${1} unchanged"
}

wait_for_server() {
    # Wait until /status answers through the published port, or the container dies.
    local deadline=$((SECONDS + HEALTH_TIMEOUT))
    HTTPS_PORT=""
    while ((SECONDS < deadline)); do
        local state
        state="$(docker inspect -f '{{.State.Status}}' "${SERVER}" 2>/dev/null || echo missing)"
        if [[ "${state}" != "running" ]]; then
            echo "server container state: ${state}"
            docker inspect -f 'exit={{.State.ExitCode}} error={{.State.Error}}' "${SERVER}" 2>/dev/null || true
            docker logs --tail 40 "${SERVER}" 2>&1 || true
            return 1
        fi
        if [[ -z "${HTTPS_PORT}" ]]; then
            HTTPS_PORT="$(docker port "${SERVER}" 8443/tcp 2>/dev/null | head -n1 | sed 's/.*://')"
        fi
        if [[ -n "${HTTPS_PORT}" ]] && api "${ORIGIN}/status" 2>/dev/null | grep -qx true; then
            echo "server answers /status on 127.0.0.1:${HTTPS_PORT}"
            return 0
        fi
        sleep 1
    done
    echo "timeout after ${HEALTH_TIMEOUT}s waiting for ${ORIGIN}/status"
    docker logs --tail 40 "${SERVER}" 2>&1 || true
    return 1
}

wait_for_docker_health() {
    local deadline=$((SECONDS + HEALTH_TIMEOUT)) status
    while ((SECONDS < deadline)); do
        status="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "${SERVER}")"
        case "${status}" in
            healthy)
                echo "docker health: healthy"
                return 0
                ;;
            none)
                echo "image defines no HEALTHCHECK"
                return 1
                ;;
            unhealthy)
                echo "docker health: unhealthy"
                docker inspect -f '{{json .State.Health}}' "${SERVER}" | jq .
                return 1
                ;;
        esac
        sleep 2
    done
    echo "docker health still '${status}' after ${HEALTH_TIMEOUT}s"
    docker inspect -f '{{json .State.Health}}' "${SERVER}" | jq .
    return 1
}

start_server() {
    # start_server <tag> <image> [command...]
    local tag="$1" image="$2"
    shift 2
    echo "docker run ${SERVER_RUN_ARGS[*]} ${START_EXTRA_ARGS[*]} ${image} $*"
    docker run "${SERVER_RUN_ARGS[@]}" "${START_EXTRA_ARGS[@]}" "${image}" "$@" || return 1
    echo "${tag}" >"${STATE}/server.tag"
    wait_for_server
}

stop_server() {
    local tag
    tag="$(cat "${STATE}/server.tag" 2>/dev/null || echo server)"
    docker logs "${SERVER}" >"${ARTIFACT_DIR}/containers/server-${tag}.log" 2>&1 || true
    docker stop -t 30 "${SERVER}" >/dev/null 2>&1 || true
    docker rm -f "${SERVER}" >/dev/null 2>&1 || true
    SERVER_UP=0
    HTTPS_PORT=""
}

# start_swapped <check-name> <tag> [command...]: start the Kubidm server image
# with the identical docker run arguments; on failure optionally fall back to
# SERVER_FALLBACK_CMD/SERVER_FALLBACK_ENV_PREFIX for diagnostics.
start_swapped() {
    local name="$1" tag="$2"
    shift 2
    new_check_log "${name}"
    local logf="${CHECK_LOG}"
    START_EXTRA_ARGS=()
    if start_server "${tag}" "${KUBIDM_SERVER_IMAGE}" "$@" >"${logf}" 2>&1; then
        SERVER_UP=1
        record PASS "${name}" "${logf}"
        return 0
    fi
    record FAIL "${name}" "${logf}"
    stop_server
    if [[ -z "${SERVER_FALLBACK_CMD}" ]]; then
        return 0
    fi
    local fb_cmd=() entry
    read -r -a fb_cmd <<<"${SERVER_FALLBACK_CMD}"
    if [[ -n "${SERVER_FALLBACK_ENV_PREFIX}" ]]; then
        for entry in "${SERVER_ENV[@]}"; do
            if [[ "${entry}" == KANIDM_* ]]; then
                START_EXTRA_ARGS+=(-e "${SERVER_FALLBACK_ENV_PREFIX}${entry#KANIDM_}")
            fi
        done
    fi
    name="DIAGNOSTIC (not part of the contract): start with fallback '${SERVER_FALLBACK_CMD}'"
    new_check_log "${name}"
    logf="${CHECK_LOG}"
    if start_server "${tag}-fallback" "${KUBIDM_SERVER_IMAGE}" "${fb_cmd[@]}" >"${logf}" 2>&1; then
        SERVER_UP=1
        record PASS "${name}" "${logf}"
        log "continuing against the fallback-started server; the checks below show the remaining gaps"
    else
        record FAIL "${name}" "${logf}"
        stop_server
    fi
    START_EXTRA_ARGS=()
}

# ----------------------------------------------------------------------------
# Capture functions: used both for baselines and for post-swap verification
# ----------------------------------------------------------------------------
# Builtin groups created by a domain-level migration past Kanidm 1.12 whose
# create-once members make every person an (indirect) member. The swapped
# server legitimately adds them to memberof, so they are dropped from both the
# baseline and the post-swap captures. Direct memberships are still compared
# verbatim. Keep in sync with member_create_once in server/lib/src/migration_data.
#   idm_people_self_display_name_write: DL 1.13 (upstream b189bcf9), member
#     idm_people_self_name_write, which contains idm_all_persons.
MIGRATION_MEMBEROF_GROUPS=(idm_people_self_display_name_write)
MIGRATION_MEMBEROF_JSON="$(printf '%s\n' "${MIGRATION_MEMBEROF_GROUPS[@]}" | jq -Rsc 'split("\n") | map(select(length > 0))')"
MIGRATION_MEMBEROF_RE="^memberof: spn=($(
    IFS='|'
    echo "${MIGRATION_MEMBEROF_GROUPS[*]}"
))@"

# shellcheck disable=SC2016 # $migration_groups is a jq variable
fp_person='.attrs | {uuid: .uuid[0], name, spn, displayname, gidnumber, loginshell, ssh_publickey, unix_password,
  memberof: ((.memberof // []) | map(select((split("@")[0]) as $g | ($migration_groups | index($g)) == null)) | sort),
  directmemberof: ((.directmemberof // []) | sort)}'
fp_group='.attrs | {uuid: .uuid[0], name, spn, gidnumber, member: ((.member // []) | sort), memberof: ((.memberof // []) | sort)}'
fp_svc='.attrs | {uuid: .uuid[0], name, spn, displayname, memberof: ((.memberof // []) | sort)}'
fp_oauth2='.attrs | {uuid: .uuid[0], name, spn, displayname, oauth2_rs_origin_landing, oauth2_strict_redirect_uri,
  oauth2_rs_scope_map: ((.oauth2_rs_scope_map // []) | sort), key_internal_data: ((.key_internal_data // []) | sort),
  memberof: ((.memberof // []) | sort)}'

capture_entries() {
    # capture_entries <out-dir>
    local out="$1"
    mkdir -p "${out}"
    uadm person get "${DEMO_USER}" -o json |
        jq -S --argjson migration_groups "${MIGRATION_MEMBEROF_JSON}" "${fp_person}" >"${out}/person.json"
    uadm group get "${DEMO_GROUP}" -o json | jq -S "${fp_group}" >"${out}/group.json"
    uadm group get "${RADIUS_GROUP}" -o json | jq -S "${fp_group}" >"${out}/radius-group.json"
    uadm service-account get "${DEMO_SVC}" -o json | jq -S "${fp_svc}" >"${out}/service-account.json"
    uadm system oauth2 get "${DEMO_RP}" -o json | jq -S "${fp_oauth2}" >"${out}/oauth2.json"
    local bearer
    bearer="$(admin_bearer)"
    api -H "Authorization: Bearer ${bearer}" "${ORIGIN}/v1/account/${DEMO_USER}/_unix/_token" | jq -S . >"${out}/unix-token.json"
    for f in person group radius-group service-account oauth2 unix-token; do
        jq -e 'type == "object" and (.uuid != null)' "${out}/${f}.json" >/dev/null || {
            echo "capture ${f}: no uuid in output"
            cat "${out}/${f}.json"
            return 1
        }
    done
}

capture_oidc() {
    # capture_oidc <out-dir>
    local out="$1"
    mkdir -p "${out}"
    api "${ORIGIN}/oauth2/openid/${DEMO_RP}/.well-known/openid-configuration" | jq -S . >"${out}/discovery-full.json"
    jq -S '{issuer, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri,
        introspection_endpoint, revocation_endpoint, id_token_signing_alg_values_supported,
        token_endpoint_auth_methods_supported, scopes_supported, response_types_supported}' \
        "${out}/discovery-full.json" >"${out}/discovery.json"
    api "${ORIGIN}/oauth2/openid/${DEMO_RP}/public_key.jwk" | jq -S '.keys | sort_by(.kid)' >"${out}/jwks.json"
    jq -e 'length > 0' "${out}/jwks.json" >/dev/null
}

ldap_client() {
    docker run --rm --label "${LABEL}" --network "${NET}" \
        --mount "type=bind,src=${CA},target=/ca.pem,readonly" \
        -e LDAPTLS_CACERT=/ca.pem "${LDAP_CLIENT_IMAGE}" "$@"
}

capture_ldap() {
    # capture_ldap <out-dir>
    local out="$1"
    mkdir -p "${out}"
    ldap_client ldapsearch -LLL -o ldif-wrap=no -H "${LDAP_URI}" -x -b "${BASE_DN}" "(name=${DEMO_USER})" |
        { grep -Ev "${MIGRATION_MEMBEROF_RE}" || true; } | LC_ALL=C sort >"${out}/ldap-anonymous.ldif"
    ldap_client ldapsearch -LLL -o ldif-wrap=no -H "${LDAP_URI}" -x \
        -D "name=${DEMO_USER},${BASE_DN}" -w "${DEMO_UNIX_PW}" -b "${BASE_DN}" "(name=${DEMO_USER})" \
        uid uidNumber gidNumber entryUUID memberOf sshPublicKey loginShell |
        { grep -Ev "${MIGRATION_MEMBEROF_RE}" || true; } | LC_ALL=C sort >"${out}/ldap-bind.ldif"
    grep -q "^entryuuid: " "${out}/ldap-bind.ldif"
    grep -q "^uid: ${DEMO_USER}$" "${out}/ldap-bind.ldif"
}

# ----------------------------------------------------------------------------
# Verification checks (non-fatal)
# ----------------------------------------------------------------------------
v_image_metadata() {
    # v_image_metadata <upstream-image> <kubidm-image>
    local fmt='{"user":{{json .Config.User}},"workdir":{{json .Config.WorkingDir}},"ports":{{json .Config.ExposedPorts}},"healthcheck":{{if .Config.Healthcheck}}true{{else}}false{{end}},"volumes":{{json .Config.Volumes}}}'
    docker image inspect -f "${fmt}" "$1" | jq -S . >"${STATE}/meta-upstream.json"
    docker image inspect -f "${fmt}" "$2" | jq -S . >"${STATE}/meta-kubidm.json"
    echo "upstream image config: $(jq -c . "${STATE}/meta-upstream.json")"
    echo "kubidm image config:   $(jq -c . "${STATE}/meta-kubidm.json")"
    expect_same_file "image user/workdir/ports/healthcheck/volumes" "${STATE}/meta-upstream.json" "${STATE}/meta-kubidm.json"
}

v_binary_path() {
    # v_binary_path <image> <entrypoint> <args...>
    local image="$1" ep="$2"
    shift 2
    docker run --rm --label "${LABEL}" --entrypoint "${ep}" "${image}" "$@"
}

v_configtest() {
    docker run --rm --label "${LABEL}" -v "${VOL}:/data" "${SERVER_ENV[@]}" "$1" /sbin/kanidmd configtest
}

v_docker_health() { wait_for_docker_health; }

v_exec_healthcheck() {
    docker exec "${SERVER}" kanidmd scripting healthcheck
}

v_status() {
    local out
    out="$(api "${ORIGIN}/status")"
    expect_eq "/status body" "true" "${out}"
}

v_legacy_headers() {
    local h="${STATE}/status-headers.txt"
    api -D "${h}" -o /dev/null "${ORIGIN}/status"
    cat "${h}"
    local name rc=0
    while read -r name; do
        grep -qi "^${name}:" "${h}" || {
            echo "missing response header ${name} (present on upstream)"
            rc=1
        }
    done <"${BASE}/legacy-headers.txt"
    return "${rc}"
}

v_recover_account_doc() {
    # Documented form: docker exec -i -t <container> kanidmd recover-account admin
    local out
    out="$(docker exec "${SERVER}" kanidmd recover-account admin 2>&1)"
    echo "${out}"
    grep -q 'new_password' <<<"${out}"
}

v_recover_account_scripting() {
    local out pw
    out="$(docker exec "${SERVER}" kanidmd scripting recover-account idm_admin)"
    pw="$(jq -r 'select(.status == "ok") | .output // empty' <<<"${out}" 2>/dev/null || true)"
    if [[ -z "${pw}" ]]; then
        echo "unexpected output: ${out}"
        return 1
    fi
    echo "${pw}" >"${STATE}/idm_admin.pw"
    echo "recovered idm_admin (password stored)"
}

v_admin_login() {
    local tok
    tok="$(new_tokens_file)"
    tools "${UPSTREAM_TOOLS_IMAGE}" data-config "${tok}" -- login -D idm_admin --password "$(cat "${STATE}/idm_admin.pw")"
    cp "${tok}" "${STATE}/admin-tokens.json"
    chmod 666 "${STATE}/admin-tokens.json"
    ADMIN_TOKENS="${STATE}/admin-tokens.json"
    [[ -n "$(admin_bearer)" ]]
}

v_entries_unchanged() {
    ADMIN_TOKENS="${STATE}/admin-tokens.json"
    local out="${STATE}/actual-$1"
    capture_entries "${out}"
    local rc=0 f
    for f in person group radius-group service-account oauth2 unix-token; do
        expect_same_file "${f}" "${BASE}/${f}.json" "${out}/${f}.json" || rc=1
    done
    return "${rc}"
}

# CLI suite: password login + token cache reuse + reads, in one documented style.
v_tools_suite() {
    # v_tools_suite <image> <style>
    local image="$1" style="$2" tok uuid
    tok="$(new_tokens_file)"
    echo "## login (${style})"
    if [[ "${style}" == "env" ]]; then
        tools "${image}" env "${tok}" -e "KANIDM_NAME=${DEMO_USER}" -e "KANIDM_PASSWORD=${DEMO_USER_PW}" -- login
    else
        tools "${image}" "${style}" "${tok}" -- login -D "${DEMO_USER}" --password "${DEMO_USER_PW}"
    fi
    echo "## token cache written to /root/.cache/kanidm_tokens"
    jq -e '.instances | length > 0' "${tok}" >/dev/null || {
        echo "token cache file is empty after login: $(cat "${tok}")"
        return 1
    }
    echo "## self whoami (new container, cached token)"
    tools "${image}" "${style}" "${tok}" -- self whoami -D "${DEMO_USER}" | tee "${STATE}/whoami.$$"
    uuid="$(jq -r '.uuid' "${BASE}/person.json")"
    grep -q "${uuid}" "${STATE}/whoami.$$" || {
        echo "whoami does not show uuid ${uuid}"
        return 1
    }
    echo "## person get (new container, cached token)"
    tools "${image}" "${style}" "${tok}" -- person get "${DEMO_USER}" -D "${DEMO_USER}" -o json | tee "${STATE}/pget.$$"
    expect_eq "person uuid" "${uuid}" "$(jq -r '.attrs.uuid[0]' "${STATE}/pget.$$")"
}

v_tools_wrong_password() {
    local tok rc=0
    tok="$(new_tokens_file)"
    tools "$1" data-config "${tok}" -- login -D "${DEMO_USER}" --password "definitely-not-the-password" || rc=$?
    [[ "${rc}" -ne 0 ]] || {
        echo "login with a wrong password succeeded"
        return 1
    }
    echo "wrong password rejected (rc=${rc})"
}

v_tools_binary_path() {
    docker run --rm --label "${LABEL}" "$1" /sbin/kanidm version
}

http_password_auth() {
    # pykanidm-style raw HTTP flow with the legacy X-KANIDM-AUTH-SESSION-ID header.
    local user="$1" pw="$2" hdr="${STATE}/auth-headers.$$" sid out
    api -D "${hdr}" -H 'Content-Type: application/json' \
        -d "{\"step\":{\"init2\":{\"username\":\"${user}\",\"issue\":\"token\",\"privileged\":false}}}" \
        "${ORIGIN}/v1/auth" >&2
    sid="$(awk -F': ' 'tolower($1) == "x-kanidm-auth-session-id" { print $2 }' "${hdr}" | tr -d '\r')"
    if [[ -z "${sid}" ]]; then
        echo "response to /v1/auth init2 lacks the X-KANIDM-AUTH-SESSION-ID header:" >&2
        cat "${hdr}" >&2
        return 1
    fi
    api -H 'Content-Type: application/json' -H "X-KANIDM-AUTH-SESSION-ID: ${sid}" \
        -d '{"step":{"begin":"password"}}' "${ORIGIN}/v1/auth" >&2
    out="$(api -H 'Content-Type: application/json' -H "X-KANIDM-AUTH-SESSION-ID: ${sid}" \
        -d "$(jq -cn --arg p "${pw}" '{step:{cred:{password:$p}}}')" "${ORIGIN}/v1/auth")"
    jq -r '.state.success // empty' <<<"${out}"
}

v_http_auth() {
    local token uuid
    token="$(http_password_auth "${DEMO_USER}" "${DEMO_USER_PW}")"
    [[ -n "${token}" ]] || {
        echo "no token issued"
        return 1
    }
    uuid="$(api -H "Authorization: Bearer ${token}" "${ORIGIN}/v1/self" | jq -r '.youare.attrs.uuid[0]')"
    expect_eq "whoami uuid" "$(jq -r .uuid "${BASE}/person.json")" "${uuid}"
}

v_api_token() {
    local uuid
    uuid="$(api -H "Authorization: Bearer $(cat "${STATE}/api-token")" "${ORIGIN}/v1/self" | jq -r '.youare.attrs.uuid[0]')"
    expect_eq "api token identity" "$(jq -r .uuid "${BASE}/service-account.json")" "${uuid}"
}

v_oauth2_secret() {
    ADMIN_TOKENS="${STATE}/admin-tokens.json"
    local secret
    secret="$(uadm system oauth2 show-basic-secret "${DEMO_RP}" -o json | jq -r .secret)"
    expect_eq "oauth2 basic secret" "$(cat "${STATE}/oauth2-secret")" "${secret}"
}

v_oidc_metadata() {
    local out="${STATE}/actual-oidc-$1"
    capture_oidc "${out}"
    local rc=0
    expect_same_file "OIDC discovery (stable fields)" "${BASE}/discovery.json" "${out}/discovery.json" || rc=1
    echo "## full discovery document diff (informational)"
    diff -u "${BASE}/discovery-full.json" "${out}/discovery-full.json" || true
    echo "## JWKS: every upstream signing key must still be published"
    local missing
    missing="$(jq -n --slurpfile a "${BASE}/jwks.json" --slurpfile b "${out}/jwks.json" \
        '[$a[0][] | select(. as $k | ($b[0] | any(. == $k)) | not)]')"
    if [[ "$(jq length <<<"${missing}")" != "0" ]]; then
        echo "MISMATCH: upstream JWKS keys missing after swap: ${missing}"
        diff -u "${BASE}/jwks.json" "${out}/jwks.json" || true
        rc=1
    else
        echo "ok all $(jq length "${BASE}/jwks.json") upstream JWKS key(s) still published"
    fi
    return "${rc}"
}

v_oauth2_client_credentials() {
    local secret at intro
    secret="$(cat "${STATE}/oauth2-secret")"
    at="$(api -u "${DEMO_RP}:${secret}" -d grant_type=client_credentials -d scope=demo.read \
        "${ORIGIN}/oauth2/token" | jq -r '.access_token // empty')"
    [[ -n "${at}" ]] || {
        echo "no access token"
        return 1
    }
    intro="$(api -u "${DEMO_RP}:${secret}" --data-urlencode "token=${at}" "${ORIGIN}/oauth2/token/introspect")"
    echo "introspection: ${intro}"
    expect_eq "introspect active" "true" "$(jq -r .active <<<"${intro}")"
    expect_eq "introspect scope" "demo.read" "$(jq -r .scope <<<"${intro}")"
    expect_eq "introspect sub" "$(jq -r .uuid "${BASE}/oauth2.json")" "$(jq -r .sub <<<"${intro}")"
    expect_eq "introspect iss" "$(jq -r .issuer "${BASE}/discovery.json")" "$(jq -r .iss <<<"${intro}")"
}

v_ldap() {
    local out="${STATE}/actual-ldap-$1"
    capture_ldap "${out}"
    local rc=0
    expect_same_file "LDAP anonymous search" "${BASE}/ldap-anonymous.ldif" "${out}/ldap-anonymous.ldif" || rc=1
    expect_same_file "LDAP bind (posix password) search" "${BASE}/ldap-bind.ldif" "${out}/ldap-bind.ldif" || rc=1
    local brc=0
    ldap_client ldapwhoami -H "${LDAP_URI}" -x -D "name=${DEMO_USER},${BASE_DN}" -w wrong-password || brc=$?
    if [[ "${brc}" -ne 49 ]]; then
        echo "MISMATCH: bind with wrong password returned ${brc}, expected 49 (invalid credentials)"
        rc=1
    fi
    return "${rc}"
}

# RADIUS: documented container layout, everything (radius.toml, ca/cert/key)
# in /data. Note: KANIDM_RLM_CONFIG is not covered because in upstream 1.12.4
# only the bootstrap honours it; the module itself always reads
# /data/radius.toml, so a relocated config does not work upstream either.
v_radius() {
    # v_radius <image>
    local image="$1" name rc=0 out
    name="${RUN_ID}-radius-${RANDOM}"
    RADIUS_RUN_ARGS=(-d --name "${name}" --label "${LABEL}" --network "${NET}"
        --mount "type=bind,src=${RADIUS_DATA_DIR},target=/data")
    echo "docker run ${RADIUS_RUN_ARGS[*]} ${image}"
    docker run "${RADIUS_RUN_ARGS[@]}" "${image}" >/dev/null
    local ready=0
    for _ in $(seq 1 60); do
        if docker logs "${name}" 2>&1 | grep -q 'Ready to process requests'; then
            ready=1
            break
        fi
        if [[ "$(docker inspect -f '{{.State.Status}}' "${name}")" != "running" ]]; then
            break
        fi
        sleep 1
    done
    if [[ "${ready}" -ne 1 ]]; then
        echo "radius container did not become ready"
        docker logs --tail 60 "${name}" 2>&1 || true
        docker rm -f "${name}" >/dev/null 2>&1 || true
        return 1
    fi
    local secret uuid
    secret="$(cat "${STATE}/radius-secret")"
    uuid="$(jq -r .uuid "${BASE}/person.json")"
    echo "## radtest (expect Access-Accept)"
    out="$(docker exec "${name}" radtest "${DEMO_USER}" "${secret}" 127.0.0.1 10 "${RADIUS_NAS_SECRET}" 2>&1)" || true
    echo "${out}"
    if ! grep -q 'Received Access-Accept' <<<"${out}"; then
        echo "MISMATCH: expected Access-Accept"
        rc=1
    elif ! grep -q "Tunnel-Private-Group-Id:0 = \"${RADIUS_VLAN}\"" <<<"${out}"; then
        echo "MISMATCH: expected VLAN ${RADIUS_VLAN} in reply"
        rc=1
    elif ! grep -q "Reply-Message = \"Kanidm-Uuid: ${uuid}\"" <<<"${out}"; then
        echo "MISMATCH: expected upstream reply message 'Kanidm-Uuid: ${uuid}'"
        rc=1
    fi
    echo "## radtest with wrong secret (expect Access-Reject)"
    out="$(docker exec "${name}" radtest "${DEMO_USER}" wrong-secret 127.0.0.1 10 "${RADIUS_NAS_SECRET}" 2>&1)" || true
    echo "${out}"
    grep -q 'Received Access-Reject' <<<"${out}" || {
        echo "MISMATCH: expected Access-Reject"
        rc=1
    }
    docker logs "${name}" >"${ARTIFACT_DIR}/containers/${name}.log" 2>&1 || true
    docker rm -f "${name}" >/dev/null 2>&1 || true
    return "${rc}"
}

# ----------------------------------------------------------------------------
# Setup / seeding (fatal)
# ----------------------------------------------------------------------------
s_preflight() {
    local tool
    for tool in docker curl jq diff awk sed; do
        command -v "${tool}" >/dev/null || {
            echo "missing required tool: ${tool}"
            return 1
        }
    done
    docker info >/dev/null
    local img
    for img in "${UPSTREAM_SERVER_IMAGE}" "${UPSTREAM_TOOLS_IMAGE}" "${KUBIDM_SERVER_IMAGE}" "${KUBIDM_TOOLS_IMAGE}"; do
        ensure_image "${img}"
    done
    if [[ "${ENABLE_RADIUS}" == "1" ]]; then
        ensure_image "${UPSTREAM_RADIUS_IMAGE}"
        ensure_image "${KUBIDM_RADIUS_IMAGE}"
    fi
    if [[ "${ENABLE_LDAP}" == "1" && -z "${LDAP_CLIENT_IMAGE}" ]]; then
        LDAP_CLIENT_IMAGE="kubidm-image-swap-ldap-client:local"
        ensure_image "${LDAP_CLIENT_BASE_IMAGE}"
        printf 'FROM %s\nRUN apk add --no-cache openldap-clients\n' "${LDAP_CLIENT_BASE_IMAGE}" |
            docker build -q -t "${LDAP_CLIENT_IMAGE}" -
    elif [[ "${ENABLE_LDAP}" == "1" ]]; then
        ensure_image "${LDAP_CLIENT_IMAGE}"
    fi
    local img
    for img in "${UPSTREAM_SERVER_IMAGE}" "${UPSTREAM_TOOLS_IMAGE}" "${UPSTREAM_RADIUS_IMAGE}" \
        "${KUBIDM_SERVER_IMAGE}" "${KUBIDM_TOOLS_IMAGE}" "${KUBIDM_RADIUS_IMAGE}"; do
        echo "${img} -> $(docker image inspect -f '{{.Id}}' "${img}" 2>/dev/null || echo 'not present')"
    done
}

s_create_volume_and_config() {
    docker network create --label "${LABEL}" "${NET}" >/dev/null
    docker volume create --label "${LABEL}" "${VOL}" >/dev/null
    # Upstream examples/server_container.toml (1.12), with domain/origin and the
    # LDAP listener supplied through KANIDM_* environment variables instead.
    cat >"${WORK_DIR}/server.toml" <<'EOF'
# The server configuration file version.
version = "2"
bindaddress = "0.0.0.0:8443"
db_path = "/data/kanidm.db"
tls_chain = "/data/chain.pem"
tls_key = "/data/key.pem"
# domain, origin, log_level and ldapbindaddress come from KANIDM_* env vars.

[online_backup]
path = "/data/kanidm/backups/"
schedule = "00 22 * * *"
EOF
    chmod 644 "${WORK_DIR}/server.toml"
    cp "${WORK_DIR}/server.toml" "${STATE}/server.toml.orig"
    # Evaluation quickstart: docker create + docker cp server.toml into the volume.
    docker create --name "${RUN_ID}-init" --label "${LABEL}" -v "${VOL}:/data" "${UPSTREAM_SERVER_IMAGE}" >/dev/null
    docker cp "${WORK_DIR}/server.toml" "${RUN_ID}-init:/data/server.toml"
    docker rm "${RUN_ID}-init" >/dev/null
}

s_cert_generate() {
    # Evaluation quickstart: docker run --rm -v kanidmd:/data image kanidmd cert-generate
    docker run --rm --label "${LABEL}" -v "${VOL}:/data" "${SERVER_ENV[@]}" "${UPSTREAM_SERVER_IMAGE}" kanidmd cert-generate
    docker create --name "${RUN_ID}-certs" --label "${LABEL}" -v "${VOL}:/data" "${UPSTREAM_SERVER_IMAGE}" >/dev/null
    docker cp "${RUN_ID}-certs:/data/ca.pem" "${CA}"
    docker cp "${RUN_ID}-certs:/data/chain.pem" "${WORK_DIR}/chain.pem"
    docker cp "${RUN_ID}-certs:/data/key.pem" "${WORK_DIR}/key.pem"
    docker rm "${RUN_ID}-certs" >/dev/null
    chmod 644 "${CA}" "${WORK_DIR}/chain.pem" "${WORK_DIR}/key.pem"
    printf 'uri = "%s"\nca_path = "/etc/kanidm/ca.pem"\n' "${ORIGIN}" >"${CLIENT_CONFIG}"
    chmod 644 "${CLIENT_CONFIG}"
}

s_start_upstream() {
    start_server upstream "${UPSTREAM_SERVER_IMAGE}"
    SERVER_UP=1
    wait_for_docker_health
    docker exec "${SERVER}" kanidmd scripting healthcheck
    # Record which kanidm-specific response headers upstream emits.
    api -D "${STATE}/upstream-headers.txt" -o /dev/null "${ORIGIN}/status"
    grep -io '^x-kanidm-[a-z-]*' "${STATE}/upstream-headers.txt" | tr '[:upper:]' '[:lower:]' | sort -u >"${BASE}/legacy-headers.txt"
    cat "${BASE}/legacy-headers.txt"
}

s_recover_admins() {
    local out
    out="$(docker exec "${SERVER}" kanidmd recover-account admin 2>&1)"
    grep -q new_password <<<"${out}"
    docker exec "${SERVER}" kanidmd scripting recover-account idm_admin | jq -er 'select(.status == "ok") | .output' >"${STATE}/idm_admin.pw"
    ADMIN_TOKENS="$(new_tokens_file)"
    tools "${UPSTREAM_TOOLS_IMAGE}" data-config "${ADMIN_TOKENS}" -- login -D idm_admin --password "$(cat "${STATE}/idm_admin.pw")"
    [[ -n "$(admin_bearer)" ]]
}

s_seed() {
    local bearer cut
    # Upstream 1.12 requires MFA for persons by default; allow password-only so the
    # seeded user can log in non-interactively (this is persisted account policy).
    uadm group account-policy credential-type-minimum idm_all_persons any
    uadm person create "${DEMO_USER}" "Demo User"
    bearer="$(admin_bearer)"
    # Primary password via the credential update session API (what `kanidm person
    # credential update` does interactively).
    cut="$(api -H "Authorization: Bearer ${bearer}" "${ORIGIN}/v1/person/${DEMO_USER}/_credential/_update" | jq -c '.[0]')"
    api -H "Authorization: Bearer ${bearer}" -H 'Content-Type: application/json' \
        -d "$(jq -cn --arg p "${DEMO_USER_PW}" --argjson t "${cut}" '[{password: $p}, $t]')" \
        "${ORIGIN}/v1/credential/_update" | jq -e '.can_commit == true' >/dev/null
    api -H "Authorization: Bearer ${bearer}" -H 'Content-Type: application/json' -d "${cut}" "${ORIGIN}/v1/credential/_commit"
    echo
    uadm person posix set "${DEMO_USER}" --gidnumber 12345 --shell /bin/bash
    api -X PUT -H "Authorization: Bearer ${bearer}" -H 'Content-Type: application/json' \
        -d "$(jq -cn --arg p "${DEMO_UNIX_PW}" '{value: $p}')" "${ORIGIN}/v1/person/${DEMO_USER}/_unix/_credential"
    echo
    uadm person ssh add-publickey "${DEMO_USER}" laptop "${DEMO_SSH_KEY}"
    uadm group create "${DEMO_GROUP}"
    uadm group add-members "${DEMO_GROUP}" "${DEMO_USER}"
    uadm group posix set "${DEMO_GROUP}" --gidnumber 23456
    # Service account + read-only API token (also used by RADIUS).
    uadm service-account create "${DEMO_SVC}" "Demo Service" idm_admin
    uadm group add-members idm_radius_servers "${DEMO_SVC}"
    uadm service-account api-token generate "${DEMO_SVC}" swaptest -o json | jq -er .result >"${STATE}/api-token"
    # OAuth2 confidential client: user scope map + client-credentials scope map.
    uadm system oauth2 create "${DEMO_RP}" "Demo RP" https://app.swap.test
    uadm system oauth2 update-scope-map "${DEMO_RP}" "${DEMO_GROUP}" openid profile email groups
    uadm group create "${DEMO_RP_CLIENTS}"
    uadm group add-members "${DEMO_RP_CLIENTS}" "${DEMO_RP}"
    uadm system oauth2 update-scope-map "${DEMO_RP}" "${DEMO_RP_CLIENTS}" demo.read
    uadm system oauth2 show-basic-secret "${DEMO_RP}" -o json | jq -er .secret >"${STATE}/oauth2-secret"
    # RADIUS
    uadm group create "${RADIUS_GROUP}"
    uadm group add-members "${RADIUS_GROUP}" "${DEMO_USER}"
    uadm person radius generate-secret "${DEMO_USER}"
    uadm person radius show-secret "${DEMO_USER}" | sed -n "s/^RADIUS secret for ${DEMO_USER}: //p" >"${STATE}/radius-secret"
    [[ -s "${STATE}/radius-secret" ]]
}

s_radius_config() {
    mkdir -p "${RADIUS_DATA_DIR}"
    cp "${CA}" "${RADIUS_DATA_DIR}/ca.pem"
    cp "${WORK_DIR}/chain.pem" "${RADIUS_DATA_DIR}/cert.pem"
    cp "${WORK_DIR}/key.pem" "${RADIUS_DATA_DIR}/key.pem"
    # examples/radius.toml (1.12) shape.
    cat >"${RADIUS_DATA_DIR}/radius.toml" <<EOF
uri = "${ORIGIN}"
ca_path = "/data/ca.pem"
auth_token = "$(cat "${STATE}/api-token")"
radius_default_vlan = 1
radius_required_groups = ["${RADIUS_GROUP}@${SWAP_DOMAIN}"]
radius_cert_path = "/data/cert.pem"
radius_key_path = "/data/key.pem"
radius_ca_path = "/data/ca.pem"

[[radius_clients]]
name = "test"
ipaddr = "127.0.0.1"
secret = "${RADIUS_NAS_SECRET}"

[[radius_groups]]
spn = "${RADIUS_GROUP}@${SWAP_DOMAIN}"
vlan = ${RADIUS_VLAN}
EOF
    chmod 755 "${RADIUS_DATA_DIR}"
    chmod 644 "${RADIUS_DATA_DIR}"/*
}

s_baselines() {
    capture_entries "${BASE}"
    capture_oidc "${BASE}"
    if [[ "${ENABLE_LDAP}" == "1" ]]; then
        capture_ldap "${BASE}"
    fi
    cp "${ADMIN_TOKENS}" "${STATE}/admin-tokens.json"
    chmod 666 "${STATE}/admin-tokens.json"
    echo "baseline person: $(jq -c . "${BASE}/person.json")"
    echo "baseline jwks kids: $(jq -c 'map(.kid)' "${BASE}/jwks.json")"
}

# Validate the verification functions against upstream itself; they must pass
# or the test is wrong.
s_self_test() {
    local fn
    for fn in "$@"; do
        echo "## self-test ${fn}"
        # shellcheck disable=SC2086
        ${fn}
    done
}

# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
phase "Kanidm -> Kubidm image swap test (${RUN_ID})"
log "upstream: ${UPSTREAM_SERVER_IMAGE} | ${UPSTREAM_TOOLS_IMAGE} | ${UPSTREAM_RADIUS_IMAGE}"
log "kubidm:   ${KUBIDM_SERVER_IMAGE} | ${KUBIDM_TOOLS_IMAGE} | ${KUBIDM_RADIUS_IMAGE}"
log "work dir: ${WORK_DIR}"
log "artifacts: ${ARTIFACT_DIR}"

phase "1. Upstream baseline (fatal on failure)"
step "preflight: tools and images" s_preflight
step "create volume, network and upstream-style /data/server.toml" s_create_volume_and_config
step "kanidmd cert-generate (upstream image)" s_cert_generate
step "self-test: configtest, binary paths on upstream images" s_self_test \
    "v_configtest ${UPSTREAM_SERVER_IMAGE}" \
    "v_binary_path ${UPSTREAM_SERVER_IMAGE} /sbin/kanidmd version" \
    "v_tools_binary_path ${UPSTREAM_TOOLS_IMAGE}"
step "start upstream server and wait for health" s_start_upstream
step "recover admin/idm_admin via docker exec; upstream CLI login" s_recover_admins
step "seed person/posix/ssh/groups/service account/API token/OAuth2/RADIUS" s_seed
step "record baselines (entries, OIDC discovery + JWKS, LDAP)" s_baselines
if [[ "${ENABLE_RADIUS}" == "1" ]]; then
    step "write upstream-style radius.toml" s_radius_config
fi
step "self-test: upstream tools image suite (data-config, home-config, env)" s_self_test \
    "v_tools_suite ${UPSTREAM_TOOLS_IMAGE} data-config" \
    "v_tools_suite ${UPSTREAM_TOOLS_IMAGE} home-config" \
    "v_tools_suite ${UPSTREAM_TOOLS_IMAGE} env"
step "self-test: raw HTTP auth, API token, OAuth2, entries" s_self_test \
    v_http_auth v_api_token v_oauth2_client_credentials "v_entries_unchanged upstream" "v_oidc_metadata upstream" \
    v_legacy_headers
if [[ "${ENABLE_LDAP}" == "1" ]]; then
    step "self-test: LDAP" s_self_test "v_ldap upstream"
fi
if [[ "${ENABLE_RADIUS}" == "1" ]]; then
    step "self-test: upstream radius image" s_self_test "v_radius ${UPSTREAM_RADIUS_IMAGE}"
fi
log "upstream baseline established"

phase "2. Client image swap against the upstream server"
check "tools image metadata matches upstream (user/workdir/ports)" v_image_metadata "${UPSTREAM_TOOLS_IMAGE}" "${KUBIDM_TOOLS_IMAGE}"
check "tools image provides /sbin/kanidm" v_tools_binary_path "${KUBIDM_TOOLS_IMAGE}"
for style in data-config home-config env; do
    check "kubidm tools -> upstream server: login + cached token reuse [${style}]" v_tools_suite "${KUBIDM_TOOLS_IMAGE}" "${style}"
done
if [[ "${ENABLE_RADIUS}" == "1" ]]; then
    check "radius image metadata matches upstream" v_image_metadata "${UPSTREAM_RADIUS_IMAGE}" "${KUBIDM_RADIUS_IMAGE}"
    check "kubidm radius -> upstream server: radtest" v_radius "${KUBIDM_RADIUS_IMAGE}"
fi

phase "3. Server image swap: identical docker run args, image replaced"
stop_server
check "server image metadata matches upstream (user/workdir/ports/healthcheck)" v_image_metadata "${UPSTREAM_SERVER_IMAGE}" "${KUBIDM_SERVER_IMAGE}"
check "server image provides /sbin/kanidmd" v_binary_path "${KUBIDM_SERVER_IMAGE}" /sbin/kanidmd version
check "kanidmd configtest with unchanged /data/server.toml + KANIDM_* env" v_configtest "${KUBIDM_SERVER_IMAGE}"

start_swapped "server starts with identical docker run args (default CMD)" kubidm
check_srv "image HEALTHCHECK reports healthy" v_docker_health
check_srv "docker exec kanidmd scripting healthcheck" v_exec_healthcheck
check_srv "GET /status" v_status
check_srv "legacy X-KANIDM-* response headers" v_legacy_headers
check_srv "docker exec kanidmd recover-account admin (documented form)" v_recover_account_doc
check_srv "docker exec kanidmd scripting recover-account idm_admin" v_recover_account_scripting
check_srv "upstream CLI: idm_admin password login (recovered, else pre-swap password)" v_admin_login
check_srv "entries unchanged: UUIDs, posix, ssh keys, memberships, OAuth2 client" v_entries_unchanged swap
for style in data-config home-config env; do
    check_srv "upstream tools -> kubidm server: password login [${style}]" v_tools_suite "${UPSTREAM_TOOLS_IMAGE}" "${style}"
done
for style in data-config home-config env; do
    check_srv "kubidm tools -> kubidm server: login + cached token reuse [${style}]" v_tools_suite "${KUBIDM_TOOLS_IMAGE}" "${style}"
done
check_srv "raw HTTP password auth with X-KANIDM-AUTH-SESSION-ID (pykanidm-style)" v_http_auth
check_srv "upstream-issued API token still valid" v_api_token
check_srv "OAuth2 basic secret unchanged" v_oauth2_secret
check_srv "OIDC discovery stable fields + JWKS keys unchanged" v_oidc_metadata swap
check_srv "OAuth2 client_credentials grant + introspection" v_oauth2_client_credentials
if [[ "${ENABLE_LDAP}" == "1" ]]; then
    check_srv "LDAP anonymous search + posix-password bind unchanged" v_ldap swap
fi
if [[ "${ENABLE_RADIUS}" == "1" ]]; then
    check_srv "upstream radius -> kubidm server: radtest" v_radius "${UPSTREAM_RADIUS_IMAGE}"
    check_srv "kubidm radius -> kubidm server: radtest" v_radius "${KUBIDM_RADIUS_IMAGE}"
fi
# Last in this phase: a failed password soft-locks the credential for a while.
check_srv "upstream tools -> kubidm server: wrong password rejected" v_tools_wrong_password "${UPSTREAM_TOOLS_IMAGE}"

phase "4. Restart with the documented explicit command"
stop_server
start_swapped "server restarts: ${SERVER_EXPLICIT_CMD[*]}" kubidm-restart "${SERVER_EXPLICIT_CMD[@]}"
check_srv "restart: image HEALTHCHECK reports healthy" v_docker_health
check_srv "restart: upstream CLI idm_admin login" v_admin_login
check_srv "restart: entries unchanged" v_entries_unchanged restart
check_srv "restart: upstream tools password login" v_tools_suite "${UPSTREAM_TOOLS_IMAGE}" data-config
check_srv "restart: API token still valid" v_api_token
check_srv "restart: OIDC discovery + JWKS unchanged" v_oidc_metadata restart
if [[ "${ENABLE_LDAP}" == "1" ]]; then
    check_srv "restart: LDAP unchanged" v_ldap restart
fi
stop_server

# ----------------------------------------------------------------------------
# Summary
# ----------------------------------------------------------------------------
phase "Summary"
{
    echo "upstream: ${UPSTREAM_SERVER_IMAGE} ${UPSTREAM_TOOLS_IMAGE} ${UPSTREAM_RADIUS_IMAGE}"
    echo "kubidm:   ${KUBIDM_SERVER_IMAGE} ${KUBIDM_TOOLS_IMAGE} ${KUBIDM_RADIUS_IMAGE}"
    echo "passed=${PASSES} failed=${FAILS} skipped=${SKIPS}"
    awk -F'\t' '{ printf "%-5s %s\n", $1, $2 }' "${RESULTS_FILE}"
} | tee "${ARTIFACT_DIR}/summary.txt"

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
        echo "### Kanidm -> Kubidm image swap"
        echo
        echo "passed **${PASSES}**, failed **${FAILS}**, skipped **${SKIPS}**"
        echo
        echo "| Result | Check |"
        echo "| --- | --- |"
        awk -F'\t' '{ icon = ($1 == "PASS") ? "✅" : (($1 == "SKIP") ? "⏭️" : "❌"); printf "| %s %s | %s |\n", icon, $1, $2 }' "${RESULTS_FILE}"
    } >>"${GITHUB_STEP_SUMMARY}"
fi

if [[ "${FAILS}" -gt 0 || "${SKIPS}" -gt 0 ]]; then
    echo
    echo "${C_RED}FAILED${C_RST}: ${FAILS} check(s) failed, ${SKIPS} skipped. Per-check logs: ${ARTIFACT_DIR}/checks, container logs: ${ARTIFACT_DIR}/containers"
    for f in "${ARTIFACT_DIR}"/containers/server-kubidm*.log; do
        [[ -s "${f}" ]] || continue
        echo "--- last lines of ${f#"${ARTIFACT_DIR}/"} ---"
        tail -n 20 "${f}"
    done
    exit 1
fi
echo "${C_GRN}PASSED${C_RST}: drop-in image swap verified (${PASSES} checks)"
