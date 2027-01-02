#!/usr/bin/env bash
# What the upgrade tests share: the versions to test, containers, checks and the summary.
# Sourced by test-upgrade-from-release.sh, upgrade-test-nodes-lib.sh and
# test-debian-packages.sh. The caller sets TEST_NAME first.
#
# The functions act on the server in SERVER, with its volume in VOL and its published port in
# HTTPS_PORT.

set -Eeuo pipefail
# Keep the original stdout/stderr: setup steps redirect into setup.log and the
# error handler must still reach the console.
exec 3>&1 4>&2
cd "$(dirname "${BASH_SOURCE[0]}")/.."
# shellcheck source=scripts/container-pull-lib.sh disable=SC1091
source scripts/container-pull-lib.sh

# ----------------------------------------------------------------------------
# CONFIG: everything can be overridden through the environment
# ----------------------------------------------------------------------------
# Change these two lines after every release.
OLD_VERSION="${OLD_VERSION:-1.13.0-rc.7}"
OLD_LEVEL="${OLD_LEVEL:-8}"
OLD_SERVER_IMAGE="${OLD_SERVER_IMAGE:-ghcr.io/pando85/kubidmd:${OLD_VERSION}}"
OLD_TOOLS_IMAGE="${OLD_TOOLS_IMAGE:-ghcr.io/pando85/kubidm-tools:${OLD_VERSION}}"
NEW_SERVER_IMAGE="${NEW_SERVER_IMAGE:-kubidm/server:devel}"
# The server's command and database file. Upstream has others.
DAEMON="${DAEMON:-/sbin/kubidmd}"
# shellcheck disable=SC2034 # used in upgrade-test-nodes-lib.sh
DB_FILE="${DB_FILE:-kubidm.db}"
AUTH_HEADER="${AUTH_HEADER:-X-KUBIDM-AUTH-SESSION-ID}"
NEW_LEVEL="$(jq -er .level scripts/kubidm-extension-level.json)"
MARKER="$(jq -er .UUID_KUBIDM_EXTENSION_INFO scripts/kubidm-uuid-registry.json)"

DOMAIN="${UPGRADE_DOMAIN:-idm.upgrade.test}"
ORIGIN="https://${DOMAIN}:8443"
HEALTH_TIMEOUT="${HEALTH_TIMEOUT:-180}"
# Keep containers, volumes, network and work dir after the run (debugging).
KEEP_ENV="${KEEP_ENV:-0}"
WORK_DIR="${WORK_DIR:-}"
ARTIFACT_DIR="${ARTIFACT_DIR:-}"

# shellcheck disable=SC2034 # used in the tests
PW="Upgrade-Test-Person-Pw-73519-q"

RUN_ID="ufr-$(date +%s)-$$"
NET="${RUN_ID}-net"
VOL="${RUN_ID}-data"
SERVER="${RUN_ID}-server"
LABEL="io.kubidm.upgrade-test=${RUN_ID}"

if [[ -z "${WORK_DIR}" ]]; then
    WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/${TEST_NAME}.XXXXXX")"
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
CA="${WORK_DIR}/ca.pem"
SETUP_LOG="${ARTIFACT_DIR}/setup.log"
mkdir -p "${STATE}" "${BASE}"
: >"${SETUP_LOG}"

HTTPS_PORT=""
SERVER_UP=0
CURRENT_STEP="init"
CHECK_NO=0
CHECK_LOG=""
PASSES=0
FAILS=0
SKIPS=0
RESULTS_FILE="${ARTIFACT_DIR}/results.tsv"
: >"${RESULTS_FILE}"

# ----------------------------------------------------------------------------
# Output / result helpers (as in the image swap test)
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

log() { echo "[upgrade] $*"; }
phase() { echo; echo "${C_BLD}=== $* ===${C_RST}"; }

slugify() {
    echo "$1" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' '-' | sed -e 's/^-//' -e 's/-$//' | cut -c1-80
}

record() {
    # record <PASS|FAIL|SKIP|INFO|N/A> <name> [log-file] [reason]
    # INFO reports what happened and decides nothing. N/A does not apply to this pair of
    # versions. SKIP is a check that could not run, and fails the run.
    local status="$1" name="$2" logf="${3:-}" reason="${4:-}"
    printf '%s\t%s\t%s\n' "${status}" "${name}" "${logf#"${ARTIFACT_DIR}/"}" >>"${RESULTS_FILE}"
    case "${status}" in
        PASS)
            PASSES=$((PASSES + 1))
            echo "${C_GRN}PASS${C_RST}: ${name}"
            if [[ -n "${logf}" && -s "${logf}" ]]; then
                grep -E '^(ok|RESULT) ' "${logf}" | sed 's/^/      | /' || true
            fi
            ;;
        SKIP)
            SKIPS=$((SKIPS + 1))
            echo "${C_YEL}SKIP${C_RST}: ${name} (${reason})"
            ;;
        INFO | N/A)
            echo "${C_YEL}${status}${C_RST}: ${name}${reason:+ (${reason})}"
            if [[ -n "${logf}" && -s "${logf}" ]]; then
                sed 's/^/      | /' "${logf}"
            fi
            ;;
        *)
            FAILS=$((FAILS + 1))
            echo "${C_RED}FAIL${C_RST}: ${name}"
            if [[ -n "${logf}" && -s "${logf}" ]]; then
                echo "      --- last lines of ${logf#"${ARTIFACT_DIR}/"} ---"
                tail -n 40 "${logf}" | sed 's/^/      | /'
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
# Runs the command in a background subshell so `set -e` applies inside it, captures its
# output into a per-check log and records PASS/FAIL without aborting the run. The command
# can't set variables of this shell: pass state through files.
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

# Like check, but skipped when the server is not serving requests.
check_srv() {
    if [[ "${SERVER_UP}" -ne 1 ]]; then
        record SKIP "$1" "" "server is not serving requests"
        return 0
    fi
    check "$@"
}

# step <description> <command...>: fatal setup step (baseline on the previous release).
step() {
    CURRENT_STEP="$1"
    shift
    log "setup: ${CURRENT_STEP}"
    echo "### ${CURRENT_STEP}" >>"${SETUP_LOG}"
    "$@" >>"${SETUP_LOG}" 2>&1
}

dump_container_logs() {
    local c name
    for c in $(docker ps -aq --filter "label=${LABEL}" 2>/dev/null); do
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
    echo "${SETUP_FAILED_NOTE:-The baseline with ${OLD_VERSION} could not be established: nothing was upgraded.}"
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
    # A test can define this to collect more or to remove what this does not know.
    if declare -F before_cleanup >/dev/null; then
        before_cleanup
    fi
    dump_container_logs
    if [[ "${KEEP_ENV}" == "1" ]]; then
        log "KEEP_ENV=1: leaving containers (label ${LABEL}), volumes, network ${NET} and ${WORK_DIR}"
    else
        docker ps -aq --filter "label=${LABEL}" | xargs -r docker rm -f >/dev/null 2>&1
        docker volume ls -q --filter "label=${LABEL}" | xargs -r docker volume rm -f >/dev/null 2>&1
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
        echo "MISMATCH ${1}: before (-) vs now (+) above"
        return 1
    fi
    echo "ok ${1} unchanged"
}

# ----------------------------------------------------------------------------
# Docker / client helpers
# ----------------------------------------------------------------------------

# HTTPS client on the host, reaching the published port with the real origin URL.
api() {
    curl -sS --fail-with-body --max-time 30 --cacert "${CA}" \
        --connect-to "${DOMAIN}:8443:127.0.0.1:${HTTPS_PORT}" "$@"
}

# Prints the session token, or nothing when the password is refused.
http_password_auth() {
    # http_password_auth <user> <password> [privileged: true or false]
    local user="$1" pw="$2" privileged="${3:-false}" hdr="${STATE}/auth-headers.${BASHPID}" sid out
    api -D "${hdr}" -H 'Content-Type: application/json' \
        -d "{\"step\":{\"init2\":{\"username\":\"${user}\",\"issue\":\"token\",\"privileged\":${privileged}}}}" \
        "${ORIGIN}/v1/auth" >&2
    sid="$(awk -F': ' -v h="${AUTH_HEADER}" 'tolower($1) == tolower(h) { print $2 }' "${hdr}" | tr -d '\r')"
    if [[ -z "${sid}" ]]; then
        echo "response to /v1/auth init2 lacks the ${AUTH_HEADER} header:" >&2
        cat "${hdr}" >&2
        return 1
    fi
    api -H 'Content-Type: application/json' -H "${AUTH_HEADER}: ${sid}" \
        -d '{"step":{"begin":"password"}}' "${ORIGIN}/v1/auth" >&2
    out="$(api -H 'Content-Type: application/json' -H "${AUTH_HEADER}: ${sid}" \
        -d "$(jq -cn --arg p "${pw}" '{step:{cred:{password:$p}}}')" "${ORIGIN}/v1/auth")"
    jq -r '.state.success // empty' <<<"${out}"
}

wait_for_server() {
    # Wait until /status answers through the published port, or the container dies.
    local deadline=$((SECONDS + HEALTH_TIMEOUT)) state
    HTTPS_PORT=""
    while ((SECONDS < deadline)); do
        state="$(docker inspect -f '{{.State.Status}}' "${SERVER}" 2>/dev/null || echo missing)"
        if [[ "${state}" != "running" ]]; then
            echo "server container state: ${state}"
            docker inspect -f 'exit={{.State.ExitCode}} error={{.State.Error}}' "${SERVER}" 2>/dev/null || true
            docker logs --tail 60 "${SERVER}" 2>&1 || true
            return 1
        fi
        if [[ -z "${HTTPS_PORT}" ]]; then
            HTTPS_PORT="$(docker port "${SERVER}" 8443/tcp 2>/dev/null | head -n1 | sed 's/.*://')"
        fi
        if [[ -n "${HTTPS_PORT}" ]] && grep -qx true <<<"$(api "${ORIGIN}/status" 2>/dev/null)"; then
            echo "server answers /status on 127.0.0.1:${HTTPS_PORT}"
            return 0
        fi
        sleep 1
    done
    echo "timeout after ${HEALTH_TIMEOUT}s waiting for ${ORIGIN}/status"
    docker logs --tail 60 "${SERVER}" 2>&1 || true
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
            none | unhealthy)
                echo "docker health: ${status}"
                return 1
                ;;
        esac
        sleep 2
    done
    echo "docker health still '${status}' after ${HEALTH_TIMEOUT}s"
    return 1
}

stop_server() {
    local tag
    tag="$(cat "${STATE}/${SERVER}.tag" 2>/dev/null || echo server)"
    docker logs "${SERVER}" >"${ARTIFACT_DIR}/containers/server-${tag}.log" 2>&1 || true
    docker stop -t 30 "${SERVER}" >/dev/null 2>&1 || true
    docker rm -f "${SERVER}" >/dev/null 2>&1 || true
    SERVER_UP=0
    HTTPS_PORT=""
}

# ----------------------------------------------------------------------------
# Offline database helpers (the server is stopped)
# ----------------------------------------------------------------------------
offline() {
    local image="$1"
    shift
    docker run --rm --label "${LABEL}" -v "${VOL}:/data" "${image}" "${DAEMON}" "$@"
}

# dump <image> <name>: the whole database as plain JSON in ${STATE}/<name>.json. The backup
# is compressed as configured (gzip here) and unpacked here. `--compression` isn't passed,
# so that this also dumps with a release that ignores it.
dump() {
    offline "$1" database backup "/data/dump-$2.json.gz"
    docker create --name "${RUN_ID}-cp-$2" --label "${LABEL}" -v "${VOL}:/data" "$1" >/dev/null
    docker cp "${RUN_ID}-cp-$2:/data/dump-$2.json.gz" "${STATE}/$2.json.gz"
    docker rm "${RUN_ID}-cp-$2" >/dev/null
    gunzip -f "${STATE}/$2.json.gz"
    grep -q upg_person "${STATE}/$2.json" # not an empty database
}

# The extension level that a dump records.
level() {
    jq -er --arg u "${MARKER}" \
        '.entries[].ent.V3.attrs | select(.uuid.US == $u) | .kubidm_extension_level.UI[0]' "$1"
}

# A dump with its entries in a stable order, to compare two of them.
normalise() {
    jq -S '.entries |= sort_by(.ent.V3.attrs.uuid.US)' "$1"
}

v_verify() {
    offline "$1" database verify 2>&1 | tee "${STATE}/verify.log"
    grep -q 'Verification passed!' "${STATE}/verify.log"
}

v_ready() {
    local out
    out="$(api "${ORIGIN}/readyz")"
    echo "${out}"
    jq -e '.serving_ready == "ready"' <<<"${out}" >/dev/null
    echo "ok /readyz is 200 and ready"
}

# Fails unless this password logs the person in as the account of the baseline.
login_is() {
    # login_is <person> <password> <baseline-file-or-empty>
    local token uuid
    token="$(http_password_auth "$1" "$2")"
    if [[ -z "${token}" ]]; then
        echo "no token issued for $1"
        return 1
    fi
    uuid="$(api -H "Authorization: Bearer ${token}" "${ORIGIN}/v1/self" | jq -er '.youare.attrs.uuid[0]')"
    if [[ -n "${3:-}" ]]; then
        expect_eq "$1 logs in, uuid" "$(jq -er .uuid "$3")" "${uuid}"
    else
        echo "ok $1 logs in, uuid ${uuid}"
    fi
}

# ----------------------------------------------------------------------------
# Summary
# ----------------------------------------------------------------------------
# finish <title>: prints the summary, and ends the run with an error if a check failed.
finish() {
    local title="$1" f
    phase "Summary"
    {
        if [[ -n "${SUMMARY_HEADER:-}" ]]; then
            echo "${SUMMARY_HEADER}"
        else
            echo "old: ${OLD_SERVER_IMAGE} (level ${OLD_LEVEL})"
            echo "new: ${NEW_SERVER_IMAGE} (level ${NEW_LEVEL})"
        fi
        echo "passed=${PASSES} failed=${FAILS} skipped=${SKIPS}"
        awk -F'\t' '{ printf "%-5s %s\n", $1, $2 }' "${RESULTS_FILE}"
    } | tee "${ARTIFACT_DIR}/summary.txt"

    if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
        {
            echo "### ${title}"
            echo
            echo "passed **${PASSES}**, failed **${FAILS}**, skipped **${SKIPS}**"
            echo
            echo "| Result | Check |"
            echo "| --- | --- |"
            awk -F'\t' '{ printf "| %s | %s |\n", $1, $2 }' "${RESULTS_FILE}"
        } >>"${GITHUB_STEP_SUMMARY}"
    fi

    if [[ "${FAILS}" -gt 0 || "${SKIPS}" -gt 0 ]]; then
        echo
        echo "${C_RED}FAILED${C_RST}: ${FAILS} check(s) failed, ${SKIPS} skipped. Per-check logs: ${ARTIFACT_DIR}/checks, container logs: ${ARTIFACT_DIR}/containers"
        for f in "${ARTIFACT_DIR}"/containers/server-*.log; do
            [[ -s "${f}" ]] || continue
            echo "--- errors in ${f#"${ARTIFACT_DIR}/"} ---"
            grep -E 'ERROR|🚨' "${f}" | tail -n 20 || true
        done
        exit 1
    fi
    echo "${C_GRN}PASSED${C_RST}: ${title} (${PASSES} checks)"
}
