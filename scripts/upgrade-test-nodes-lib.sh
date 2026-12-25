#!/usr/bin/env bash
# What the upgrade tests with two replicating servers share: nodes, requests, refresh and the
# comparison of both nodes. Sourced by test-upgrade-two-nodes.sh and test-kanidm-two-nodes.sh,
# after they set TEST_NAME and the versions.

# shellcheck source=scripts/upgrade-test-lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/upgrade-test-lib.sh"

# How long a change may take to arrive. The nodes pull every second.
ARRIVE_TIMEOUT="${ARRIVE_TIMEOUT:-45}"
# The volumes of the two nodes: <run>-<VOLUMES>-<a|b>.
VOLUMES=data

# ----------------------------------------------------------------------------
# Nodes
# ----------------------------------------------------------------------------
# node <a|b>: the server that the functions act on.
node() {
    SERVER="${RUN_ID}-$1"
    VOL="${RUN_ID}-${VOLUMES}-$1"
    HTTPS_PORT="$(cat "${STATE}/port-$1" 2>/dev/null || true)"
}

other() { if [[ "$1" == a ]]; then echo b; else echo a; fi; }
repl_host() { echo "node-$1.${DOMAIN}"; }
repl_origin() { echo "repl://$(repl_host "$1"):8444"; }

start_node() {
    # start_node <a|b> <tag> <image>
    node "$1"
    echo "$1-$2" >"${STATE}/${SERVER}.tag"
    docker run -d --name "${SERVER}" --label "${LABEL}" --network "${NET}" --network-alias "$(repl_host "$1")" \
        -p "127.0.0.1::8443" -v "${VOL}:/data" "$3" || return 1
    wait_for_server || return 1
    echo "${HTTPS_PORT}" >"${STATE}/port-$1"
}

stop_node() {
    node "$1"
    stop_server
    rm -f "${STATE}/port-$1"
}

# start_node_checked <check-name> <a|b> <tag> <image>
start_node_checked() {
    local name="$1"
    shift
    check "${name}" start_node "$@"
    if [[ ! -e "${STATE}/port-$1" ]]; then
        stop_node "$1"
    fi
}

# check_up <nodes> <name> <command...>: a check that needs these nodes to serve requests.
check_up() {
    local nodes="$1" n
    shift
    for n in ${nodes}; do
        if [[ ! -e "${STATE}/port-${n}" ]]; then
            record SKIP "$1" "" "node ${n} is not serving requests"
            return 0
        fi
    done
    check "$@"
}

# wait_until <seconds> <command...>: prints only what the last attempt said. The command runs in
# the background, and not as a condition, where bash would ignore `set -e` and with it every
# failure but the last one.
wait_until() {
    local deadline=$((SECONDS + $1)) out="${STATE}/wait.${BASHPID}" rc
    shift
    while true; do
        rc=0
        ("$@") >"${out}" 2>&1 &
        wait $! || rc=$?
        if [[ "${rc}" -eq 0 ]]; then
            cat "${out}"
            return 0
        fi
        if ((SECONDS >= deadline)); then
            tail -n 200 "${out}"
            echo "gave up: $*"
            return 1
        fi
        sleep 0.5
    done
}

put_file() {
    # put_file <file> <path in the volume>
    docker create --name "${SERVER}-cp" --label "${LABEL}" -v "${VOL}:/data" "${OLD_SERVER_IMAGE}" >/dev/null
    docker cp "$1" "${SERVER}-cp:$2"
    docker rm "${SERVER}-cp" >/dev/null
}

get_file() {
    # get_file <path in the volume> <file>
    docker create --name "${SERVER}-cp" --label "${LABEL}" -v "${VOL}:/data" "${OLD_SERVER_IMAGE}" >/dev/null
    docker cp "${SERVER}-cp:$1" "$2"
    docker rm "${SERVER}-cp" >/dev/null
}

write_config() {
    # write_config <a|b> [certificate of the other node]
    local file="${WORK_DIR}/server-$1.toml"
    cat >"${file}" <<EOF
version = "2"
bindaddress = "0.0.0.0:8443"
db_path = "/data/${DB_FILE}"
tls_chain = "/data/chain.pem"
tls_key = "/data/key.pem"
domain = "${DOMAIN}"
origin = "${ORIGIN}"
log_level = "info"

[replication]
origin = "$(repl_origin "$1")"
bindaddress = "0.0.0.0:8444"
task_poll_interval = 1
EOF
    if [[ -n "${2:-}" ]]; then
        cat >>"${file}" <<EOF

[replication."$(repl_origin "$(other "$1")")"]
type = "mutual-pull"
partner_cert = "$2"
automatic_refresh = $(if [[ "$1" == b ]]; then echo true; else echo false; fi)
EOF
    fi
    chmod 644 "${file}"
    put_file "${file}" /data/server.toml
}

# ----------------------------------------------------------------------------
# Requests, to the node of `node`
# ----------------------------------------------------------------------------
# One session for each node, and a new one only when the node refuses it. An account keeps its
# last 48 sessions, and with more logins than that the node of the last one has one more than the
# other, which v_same_content would report.
admin_login() {
    local token="${STATE}/${SERVER}.admin"
    if [[ ! -s "${token}" || "$(token_status "${token}")" != 200 ]]; then
        http_password_auth idm_admin "$(cat "${STATE}/idm_admin.pw")" true >"${token}"
    fi
    ADMIN="$(cat "${token}")"
    [[ -n "${ADMIN}" ]]
}

admin_api() {
    api -H "Authorization: Bearer ${ADMIN}" -H 'Content-Type: application/json' "$@"
}

# Prints the entry, or null when there is none.
get_entry() {
    # get_entry <person|group> <name>
    local out status
    out="$(curl -sS --max-time 30 --cacert "${CA}" --connect-to "${DOMAIN}:8443:127.0.0.1:${HTTPS_PORT}" \
        -H "Authorization: Bearer ${ADMIN}" -w '\n%{http_code}' "${ORIGIN}/v1/$1/$2")"
    status="${out##*$'\n'}"
    case "${status}" in
        200) echo "${out%$'\n'*}" ;;
        404) echo null ;;
        *)
            echo "GET $1 $2: ${out}" >&2
            return 1
            ;;
    esac
}

token_status() {
    curl -sS --max-time 30 --cacert "${CA}" --connect-to "${DOMAIN}:8443:127.0.0.1:${HTTPS_PORT}" \
        -H "Authorization: Bearer $(cat "$1")" -o /dev/null -w '%{http_code}' "${ORIGIN}/v1/self"
}

# The session id in a token (a JWS).
session_id() {
    jq -Rer 'split(".")[1] | gsub("-"; "+") | gsub("_"; "/")
        | . + ("===="[:((4 - length % 4) % 4)]) | @base64d | fromjson | .session_id' "$1"
}

# ----------------------------------------------------------------------------
# Replication state, refresh and content
# ----------------------------------------------------------------------------
is_healthy() {
    local out
    node "$1"
    out="$(api "${ORIGIN}/readyz")"
    echo "$1: ${out}"
    jq -e '.serving_ready == "ready" and .replication_state == "healthy"' <<<"${out}" >/dev/null
    echo "ok node $1 is ready, replication is healthy"
}

healthy() {
    local n
    for n in $1; do
        wait_until "${ARRIVE_TIMEOUT}" is_healthy "${n}"
    done
}

refresh_from() {
    # refresh_from <node> <supplier>
    node "$1"
    timeout 90 docker exec "${SERVER}" "${DAEMON}" refresh-replication-consumer \
        --i-want-to-refresh-this-servers-database --from "$(repl_origin "$2")" 2>&1
}

log_count() {
    # log_count <node> <text>
    node "$1"
    docker logs "${SERVER}" 2>&1 | grep -c "$2" || true
}

v_refresh() {
    # v_refresh <node> <supplier>
    local before
    before="$(log_count "$1" 'Replication refresh was successful')"
    refresh_from "$1" "$2"
    expect_eq "refreshes that node $1 logged" "$((before + 1))" \
        "$(log_count "$1" 'Replication refresh was successful')"
}

same_content() {
    local n name
    for n in a b; do
        node "${n}"
        name="content-${n}-${BASHPID}"
        dump "${NEW_SERVER_IMAGE}" "${name}"
        # Backup codes are a set, written in any order. An entry that two servers created each for
        # itself leaves a copy in the class conflict, which nobody can see and which can differ.
        jq -S '[.entries[].ent.V3 | select(.attrs.class | tostring | contains("\"conflict\"") | not)] | sort_by(.attrs.uuid.US)
            | walk(if type == "object" and has("code_set") then .code_set |= sort else . end)' "${STATE}/${name}.json" >"${STATE}/content-${n}.json"
        expect_eq "extension level of ${n}" "${NEW_LEVEL}" "$(level "${STATE}/${name}.json")"
    done
    jq -e 'length > 100' "${STATE}/content-a.json" >/dev/null
    expect_same_file "content of node b, compared with node a," "${STATE}/content-a.json" "${STATE}/content-b.json"
}

# The nodes go on pulling, and a login is recorded a moment later: so not only one try.
v_same_content() {
    wait_until 20 same_content
}

v_verify_node() {
    node "$1"
    v_verify "${NEW_SERVER_IMAGE}"
}

# ----------------------------------------------------------------------------
# Setup
# ----------------------------------------------------------------------------
s_create_nodes() {
    local n file
    docker network create --label "${LABEL}" "${NET}" >/dev/null
    for n in a b; do
        node "${n}"
        docker volume create --label "${LABEL}" "${VOL}" >/dev/null
        write_config "${n}"
    done
    # One address for both nodes, as behind a load balancer: one certificate.
    node a
    offline "${OLD_SERVER_IMAGE}" cert-generate
    get_file /data/ca.pem "${CA}"
    chmod 644 "${CA}"
    for file in chain.pem key.pem; do
        node a
        get_file "/data/${file}" "${STATE}/${file}"
        node b
        put_file "${STATE}/${file}" "/data/${file}"
    done
}

# Both nodes on OLD_SERVER_IMAGE, each with the certificate of the other one. B refreshes itself
# from A.
start_replicating() {
    local n
    for n in a b; do
        start_node "${n}" old-first "${OLD_SERVER_IMAGE}"
        docker exec "${SERVER}" "${DAEMON}" show-replication-certificate 2>/dev/null |
            sed -n 's/.*certificate: "\([^"]*\)".*/\1/p' >"${STATE}/cert-${n}"
        [[ -s "${STATE}/cert-${n}" ]]
    done
    node a
    docker exec "${SERVER}" "${DAEMON}" scripting recover-account idm_admin |
        jq -er 'select(.status == "ok") | .output' >"${STATE}/idm_admin.pw"
    for n in a b; do
        stop_node "${n}"
        write_config "${n}" "$(cat "${STATE}/cert-$(other "${n}")")"
        start_node "${n}" old "${OLD_SERVER_IMAGE}"
    done
}
