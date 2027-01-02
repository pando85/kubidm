#!/usr/bin/env bash
# shellcheck disable=SC2034,SC2153 # STATE, HTTPS_PORT and others are upgrade-test-lib.sh's
# What the tests of the host packages share (test-debian-packages.sh and test-arch-unixd.sh): the
# server with its accounts, a host container with systemd and sshd, and the sign-in checks. The host
# trusts the CA of the server as /c1/ca.pem and has the SSH key of c1_user as /c1/id.
#
# Source it after upgrade-test-lib.sh. The caller sets HOST, HOST_IMAGE, NEW_SERVER_IMAGE and
# TOOLS_IMAGE, and defines h_daemon_installed <kanidm|kubidm>: fails unless the daemon of that
# project is the one that is installed in the host.

ADMIN_TOKENS="${STATE}/admin-tokens.json"
UNIX_PW="Packages-Test-Unix-Pw-40268-m"
PRIMARY_PW="${PW}"
# The variables of this shell that the h_* functions get. A test adds its own.
HOST_ENV=(DOMAIN ORIGIN UNIX_PW PRIMARY_PW)
# The host containers, for their journals.
HOSTS=()

# ----------------------------------------------------------------------------
# Functions that run in the host (h_*)
# ----------------------------------------------------------------------------
# host <command...>: runs a h_* function in the host, with all of them defined.
host() {
    local name env=()
    for name in "${HOST_ENV[@]}"; do
        env+=(-e "${name}=${!name}")
    done
    # shellcheck disable=SC2046 # one word per function name
    docker exec "${env[@]}" "${HOST}" bash -c "set -euo pipefail; $(declare -f $(compgen -A function h_)); $*"
}

h_retry() {
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if "$@"; then
            return 0
        fi
        sleep 3
    done
    echo "still failing after ${i} tries: $*" >&2
    return 1
}

h_running() {
    local unit
    for unit in "$@"; do
        if ! h_retry systemctl is-active --quiet "${unit}"; then
            systemctl status --no-pager "${unit}" || true
            return 1
        fi
        echo "ok ${unit} is running"
    done
}

h_is_online() {
    local out
    out="$(kanidm-unix status 2>&1)"
    echo "${out}"
    grep -qE '^(Kanidm|Kubidm): online' <<<"${out}"
}

h_ssh() {
    ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
        -o ConnectTimeout=10 "$@"
}

# h_ssh_password <user> <command>
h_ssh_password() {
    SSHPASS="${UNIX_PW}" sshpass -e ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o ConnectTimeout=10 -o PreferredAuthentications=password \
        -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -l "$1" localhost "$2"
}

# h_ssh_key <user> <command>
h_ssh_key() {
    h_ssh -o BatchMode=yes -o PreferredAuthentications=publickey -i /c1/id -l "$1" localhost "$2"
}

# h_sudo <user>: prints the uid that sudo gives after asking for the password.
h_sudo() {
    printf '%s\n' "${UNIX_PW}" | h_ssh_key "$1" "sudo -S -k -p '' id -u"
}

# h_expect <what> <expected> <actual>. It exits: a return would go unseen wherever set -e is off,
# such as in a function that is called as "f || ...".
h_expect() {
    if [[ "$2" != "$3" ]]; then
        echo "MISMATCH $1: expected '$2' got '$3'"
        exit 1
    fi
    echo "ok $1"
}

# h_password_refused <user> <password> <what>. Only says something after a sign-in that worked:
# an sshd that is down refuses everybody.
h_password_refused() {
    if UNIX_PW="$2" h_ssh_password "$1" true; then
        echo "$1 signed in: $3"
        exit 1
    fi
    echo "ok $3"
}

# h_checks <kanidm|kubidm> <online|offline> [command line tools...]: whose daemon has to be
# installed, and whether the server is there.
h_checks() {
    local daemon="$1" mode="$2" user="c1_user@${DOMAIN}" other="c1_other@${DOMAIN}" out groups group cli
    shift 2

    # A list must not pass with the packages of the step before.
    h_daemon_installed "${daemon}"
    if [[ "${mode}" == online ]]; then
        h_retry h_is_online
    elif curl -ks --max-time 5 "${ORIGIN}/status" >/dev/null; then
        echo "the server still answers: this is not a test without it"
        return 1
    elif [[ "${daemon}" == kanidm ]]; then
        # Kanidm's daemon denies a password until a lookup has found the server gone, which
        # happens by itself when the cached entry expires, after 5 minutes. Expire it now and
        # look it up.
        # Ours gets nothing of this, on purpose: it notices at the sign-in itself (CHANGELOG.md:
        # "a password sign-in works with the cached credentials when the server is lost during
        # the sign-in"), so its first sign-in without the server has to work.
        kanidm-unix cache-invalidate
        getent passwd c1_user >/dev/null
        out="$(kanidm-unix status 2>&1)"
        if ! grep -q '^Kanidm: offline' <<<"${out}"; then
            echo "${out}"
            return 1
        fi
        echo "ok the daemon knows that the server is gone"
    fi

    out="$(h_retry getent passwd c1_user)"
    h_expect "getent passwd" "${user}" "${out%%:*}"
    out="$(h_retry getent group c1_login)"
    h_expect "getent group" "c1_login@${DOMAIN}" "${out%%:*}"
    groups=" $(id -Gn "${user}") "
    for group in c1_login c1_sudo; do
        if [[ "${groups}" != *" ${group}@${DOMAIN} "* ]]; then
            echo "id: ${group} is not in the groups of ${user}:${groups}"
            return 1
        fi
    done
    echo "ok id and groups"

    # shellcheck disable=SC2016 # HOME of the account, not of root
    out="$(h_retry h_ssh_password "${user}" 'id -un && test -w "$HOME" && echo home')"
    h_expect "SSH with password, and a home directory" "${user}"$'\n'home "${out}"
    # Not before the sign-in above: without the server the first one has to work.
    h_password_refused "${user}" not-the-password "a wrong password is refused"
    h_password_refused "c1_nobody@${DOMAIN}" "${UNIX_PW}" "an unknown user is refused"
    # The server takes no password for a second after a wrong one.
    sleep 2
    out="$(h_retry h_ssh_key "${user}" 'id -un')"
    h_expect "SSH with key" "${user}" "${out}"
    out="$(h_retry h_sudo "${user}")"
    h_expect "sudo" 0 "${out}"

    if [[ "${mode}" == online ]]; then
        getent passwd c1_other >/dev/null
        h_password_refused "${other}" "${UNIX_PW}" "an account outside of the login group is refused"
        # It has a key that sshd gets, so it is the account phase that refuses.
        out="$(h_retry runuser -u nobody -- "${daemon}_ssh_authorizedkeys" "${other}")"
        if [[ "${out}" != *ssh-ed25519* ]]; then
            echo "no SSH key of ${other}: ${out}"
            return 1
        fi
        if h_ssh_key "${other}" true; then
            echo "${other} signed in with its key, but is in no group that may"
            return 1
        fi
        echo "ok an account outside of the login group is refused with its SSH key too"
        for cli in "$@"; do
            rm -rf /root/.cache/kanidm_tokens /root/.cache/kubidm_tokens
            "${cli}" login -D c1_user --password "${PRIMARY_PW}"
            out="$("${cli}" self whoami -D c1_user 2>&1)"
            if [[ "${out}" != *"${user}"* ]]; then
                echo "${cli} self whoami: ${out}"
                return 1
            fi
            echo "ok ${cli} login and whoami"
        done
    fi
}

# ----------------------------------------------------------------------------
# Server and accounts
# ----------------------------------------------------------------------------
adm() {
    docker run --rm -i --label "${LABEL}" --network "${NET}" \
        --mount "type=bind,src=${CA},target=/ca.pem,readonly" \
        --mount "type=bind,src=${ADMIN_TOKENS},target=/root/.cache/kubidm_tokens" \
        -e "KUBIDM_URL=${ORIGIN}" -e "KUBIDM_CA_PATH=/ca.pem" -e "KUBIDM_NAME=idm_admin" \
        "${TOOLS_IMAGE}" /sbin/kubidm "$@" </dev/null
}

admin_api() {
    local token
    token="$(jq -r '.instances[""].tokens | to_entries | map(select(.key | startswith("idm_admin"))) | .[0].value // empty' "${ADMIN_TOKENS}")"
    api -H "Authorization: Bearer ${token}" -H 'Content-Type: application/json' "$@"
}

# The tools that the tests need here, and the images of the server and of the admin CLI.
s_pull_images() {
    local tool
    for tool in docker curl jq ssh-keygen; do
        command -v "${tool}" >/dev/null || {
            echo "missing required tool: ${tool}"
            return 1
        }
    done
    ensure_image "${NEW_SERVER_IMAGE}"
    ensure_image "${TOOLS_IMAGE}"
}

s_server() {
    docker network create --label "${LABEL}" "${NET}" >/dev/null
    docker volume create --label "${LABEL}" "${VOL}" >/dev/null
    cat >"${WORK_DIR}/server.toml" <<EOF
version = "2"
bindaddress = "0.0.0.0:8443"
db_path = "/data/kubidm.db"
tls_chain = "/data/chain.pem"
tls_key = "/data/key.pem"
domain = "${DOMAIN}"
origin = "${ORIGIN}"
log_level = "info"
EOF
    chmod 644 "${WORK_DIR}/server.toml"
    docker create --name "${RUN_ID}-init" --label "${LABEL}" -v "${VOL}:/data" "${NEW_SERVER_IMAGE}" >/dev/null
    docker cp "${WORK_DIR}/server.toml" "${RUN_ID}-init:/data/server.toml"
    offline "${NEW_SERVER_IMAGE}" cert-generate
    docker cp "${RUN_ID}-init:/data/ca.pem" "${CA}"
    docker rm "${RUN_ID}-init" >/dev/null
    chmod 644 "${CA}"
    docker run -d --name "${SERVER}" --label "${LABEL}" --network "${NET}" --network-alias "${DOMAIN}" \
        -p "127.0.0.1::8443" -v "${VOL}:/data" "${NEW_SERVER_IMAGE}"
    wait_for_server
}

s_accounts() {
    local name session
    docker exec "${SERVER}" /sbin/kubidmd scripting recover-account idm_admin |
        jq -er 'select(.status == "ok") | .output' >"${STATE}/idm_admin.pw"
    echo '{"instances":{}}' >"${ADMIN_TOKENS}"
    chmod 666 "${ADMIN_TOKENS}"
    adm login -D idm_admin --password "$(cat "${STATE}/idm_admin.pw")"
    # The command line tool of the host signs in with a password only.
    adm group account-policy credential-type-minimum idm_all_persons any
    for name in c1_user c1_other; do
        adm person create "${name}" "Packages Test ${name}"
        adm person posix set "${name}" --shell /bin/bash
        admin_api -X PUT -d "$(jq -cn --arg p "${UNIX_PW}" '{value: $p}')" \
            "${ORIGIN}/v1/person/${name}/_unix/_credential"
        echo
    done
    session="$(admin_api "${ORIGIN}/v1/person/c1_user/_credential/_update" | jq -ec '.[0]')"
    admin_api -d "$(jq -cn --arg p "${PW}" --argjson t "${session}" '[{password: $p}, $t]')" \
        "${ORIGIN}/v1/credential/_update" | jq -e '.can_commit == true' >/dev/null
    admin_api -d "${session}" "${ORIGIN}/v1/credential/_commit"
    echo
    for name in c1_login c1_sudo; do
        adm group create "${name}"
        adm group posix set "${name}"
        adm group add-members "${name}" c1_user
    done
    ssh-keygen -q -t ed25519 -N '' -C packages-test -f "${WORK_DIR}/id"
    for name in c1_user c1_other; do
        adm person ssh add-publickey "${name}" test "$(cat "${WORK_DIR}/id.pub")"
    done
}

# Starts the host HOST from HOST_IMAGE.
s_host() {
    local deadline=$((SECONDS + 60)) state=""
    HOSTS+=("${HOST}")
    docker run -d --name "${HOST}" --hostname client --label "${LABEL}" --network "${NET}" \
        --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock -e container=docker "${HOST_IMAGE}"
    while ((SECONDS < deadline)); do
        state="$(docker exec "${HOST}" systemctl is-system-running 2>/dev/null || true)"
        case "${state}" in
            running | degraded) break ;;
        esac
        sleep 1
    done
    echo "systemd in the host: ${state}"
    [[ "${state}" == running || "${state}" == degraded ]]
    docker exec "${HOST}" mkdir /c1
    docker cp "${CA}" "${HOST}:/c1/ca.pem"
    docker cp "${WORK_DIR}/id" "${HOST}:/c1/id"
    docker exec "${HOST}" sh -c 'chown root:root /c1/id && chmod 600 /c1/id'
}

stop_idm() {
    docker stop -t 30 "${SERVER}"
}

start_idm() {
    docker start "${SERVER}"
    # Docker publishes another port after each start.
    HTTPS_PORT=""
    wait_for_server
}

# Called by the cleanup of upgrade-test-lib.sh.
before_cleanup() {
    local h
    for h in "${HOSTS[@]}"; do
        docker exec "${h}" journalctl --no-pager >"${ARTIFACT_DIR}/containers/${h#"${RUN_ID}-"}-journal.log" 2>&1
        docker rm -f "${h}" >/dev/null 2>&1
    done
    docker image rm "${HOST_IMAGE}" >/dev/null 2>&1
}
