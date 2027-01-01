#!/usr/bin/env bash
# shellcheck disable=SC2153 # STATE, SERVER and others come from upgrade-test-lib.sh
# The published Debian and Ubuntu packages against our server, on one distribution and on the
# architecture of this machine. The host is a container with systemd and sshd.
#
#   1. The packages of upstream Kanidm, from their repository.
#   2. Move to ours, from the suite "testing" of our repository, as the package page of the book
#      says (book/src/packaging/ppa_packages.md).
#   3. Go back to the packages of upstream Kanidm, as the same page says.
# Keep the apt commands of the test and of that page the same.
#
# After each step: getent, id and groups, SSH with key and with password, sudo, and the command
# line tool, then sign-in again with the server stopped. For Kanidm's daemon the cache is expired
# first: it denies passwords until a lookup has found the server gone.
# scripts/test-unix-drop-in.sh checks the files and diversions of the packages that this checkout
# builds: that is not repeated here.
#
# Kanidm's repository keeps only its newest releases, so a failure of step 1 can come from a new
# Kanidm release and not from a change of ours.
#
# Usage: scripts/test-debian-packages.sh [image]    (default debian:trixie)
# The server is SERVER_IMAGE and the admin CLI is TOOLS_IMAGE, both ":devel" by default.
# Requires: docker (privileged containers), curl, jq, ssh-keygen. The environment of
# scripts/upgrade-test-lib.sh (ARTIFACT_DIR, KEEP_ENV, WORK_DIR) applies.

# shellcheck disable=SC2034 # the variables before "source" are used in upgrade-test-lib.sh
TEST_NAME=debian-packages
UPGRADE_DOMAIN=idm.packages.test
NEW_SERVER_IMAGE="${SERVER_IMAGE:-ghcr.io/pando85/kubidmd:devel}"
TOOLS_IMAGE="${TOOLS_IMAGE:-ghcr.io/pando85/kubidm-tools:devel}"
HOST_BASE_IMAGE="${1:-debian:trixie}"
SETUP_FAILED_NOTE="A setup step failed: the packages were not tested."
# shellcheck source=scripts/upgrade-test-lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/upgrade-test-lib.sh"

SUMMARY_HEADER="server: ${NEW_SERVER_IMAGE}, host: ${HOST_BASE_IMAGE} $(uname -m)"
HOST="${RUN_ID}-host"
HOST_IMAGE="${RUN_ID}-host-image"
ADMIN_TOKENS="${STATE}/admin-tokens.json"
UNIX_PW="Packages-Test-Unix-Pw-40268-m"
# The primary keys that sign the two repositories. Kanidm publishes no fingerprint: this is the
# one of its key on 2026-12-31. Ours is the one on the package page of the book.
KANIDM_KEY_FPR=EA20E95D68A65191FE8CE79576CC814060B23E66
KUBIDM_KEY_FPR=E3EB114F65882DE85E6BB22332938220CE941C30

# ----------------------------------------------------------------------------
# Functions that run in the host (h_*)
# ----------------------------------------------------------------------------
# host <command...>: runs a h_* function in the host, with all of them defined.
host() {
    # shellcheck disable=SC2046 # one word per function name
    docker exec -e DEBIAN_FRONTEND=noninteractive -e "DOMAIN=${DOMAIN}" -e "ORIGIN=${ORIGIN}" \
        -e "UNIX_PW=${UNIX_PW}" -e "PRIMARY_PW=${PW}" \
        -e "KANIDM_KEY_FPR=${KANIDM_KEY_FPR}" -e "KUBIDM_KEY_FPR=${KUBIDM_KEY_FPR}" \
        "${HOST}" bash -c "set -euo pipefail; $(declare -f $(compgen -A function h_)); $*"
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

# h_key <url> <file> <fingerprint>: downloads a signing key and accepts only that one key.
h_key() {
    local found
    curl -fsSL --retry 3 -o "$2" "$1"
    found="$(gpg --show-keys --with-colons "$2" |
        awk -F: '$1 == "pub" { p = 1 } $1 == "fpr" && p { print $10; p = 0 }')"
    if [[ "${found}" != "$3" ]]; then
        echo "the key at $1 is '${found}', expected $3"
        return 1
    fi
    echo "ok key $3"
}

h_kanidm_repository() {
    local codename
    # shellcheck disable=SC1091 # a file of the host
    codename="$(. /etc/os-release && echo "${VERSION_CODENAME}")"
    h_key https://kanidm.github.io/kanidm_ppa/kanidm_ppa.asc /usr/share/keyrings/kanidm_ppa.asc "${KANIDM_KEY_FPR}"
    echo "deb [signed-by=/usr/share/keyrings/kanidm_ppa.asc] https://kanidm.github.io/kanidm_ppa ${codename} stable" \
        >/etc/apt/sources.list.d/kanidm_ppa.list
    apt-get update -qq -o APT::Update::Error-Mode=any
    if ! apt-cache show kanidm-unixd >/dev/null 2>&1; then
        echo "Kanidm publishes no kanidm-unixd for ${codename} $(dpkg --print-architecture): not covered"
        return 1
    fi
}

h_installed() {
    local p
    for p in "$@"; do
        if [[ "$(dpkg-query -W -f '${db:Status-Status}' "${p}")" != installed ]]; then
            echo "${p} is not installed"
            return 1
        fi
        echo "ok installed ${p} $(dpkg-query -W -f '${Version}' "${p}")"
    done
}

# Gone, or removed with only its configuration left: nothing half installed either.
h_removed() {
    local p status
    for p in "$@"; do
        status="$(dpkg-query -W -f '${db:Status-Status}' "${p}" 2>/dev/null || true)"
        case "${status}" in
            "" | not-installed | config-files) ;;
            *)
                echo "${p} is still there: ${status}"
                return 1
                ;;
        esac
    done
    echo "ok removed: $*"
}

# The PAM and NSS modules that people sign in with are Kanidm's own files, and are configured.
h_kanidm_modules() {
    local file db
    for file in "$(dpkg -L libpam-kanidm | grep '/pam_kanidm\.so$')" \
        "$(dpkg -L libnss-kanidm | grep '/libnss_kanidm\.so\.2$')"; do
        if [[ ! -f "${file}" || -L "${file}" ]]; then
            echo "not a module of Kanidm: '${file}'"
            return 1
        fi
        echo "ok ${file}"
    done
    for file in /etc/pam.d/common-{auth,account,session,password}; do
        if ! grep -q 'pam_kanidm\.so' "${file}"; then
            echo "${file} does not use pam_kanidm.so:"
            cat "${file}"
            return 1
        fi
    done
    if grep -r 'pam_kubidm' /etc/pam.d; then
        echo "PAM still uses the module of Kubidm"
        return 1
    fi
    for db in passwd group; do
        if ! grep -qE "^${db}:.*[[:space:]]kanidm([[:space:]]|$)" /etc/nsswitch.conf; then
            echo "nsswitch.conf does not use kanidm for ${db}"
            return 1
        fi
    done
    echo "ok PAM and NSS use the modules of Kanidm"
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

h_install_kanidm() {
    h_kanidm_repository
    apt-get install -y -qq kanidm kanidm-unixd >/dev/null
    h_installed kanidm kanidm-unixd libpam-kanidm libnss-kanidm
}

# What the administrator of a host does after installing Kanidm's packages.
h_configure() {
    local sshd=/etc/ssh/sshd_config.d/10-kanidm.conf
    install -m 644 /c1/ca.pem /etc/kanidm/ca.pem
    printf 'uri = "%s"\nca_path = "/etc/kanidm/ca.pem"\n' "${ORIGIN}" >/etc/kanidm/config
    # Never a TPM: a runner can have one, and hosts with one are not covered.
    printf '%s\n' "version = '2'" 'hsm_type = "soft"' '[kanidm]' \
        'pam_allowed_login_groups = ["c1_login"]' >/etc/kanidm/unixd
    sed -i -E '/^(passwd|group):/ s/$/ kanidm/' /etc/nsswitch.conf

    # The lines that Kanidm's own file says to uncomment.
    sed -i -E 's/^#(PubkeyAuthentication|UsePAM|AuthorizedKeysCommand|AuthorizedKeysCommandUser) /\1 /' "${sshd}"
    if ! grep -q '^AuthorizedKeysCommand /usr/sbin/kanidm_ssh_authorizedkeys ' "${sshd}"; then
        echo "${sshd} has no AuthorizedKeysCommand as expected:"
        cat "${sshd}"
        return 1
    fi
    echo 'PasswordAuthentication yes' >/etc/ssh/sshd_config.d/00-test.conf
    mkdir -p /run/sshd # sshd -T and -t need it, and nothing has started sshd yet on some releases
    # Newer releases would refuse localhost after the sign-ins that have to fail.
    if grep -qi persourcepenalties <<<"$(sshd -T)"; then
        echo 'PerSourcePenalties no' >>/etc/ssh/sshd_config.d/00-test.conf
    fi
    sshd -t
    systemctl disable --now ssh.socket >/dev/null 2>&1 || true
    systemctl restart ssh
    systemctl restart kanidm-unixd
    h_running kanidm-unixd kanidm-unixd-tasks ssh

    # By gid, which every sudo implementation reads the same way.
    local entry gid
    entry="$(h_retry getent group c1_sudo)"
    IFS=: read -r _ _ gid _ <<<"${entry}"
    echo "%#${gid} ALL=(ALL:ALL) ALL" >/etc/sudoers.d/c1
    chmod 440 /etc/sudoers.d/c1
    visudo -cf /etc/sudoers.d/c1
}

# As on the package page of the book, with the same apt commands, then purge what was replaced.
h_move_to_kubidm() {
    local site=https://pando85.github.io/kubidm/apt
    h_key "${site}/kubidm-archive-keyring.asc" /usr/share/keyrings/kubidm-archive-keyring.asc "${KUBIDM_KEY_FPR}"
    curl -fsSL --retry 3 -o /etc/apt/sources.list.d/kubidm.sources "${site}/kubidm-testing.sources"
    apt update -qq -o APT::Update::Error-Mode=any
    apt install -y -qq kubidm-archive-keyring kubidm kubidm-unixd >/dev/null
    h_installed kubidm kubidm-unixd libpam-kubidm libnss-kubidm
    h_removed kanidm kanidm-unixd libpam-kanidm libnss-kanidm
    # Nothing is restarted by hand: people have to be able to sign in right after the change.
    h_running kubidm-unixd kubidm-unixd-tasks kanidm-unixd
    dpkg --purge kanidm kanidm-unixd libpam-kanidm libnss-kanidm
    rm /etc/apt/sources.list.d/kanidm_ppa.list
    h_running kubidm-unixd kubidm-unixd-tasks
}

# As on the package page of the book, with the same apt commands.
h_back_to_kanidm() {
    local left
    h_kanidm_repository
    # Keep the changed configuration files, which is also what dpkg answers by default.
    apt-get install -y -qq -o Dpkg::Options::=--force-confold \
        kanidm kanidm-unixd libpam-kanidm libnss-kanidm >/dev/null
    h_installed kanidm kanidm-unixd libpam-kanidm libnss-kanidm
    apt-get purge -y -qq kubidm-archive-keyring >/dev/null
    rm /etc/apt/sources.list.d/kubidm.sources
    h_removed kubidm kubidm-unixd libpam-kubidm libnss-kubidm kubidm-archive-keyring
    # And no other package of ours.
    left="$(dpkg-query -W -f '${db:Status-Status} ${Package}\n' '*kubidm*' |
        grep -vE '^(not-installed|config-files) ' || true)"
    if [[ -n "${left}" ]]; then
        echo "packages of Kubidm are left: ${left}"
        return 1
    fi
    h_kanidm_modules
    h_running kanidm-unixd kanidm-unixd-tasks
}

# The daemon only looks for a server that was gone every few minutes.
h_reconnect() {
    systemctl restart kanidm-unixd
    h_running kanidm-unixd kanidm-unixd-tasks
}

# sudo opens a PAM session, and scripts read what it writes: also without the daemons.
h_sudo_output_without_daemon() {
    local out
    if dpkg --compare-versions "$(dpkg-query -W -f '${Version}' libpam-kubidm)" lt 1.13.0~rc.7; then
        echo "this version writes its errors to stdout: not covered"
        return 0
    fi
    trap 'systemctl start kubidm-unixd kubidm-unixd-tasks' EXIT
    systemctl stop kubidm-unixd-tasks kubidm-unixd
    out="$(sudo -n echo the-output </dev/null)"
    h_expect "stdout of sudo with the daemons stopped" the-output "${out}"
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

# A local account that has expired can't sign in with an SSH key.
h_expired_local_account() {
    local user=c1_local out
    useradd --create-home --shell /bin/bash "${user}"
    install -d -m 700 -o "${user}" -g "${user}" "/home/${user}/.ssh"
    ssh-keygen -y -f /c1/id >"/home/${user}/.ssh/authorized_keys"
    # The password is locked, which must not matter.
    out="$(h_retry h_ssh_key "${user}" 'id -un')"
    h_expect "SSH with key, local account" "${user}" "${out}"

    # The tasks daemon sends a change to the other one after some seconds.
    usermod --expiredate 1970-01-02 "${user}"
    if dpkg --compare-versions "$(dpkg-query -W -f '${Version}' kubidm-unixd)" lt 1.13.0~rc.7; then
        echo "this version does not refuse expired local accounts in the account phase: not covered"
    else
        h_retry h_ssh_key_refused "${user}"
        echo "ok an expired local account is refused"
    fi
    usermod --expiredate '' "${user}"
    out="$(h_retry h_ssh_key "${user}" 'id -un')"
    h_expect "SSH with key, local account that no longer expires" "${user}" "${out}"
}

h_ssh_key_refused() {
    ! h_ssh_key "$1" true
}

# h_sudo <user>: prints the uid that sudo gives after asking for the password.
h_sudo() {
    printf '%s\n' "${UNIX_PW}" | h_ssh_key "$1" "sudo -S -k -p '' id -u"
}

# h_expect <what> <expected> <actual>
h_expect() {
    if [[ "$2" != "$3" ]]; then
        echo "MISMATCH $1: expected '$2' got '$3'"
        return 1
    fi
    echo "ok $1"
}

# h_checks <kanidm|kubidm> <online|offline> [command line tools...]: whose daemon has to be
# installed, and whether the server is there.
h_checks() {
    local daemon="$1" mode="$2" user="c1_user@${DOMAIN}" other="c1_other@${DOMAIN}" out groups group cli
    shift 2

    # A list must not pass with the packages of the step before.
    h_installed "${daemon}-unixd"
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
    out="$(h_retry h_ssh_key "${user}" 'id -un')"
    h_expect "SSH with key" "${user}" "${out}"
    out="$(h_retry h_sudo "${user}")"
    h_expect "sudo" 0 "${out}"

    if [[ "${mode}" == online ]]; then
        getent passwd c1_other >/dev/null
        if h_ssh_password "${other}" true; then
            echo "${other} signed in, but is in no group that may"
            return 1
        fi
        echo "ok an account outside of the login group is refused"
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

s_images() {
    local tool
    for tool in docker curl jq ssh-keygen; do
        command -v "${tool}" >/dev/null || {
            echo "missing required tool: ${tool}"
            return 1
        }
    done
    ensure_image "${NEW_SERVER_IMAGE}" &
    local server=$!
    ensure_image "${TOOLS_IMAGE}" &
    local tools=$!
    # The host: a minimal systemd with sshd. The base image forbids to start services.
    docker build -t "${HOST_IMAGE}" - <<EOF
FROM ${HOST_BASE_IMAGE}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
      ca-certificates curl dbus gpg openssh-client openssh-server sshpass sudo systemd systemd-sysv \\
 && rm -f /usr/sbin/policy-rc.d
CMD ["/sbin/init"]
EOF
    wait "${server}"
    wait "${tools}"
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
    adm person ssh add-publickey c1_user test "$(cat "${WORK_DIR}/id.pub")"
}

s_host() {
    local deadline=$((SECONDS + 60)) state=""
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
    docker exec "${HOST}" journalctl --no-pager >"${ARTIFACT_DIR}/containers/host-journal.log" 2>&1
    docker rm -f "${HOST}" >/dev/null 2>&1
    docker image rm "${HOST_IMAGE}" >/dev/null 2>&1
}

# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
phase "Debian packages on ${HOST_BASE_IMAGE} $(uname -m) (${RUN_ID})"
log "artifacts: ${ARTIFACT_DIR}"

phase "Setup"
step "pull the server and tools images, build the host image" s_images
step "start the server" s_server
step "create accounts, groups and an SSH key" s_accounts
step "start the host" s_host

phase "1. Packages of upstream Kanidm"
K="Kanidm's packages"
check "${K}: install from Kanidm's repository (a failure here can be theirs)" host h_install_kanidm
check "${K}: configure the host" host h_configure
check "${K}: sign-in and command line tool" host h_checks kanidm online kanidm
step "stop the server" stop_idm
check "${K}: sign-in with the server stopped" host h_checks kanidm offline

phase "2. Move to the packages of Kubidm"
check "move to Kubidm's packages, with the server stopped" host h_move_to_kubidm
check "Kubidm's packages: sign-in right after the move, from the cache of Kanidm's daemon" host h_checks kubidm offline
step "start the server" start_idm
check "Kubidm's packages: the daemon reaches the server again" host h_reconnect
check "Kubidm's packages: sign-in and command line tool" host h_checks kubidm online kubidm kanidm
check "Kubidm's packages: local account with an expiry date" host h_expired_local_account
# The daemon has not noticed this yet when the first sign-in comes.
step "stop the server" stop_idm
check "Kubidm's packages: sign-in when the server is lost while the daemon runs" host h_checks kubidm offline
step "start the server" start_idm
check "Kubidm's packages: sudo writes only what the command does" host h_sudo_output_without_daemon

phase "3. Back to the packages of upstream Kanidm"
check "back to Kanidm's packages" host h_back_to_kanidm
check "${K} again: sign-in and command line tool" host h_checks kanidm online kanidm
step "stop the server" stop_idm
check "${K} again: sign-in with the server stopped" host h_checks kanidm offline

finish "Debian packages on ${HOST_BASE_IMAGE} $(uname -m)"
