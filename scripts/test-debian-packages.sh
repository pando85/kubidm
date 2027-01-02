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
# The server, the host and the sign-in checks.
# shellcheck source=scripts/host-sign-in-lib.sh disable=SC1091
source scripts/host-sign-in-lib.sh

SUMMARY_HEADER="server: ${NEW_SERVER_IMAGE}, host: ${HOST_BASE_IMAGE} $(uname -m)"
HOST="${RUN_ID}-host"
HOST_IMAGE="${RUN_ID}-host-image"
# The primary keys that sign the two repositories. Kanidm publishes no fingerprint: this is the
# one of its key on 2026-12-31. Ours is the one on the package page of the book.
KANIDM_KEY_FPR=EA20E95D68A65191FE8CE79576CC814060B23E66
KUBIDM_KEY_FPR=E3EB114F65882DE85E6BB22332938220CE941C30

# ----------------------------------------------------------------------------
# Functions that run in the host (h_*), next to those of host-sign-in-lib.sh
# ----------------------------------------------------------------------------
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

# apt in the host asks nothing.
DEBIAN_FRONTEND=noninteractive
HOST_ENV+=(DEBIAN_FRONTEND KANIDM_KEY_FPR KUBIDM_KEY_FPR)

# For h_checks.
h_daemon_installed() {
    h_installed "$1-unixd"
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

s_images() {
    s_pull_images &
    local pull=$!
    ensure_image "${HOST_BASE_IMAGE}"
    # The host: a minimal systemd with sshd. The base image forbids to start services.
    docker build -t "${HOST_IMAGE}" - <<EOF
FROM ${HOST_BASE_IMAGE}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
      ca-certificates curl dbus gpg openssh-client openssh-server sshpass sudo systemd systemd-sysv \\
 && rm -f /usr/sbin/policy-rc.d
CMD ["/sbin/init"]
EOF
    wait "${pull}"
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
