#!/usr/bin/env bash
# shellcheck disable=SC2034,SC2153 # the sourced libraries read and set the variables
# The AUR packages of the Unix integration against our server, on Arch Linux and on the architecture
# of this machine. The host is a container with systemd and sshd.
#
#   1. A new host with kubidm-unixd-clients, built from this checkout, beside kubidm-clients. It is
#      set up with the commands and the PAM file of the book
#      (book/src/integrations/pam_and_nsswitch.md), which this script reads from there.
#   2. kubidm-unixd-clients-bin in its place, if the directory has one, and then the way back of the
#      book.
#   3. A host with kanidm-unixd-clients-bin of the AUR moves to ours, as the book says. That package
#      is not ours: a failure to build or to start it can be theirs.
#
# After each step: getent, id and groups, SSH with key and with password, sudo, and the command line
# tool, then sign-in again with the server stopped. Local accounts have to work as before at each of
# these steps, and an expired one has to stay out.
#
# Usage: scripts/test-arch-unixd.sh <directory with the packages>
# The directory has kubidm-clients-*.pkg.tar.zst and kubidm-unixd-clients-*.pkg.tar.zst, and may have
# kubidm-unixd-clients-bin-*.pkg.tar.zst. The server is SERVER_IMAGE and the admin CLI is
# TOOLS_IMAGE, both ":devel" by default.
# Requires: docker (privileged containers), curl, jq, ssh-keygen. The environment of
# scripts/upgrade-test-lib.sh (ARTIFACT_DIR, KEEP_ENV, WORK_DIR) applies.

if [[ $# -ne 1 || ! -d "$1" ]]; then
    echo "usage: $0 <directory with the packages>" >&2
    exit 2
fi
PACKAGES="$(cd "$1" && pwd)"

TEST_NAME=arch-unixd
UPGRADE_DOMAIN=idm.packages.test
NEW_SERVER_IMAGE="${SERVER_IMAGE:-ghcr.io/pando85/kubidmd:devel}"
TOOLS_IMAGE="${TOOLS_IMAGE:-ghcr.io/pando85/kubidm-tools:devel}"
SETUP_FAILED_NOTE="A setup step failed: the packages were not tested."
# shellcheck source=scripts/upgrade-test-lib.sh disable=SC1091
source "$(dirname "${BASH_SOURCE[0]}")/upgrade-test-lib.sh"
# The server, the host and the sign-in checks.
# shellcheck source=scripts/host-sign-in-lib.sh disable=SC1091
source scripts/host-sign-in-lib.sh

HOST_IMAGE="${RUN_ID}-host-image"
BOOK=book/src/integrations/pam_and_nsswitch.md
# The blocks of the book that have "<!-- arch-test: NAME -->" above them.
BLOCKS=(configure start nsswitch backup system-auth sshd sudo move-before move-after back-before back-after undo pambase)
# /etc/pam.d/system-auth of pambase 20260616, which the file in the book was made from.
STOCK_SYSTEM_AUTH=2bb19ead55a7b9014d107eec63cc015426c39d93ddc8af3322649ff5f8b45d5b
HOST_ENV+=(STOCK_SYSTEM_AUTH)

# ----------------------------------------------------------------------------
# Functions that run in the host (h_*), next to those of host-sign-in-lib.sh
# ----------------------------------------------------------------------------
# For h_checks.
h_daemon_installed() {
    local p installed
    installed="$(pacman -Qq)"
    for p in "$1-unixd-clients" "$1-unixd-clients-bin"; do
        if grep -qx "${p}" <<<"${installed}"; then
            echo "ok installed $(pacman -Q "${p}")"
            return 0
        fi
    done
    echo "no package of the daemon of $1 is installed"
    return 1
}

# The one package file of this name: h_package <name>.
h_package() {
    local files
    files=(/c1/packages/"$1"-[0-9]*.pkg.tar.zst)
    if [[ "${#files[@]}" != 1 || ! -f "${files[0]}" ]]; then
        echo "expected one package $1, found: ${files[*]}" >&2
        return 1
    fi
    echo "${files[0]}"
}

# What a package must leave alone.
h_etc_sums() {
    find /etc/pam.d /etc/nsswitch.conf /etc/ssh -type f -print0 | sort -z | xargs -0 sha256sum
}

h_untouched() {
    local unit
    # ssh-keygen of sshd makes its keys, which no package of ours does.
    if ! diff <(grep -v '/ssh_host_' <<<"$1") <(h_etc_sums | grep -v '/ssh_host_'); then
        echo "the package changed files of /etc"
        return 1
    fi
    for unit in kubidm-unixd kubidm-unixd-tasks; do
        if systemctl is-active --quiet "${unit}" || systemctl is-enabled --quiet "${unit}" 2>/dev/null; then
            echo "the package enabled or started ${unit}"
            return 1
        fi
    done
    echo "ok nothing of PAM, nsswitch and sshd changed, and no daemon was enabled or started"
}

h_sshd() {
    printf '%s\n' 'PasswordAuthentication yes' 'PermitRootLogin yes' 'PerSourcePenalties no' >/etc/ssh/sshd_config.d/00-test.conf
    sshd -t
    systemctl enable sshd
    systemctl restart sshd
    h_running sshd
}

# Local accounts, made while the host knows nothing of Kubidm.
h_local_accounts() {
    local user home
    for user in c1_local c1_expired; do
        useradd --create-home "${user}"
        home="$(getent passwd "${user}" | cut -d: -f6)"
        printf '%s:%s\n' "${user}" "${UNIX_PW}" | chpasswd
        install -d -m 700 -o "${user}" -g "${user}" "${home}/.ssh"
        ssh-keygen -y -f /c1/id >"${home}/.ssh/authorized_keys"
        chown "${user}:${user}" "${home}/.ssh/authorized_keys"
    done
    printf 'root:%s\n' "${UNIX_PW}" | chpasswd
    echo 'c1_local ALL=(ALL:ALL) ALL' >/etc/sudoers.d/c1-local
    chmod 440 /etc/sudoers.d/c1-local
    h_retry h_ssh_key c1_expired true
    usermod --expiredate 1970-01-02 c1_expired
    h_local
}

# h_local [without-expired]. Local accounts and root: a wrong password is never enough, and the
# right one still works.
h_local() {
    local user out
    for user in c1_local root; do
        out="$(h_retry h_ssh_password "${user}" 'id -un')"
        h_expect "${user}: SSH with password" "${user}" "${out}"
        h_password_refused "${user}" not-the-password "${user}: a wrong password is refused"
    done
    out="$(h_retry h_ssh_key c1_local 'id -un')"
    h_expect "local account: SSH with key" c1_local "${out}"
    out="$(h_retry h_sudo c1_local)"
    h_expect "local account: sudo" 0 "${out}"
    if printf 'not-the-password\n' | h_ssh_key c1_local "sudo -S -k -p '' id -u"; then
        echo "sudo took a wrong password of c1_local"
        exit 1
    fi
    echo "ok local account: sudo refuses a wrong password"
    if [[ "${1:-}" == without-expired ]]; then
        return 0
    fi
    if h_ssh_key c1_expired true; then
        echo "c1_expired signed in with its key, but the account has expired"
        return 1
    fi
    if h_ssh_password c1_expired true; then
        echo "c1_expired signed in with its password, but the account has expired"
        return 1
    fi
    echo "ok an expired local account is refused"
}

h_local_without_daemon() {
    # Not "h_local || ...": set -e is off in a function that is called like that.
    trap 'systemctl start kubidm-unixd kubidm-unixd-tasks' EXIT
    systemctl stop kubidm-unixd-tasks kubidm-unixd
    h_local
    h_password_refused "c1_user@${DOMAIN}" not-the-password \
        "without the daemons, a wrong password of a Kubidm account is refused"
}

# What is left when the package goes away and PAM still names the module.
h_local_without_module() {
    local module=/usr/lib/security/pam_kubidm.so
    # shellcheck disable=SC2064 # the path as it is now
    trap "mv ${module}.away ${module}" EXIT
    mv "${module}" "${module}.away"
    h_local
}

# What the daemon says when it is asked about a local account and does not have the current file.
h_daemon_is_behind() {
    grep -q 'is left to pam_kubidm or pam_unix' \
        <<<"$(journalctl -u kubidm-unixd --after-cursor="$1")"
}

h_journal_cursor() {
    local cursor
    cursor="$(journalctl -u kubidm-unixd -n 0 --show-cursor | sed -n 's/^-- cursor: //p')"
    [[ -n "${cursor}" ]] || exit 1
    echo "${cursor}"
}

# h_daemon_is_current <user>. A wrong password is one that pam_unix leaves to the daemon.
h_daemon_is_current() {
    local since
    since="$(h_journal_cursor)" || exit 1
    h_password_refused "$1" not-the-password "$1: a wrong password is refused"
    faillock --user "$1" --reset
    # Not before the daemon has written what it had to say.
    sleep 2
    journalctl --sync
    ! h_daemon_is_behind "${since}"
}

# h_old_password_refused <user> <password> <what>. The module refuses an old password by itself, so
# this also shows that the daemon was asked and still had the old one.
h_old_password_refused() {
    local since
    since="$(h_journal_cursor)"
    h_password_refused "$1" "$2" "$3"
    faillock --user "$1" --reset
    h_retry h_daemon_is_behind "${since}"
    echo "ok the daemon still had the old password"
}

# kubidm-unixd has "Upholds=" for kubidm-unixd-tasks: a stop alone is undone at once while the
# daemon runs. Masked, it stays stopped.
h_tasks_stop() {
    systemctl mask --runtime kubidm-unixd-tasks
    systemctl stop kubidm-unixd-tasks
    h_expect "kubidm-unixd-tasks is stopped" inactive "$(systemctl is-active kubidm-unixd-tasks)"
}

h_tasks_start() {
    systemctl unmask --runtime kubidm-unixd-tasks
    systemctl start kubidm-unixd-tasks
}

# The old password of a local account stays refused, also when kubidm-unixd-tasks is not running.
h_old_password() {
    local user=c1_old out
    trap 'h_tasks_start; systemctl start kubidm-unixd; faillock --reset' EXIT
    useradd --create-home "${user}"
    printf '%s:%s\n' "${user}" "${UNIX_PW}" | chpasswd
    systemctl restart kubidm-unixd-tasks
    h_retry h_daemon_is_current "${user}"
    h_retry h_ssh_password "${user}" true

    h_tasks_stop
    h_expect "kubidm-unixd runs on" active "$(systemctl is-active kubidm-unixd)"
    passwd -l "${user}"
    h_old_password_refused "${user}" "${UNIX_PW}" "after passwd -l, the old password is refused"

    passwd -u "${user}"
    h_tasks_start
    h_retry h_daemon_is_current "${user}"
    out="$(h_retry h_ssh_password "${user}" 'id -un')"
    h_expect "${user}: SSH after passwd -u" "${user}" "${out}"

    h_tasks_stop
    printf '%s:new-%s\n' "${user}" "${UNIX_PW}" | chpasswd
    h_old_password_refused "${user}" "${UNIX_PW}" "after a password change, the old password is refused"
    out="$(UNIX_PW="new-${UNIX_PW}" h_retry h_ssh_password "${user}" 'id -un')"
    h_expect "${user}: SSH with the new password" "${user}" "${out}"
}

# h_without_each_line <running|stopped>, the daemons: the lines that the book adds to the file of
# pambase, removed one at a time and two neighbours at a time (which takes both of "auth"), then the
# "pam_localuser" and "pam_deny" lines of "account" together, and all three lines of "account".
h_without_each_line() {
    local file=/etc/pam.d/system-auth copy=/tmp/system-auth.book added='pam_(kubidm|localuser|deny)\.so'
    local lines account i removals removal n script expired out
    cp "${file}" "${copy}"
    # shellcheck disable=SC2064 # the paths as they are now
    trap "cp ${copy} ${file}; systemctl start kubidm-unixd kubidm-unixd-tasks" EXIT
    if [[ "$1" == stopped ]]; then
        systemctl stop kubidm-unixd-tasks kubidm-unixd
    fi
    mapfile -t lines < <(grep -nE "^-?(auth|account|password|session) .*${added}" "${copy}" | cut -d: -f1)
    if [[ "${#lines[@]}" != 6 ]]; then
        echo "expected 6 lines that the book adds, found these line numbers: ${lines[*]}"
        return 1
    fi
    # pam_localuser, pam_kubidm and pam_deny.
    mapfile -t account < <(grep -nE "^account .*${added}" "${copy}" | cut -d: -f1)
    if [[ "${#account[@]}" != 3 ]]; then
        echo "expected 3 lines of \"account\", found these line numbers: ${account[*]}"
        return 1
    fi
    removals=("${lines[@]}")
    for ((i = 0; i + 1 < ${#lines[@]}; i++)); do
        removals+=("${lines[i]} ${lines[i + 1]}")
    done
    removals+=("${account[0]} ${account[2]}" "${account[*]}")

    for removal in "${removals[@]}"; do
        script=""
        echo "ok without these lines:"
        for n in ${removal}; do
            sed -n "${n}p" "${copy}"
            script+="${n}d;"
        done
        sed "${script}" "${copy}" >"${file}"
        # Without both the pam_kubidm and the pam_deny line of "account", "pam_localuser" skips
        # pam_unix, and an expired local account gets in. The book says never to remove lines.
        expired=""
        if grep -qE '^account .*pam_localuser\.so' "${file}" &&
            ! grep -qE '^account .*pam_(kubidm|deny)\.so' "${file}"; then
            expired=without-expired
        fi
        h_local "${expired}"
        # Without "pam_localuser", pam_kubidm still decides about a Kubidm account. Without all
        # three lines pam_unix does, which has no shadow entry for it and refuses it.
        if [[ "$1" == running && "${removal}" == "${account[0]} ${account[2]}" ]]; then
            out="$(h_retry h_ssh_password "c1_user@${DOMAIN}" 'id -un')"
            h_expect "a Kubidm account still signs in" "c1_user@${DOMAIN}" "${out}"
        elif [[ "$1" == running && "${removal}" == "${account[*]}" ]]; then
            h_password_refused "c1_user@${DOMAIN}" "${UNIX_PW}" "pam_unix alone refuses a Kubidm account"
        fi
        h_password_refused "c1_user@${DOMAIN}" not-the-password "a wrong password of a Kubidm account is refused"
        h_password_refused "c1_other@${DOMAIN}" "${UNIX_PW}" "an account outside of the login group is refused"
        # Those refusals count, and would lock the accounts for the checks that follow.
        faillock --reset
    done
}

# The command line tool and the Unix integration, which have to install side by side.
h_install() {
    local before clients unixd
    before="$(h_etc_sums)"
    clients="$(h_package kubidm-clients)"
    unixd="$(h_package kubidm-unixd-clients)"
    pacman -U --noconfirm "${clients}" "${unixd}"
    h_untouched "${before}"
}

h_stock_pam() {
    local sum
    sum="$(sha256sum /etc/pam.d/system-auth)"
    if [[ "${sum%% *}" != "${STOCK_SYSTEM_AUTH}" ]]; then
        echo "pambase changed its system-auth ($(pacman -Q pambase)). Bring the file in the book up to date,"
        echo "then this checksum in scripts/test-arch-unixd.sh. The file is now:"
        cat /etc/pam.d/system-auth
        return 1
    fi
    echo "ok system-auth is the one of pambase that the book was written for"
}

# One block of the book, as the administrator of the host types it.
h_book() {
    echo "--- the book: $1"
    cat "/c1/book/$1"
    echo "---"
    bash -euo pipefail "/c1/book/$1"
}

h_configure_as_the_book_says() {
    local out
    h_book configure
    install -m 644 /c1/ca.pem /etc/kubidm/ca.pem
    echo 'ca_path = "/etc/kubidm/ca.pem"' >>/etc/kubidm/config
    h_book start
    h_running kubidm-unixd kubidm-unixd-tasks
    h_retry h_is_online
    out="$(kubidm-unix status 2>&1)"
    grep -qx 'Kubidm: online' <<<"${out}"
    h_book nsswitch
    grep -qE '^passwd: kubidm files' /etc/nsswitch.conf
    grep -qE '^group: kubidm files' /etc/nsswitch.conf
    h_book backup
    install -m 644 /c1/book/system-auth /etc/pam.d/system-auth
    h_book sshd
    h_running sshd
    h_retry getent group c1_sudo >/dev/null
    h_book sudo
}

# pacman asks to remove the package that conflicts, and --noconfirm answers no.
h_pacman_replace() {
    pacman -U "$1" < <(yes)
}

h_gone() {
    if grep -qx "$1" <<<"$(pacman -Qq)"; then
        echo "$1 is still installed"
        return 1
    fi
    echo "ok $1 is gone"
}

h_replace_by_bin() {
    local before bin
    before="$(h_etc_sums)"
    bin="$(h_package kubidm-unixd-clients-bin)"
    h_pacman_replace "${bin}"
    h_gone kubidm-unixd-clients
    if ! diff <(echo "${before}") <(h_etc_sums); then
        echo "the change of package changed files of /etc"
        return 1
    fi
    # As the message of the package says.
    systemctl daemon-reload
    systemctl restart kubidm-unixd
    h_running kubidm-unixd kubidm-unixd-tasks
}

h_reconnect() {
    systemctl restart kubidm-unixd
    h_running kubidm-unixd kubidm-unixd-tasks
}

h_undo() {
    cp /root/nsswitch.conf.backup /tmp/nsswitch.stock
    h_book undo
    h_stock_pam
    diff /tmp/nsswitch.stock /etc/nsswitch.conf
    if grep -r 'kubidm' /etc/pam.d /etc/nsswitch.conf /etc/ssh; then
        echo "Kubidm is still configured"
        return 1
    fi
    if getent passwd c1_user; then
        echo "the host still knows the accounts of Kubidm"
        return 1
    fi
    h_running sshd
    h_local
}

# On a moved host there are no backups of PAM and nsswitch: the block of the book must do nothing.
h_undo_without_backup() {
    local before
    before="$(h_etc_sums)"
    if h_book undo; then
        echo "the block that undoes the setup ran without a backup"
        return 1
    fi
    if ! diff <(echo "${before}") <(h_etc_sums); then
        echo "the block that undoes the setup changed files of /etc without a backup"
        return 1
    fi
    h_running kubidm-unixd kubidm-unixd-tasks
    pacman -Q kubidm-unixd-clients
}

# For a host without a backup that wants to use neither.
h_pambase_back() {
    local before
    before="$(sha256sum </etc/pam.d/system-auth)"
    h_book pambase
    h_expect "a copy of the file from before" "${before}" "$(sha256sum </root/system-auth.replaced)"
    h_stock_pam
    h_local
}

h_back_to_kanidm() {
    h_book back-before
    h_pacman_replace /home/builder/kanidm-bin/kanidm-unixd-clients-bin-[0-9]*.pkg.tar.zst
    h_gone kubidm-unixd-clients
    h_book back-after
    h_running kanidm-unixd kanidm-unixd-tasks
}

h_install_kanidm() {
    local dir=/home/builder/kanidm-bin
    # --nodeps: it is one of several packages of this PKGBUILD, and pacman -U gets what it needs.
    runuser -l builder -c "git clone --depth 1 https://aur.archlinux.org/kanidm-bin.git ${dir} &&
        cd ${dir} && makepkg --nodeps --noconfirm"
    pacman -U --noconfirm "${dir}"/kanidm-unixd-clients-bin-[0-9]*.pkg.tar.zst
    pacman -Q kanidm-unixd-clients-bin
}

# A host that uses Kanidm's package, with the PAM file of the book and the names of Kanidm.
h_configure_kanidm() {
    local entry gid
    install -d -m 755 /etc/kanidm
    install -m 644 /c1/ca.pem /etc/kanidm/ca.pem
    printf 'uri = "%s"\nca_path = "/etc/kanidm/ca.pem"\n' "${ORIGIN}" >/etc/kanidm/config
    # Never a TPM: a runner can have one, and hosts with one are not covered.
    printf '%s\n' "version = '2'" 'hsm_type = "soft"' '[kanidm]' \
        'pam_allowed_login_groups = ["c1_login"]' >/etc/kanidm/unixd
    chmod 644 /etc/kanidm/config /etc/kanidm/unixd
    # Its tasks unit has no [Install], and the other one brings it along.
    systemctl enable kanidm-unixd
    systemctl start kanidm-unixd
    h_running kanidm-unixd kanidm-unixd-tasks
    sed -i -E 's/^(passwd|group):[[:space:]]*/\1: kanidm /' /etc/nsswitch.conf
    sed 's/pam_kubidm/pam_kanidm/' /c1/book/system-auth >/etc/pam.d/system-auth
    printf '%s\n' 'PubkeyAuthentication yes' 'UsePAM yes' \
        'AuthorizedKeysCommand /usr/bin/kanidm_ssh_authorizedkeys %U' \
        'AuthorizedKeysCommandUser nobody' >/etc/ssh/sshd_config.d/10-kanidm.conf
    sshd -t
    systemctl restart sshd
    h_running sshd
    entry="$(h_retry getent group c1_sudo)"
    IFS=: read -r _ _ gid _ <<<"${entry}"
    echo "%#${gid} ALL=(ALL:ALL) ALL" >/etc/sudoers.d/c1
    chmod 440 /etc/sudoers.d/c1
}

h_move_to_kubidm() {
    local unixd
    unixd="$(h_package kubidm-unixd-clients)"
    h_book move-before
    h_pacman_replace "${unixd}"
    h_gone kanidm-unixd-clients-bin
    h_book move-after
    h_running kubidm-unixd kubidm-unixd-tasks kanidm-unixd
}

# ----------------------------------------------------------------------------
# Host image, packages and book
# ----------------------------------------------------------------------------
# book <name>: the code block of the book below "<!-- arch-test: NAME -->".
book() {
    awk -v marker="<!-- arch-test: $1 -->" '
        { line = $0; sub(/^ +/, "", line) }
        line == marker { found = 1; next }
        found && line ~ /^```/ { if (inside) exit; inside = 1; indent = index($0, "`") - 1; next }
        inside { print substr($0, indent + 1) }
    ' "${BOOK}"
}

# substitute <file> <text of the book> <text for the test>: fails if the book does not have the text.
substitute() {
    grep -qF -- "$2" "$1" || {
        echo "the book no longer has '$2' in this block: $1"
        return 1
    }
    sed -i "s|$2|$3|g" "$1"
}

s_book() {
    local name dir="${WORK_DIR}/book"
    mkdir -p "${dir}"
    for name in "${BLOCKS[@]}"; do
        book "${name}" >"${dir}/${name}"
        [[ -s "${dir}/${name}" ]] || {
            echo "the book has no block '${name}'"
            return 1
        }
    done
    substitute "${dir}/configure" https://idm.example.com "${ORIGIN}"
    substitute "${dir}/configure" posix_group c1_login
    substitute "${dir}/sudo" posix_group c1_sudo
    substitute "${dir}/undo" 'pacman -R ' 'pacman -R --noconfirm '
}

s_images() {
    s_pull_images &
    local pull=$!
    ensure_image archlinux:base-devel
    docker build -t "${HOST_IMAGE}" - <<EOF
FROM archlinux:base-devel
RUN pacman -Syu --noconfirm --needed curl git openssh sshpass sudo \\
 && ssh-keygen -A \\
 && useradd --create-home builder
CMD ["/usr/lib/systemd/systemd"]
EOF
    wait "${pull}"
}

s_files() {
    docker cp "${PACKAGES}" "${HOST}:/c1/packages"
    docker cp "${WORK_DIR}/book" "${HOST}:/c1/book"
}

# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------
SUMMARY_HEADER="server: ${NEW_SERVER_IMAGE}, host: Arch Linux $(uname -m)"
phase "Arch Linux packages on $(uname -m) (${RUN_ID})"
log "artifacts: ${ARTIFACT_DIR}"

phase "Setup"
step "read the commands of the book" s_book
step "pull the server and tools images, build the host image" s_images
step "start the server" s_server
step "create accounts, groups and an SSH key" s_accounts
HOST="${RUN_ID}-host"
step "start the host" s_host
step "copy the packages and the book to the host" s_files

phase "1. A new host, set up as the book says"
check "kubidm-unixd-clients installs beside kubidm-clients and changes nothing" host h_install
check "start sshd" host h_sshd
check "local accounts before Kubidm is configured" host h_local_accounts
check "the system-auth of pambase is the one that the book was written for" host h_stock_pam
check "configure the host as the book says" host h_configure_as_the_book_says
check "sign-in and command line tool" host h_checks kubidm online kubidm kanidm
check "local accounts" host h_local
step "stop the server" stop_idm
check "sign-in with the server stopped" host h_checks kubidm offline
check "local accounts with the server stopped" host h_local
step "start the server" start_idm
check "local accounts with the daemons stopped" host h_local_without_daemon
check "local accounts without the PAM module" host h_local_without_module
check "the old password of a local account, without kubidm-unixd-tasks" host h_old_password
check "with lines of the book removed" host h_without_each_line running
check "with lines of the book removed and the daemons stopped" host h_without_each_line stopped

if compgen -G "${PACKAGES}/kubidm-unixd-clients-bin-*.pkg.tar.zst" >/dev/null; then
    phase "2. The binaries of the release"
    check "kubidm-unixd-clients-bin replaces kubidm-unixd-clients" host h_replace_by_bin
    check "binaries of the release: sign-in and command line tool" host h_checks kubidm online kubidm
    step "stop the server" stop_idm
    check "binaries of the release: sign-in with the server stopped" host h_checks kubidm offline
    step "start the server" start_idm
else
    phase "2. No kubidm-unixd-clients-bin: not tested"
fi
check "undo it as the book says" host h_undo

phase "3. Move from kanidm-unixd-clients-bin of the AUR"
HOST="${RUN_ID}-moved"
step "start the second host" s_host
step "copy the packages and the book to the host" s_files
K="Kanidm's package"
check "${K}: build and install it from the AUR (a failure here can be theirs)" host h_install_kanidm
check "${K}: start sshd" host h_sshd
check "${K}: local accounts before it is configured" host h_local_accounts
check "${K}: configure the host" host h_configure_kanidm
check "${K}: sign-in" host h_checks kanidm online
step "stop the server" stop_idm
check "${K}: sign-in with the server stopped" host h_checks kanidm offline
check "move to our package as the book says, with the server stopped" host h_move_to_kubidm
check "our package: sign-in right after the move, from the cache of Kanidm's daemon" host h_checks kubidm offline
step "start the server" start_idm
check "our package: the daemon reaches the server again" host h_reconnect
check "our package: sign-in after the move" host h_checks kubidm online
check "our package: local accounts after the move" host h_local
check "the block of the book that undoes the setup does nothing without backups" host h_undo_without_backup
check "go back to Kanidm's package as the book says" host h_back_to_kanidm
check "${K} again: sign-in" host h_checks kanidm online
check "${K} again: local accounts" host h_local
check "put the PAM file of pambase back as the book says" host h_pambase_back

finish "Arch Linux packages on $(uname -m)"
