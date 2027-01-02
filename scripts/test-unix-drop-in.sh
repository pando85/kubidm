#!/usr/bin/env bash
# Smoke test: Kubidm's unix integration packages are a drop-in replacement for
# upstream Kanidm's on a Debian or Ubuntu host.
#
# Builds the Debian packages with cargo-deb, then in a clean container:
#   - prepares the state an upstream Kanidm host has: `kanidm` in nsswitch.conf and
#     a stand-in for the kanidm-unixd package, with its configuration files
#     (/etc/kanidm/{unixd,config} from upstream's v1.12.4 examples) and unit names,
#   - installs libnss-kubidm, libpam-kubidm and kubidm-unixd,
#   - checks the upstream config is used (not shadowed by a new /etc/kubidm),
#     the upstream binary, PAM and NSS names resolve, and glibc binds the
#     `_nss_kanidm_*` symbols for `passwd: kanidm`,
#   - checks that the PAM module writes nothing to the standard output of sudo,
#   - checks which local accounts pass the account phase of PAM, without and with the daemons,
#   - checks that a changed or locked local password counts at once, without the daemons, with them
#     and with kubidm-unixd-tasks stopped,
#   - purges kanidm-unixd, which must not delete the configuration in use,
#   - installs kanidm-unixd again, which must find its unit names free,
#   - switches once more on a host where the administrator diverted one of the files.
#
# It does not run systemd or a Kubidm server, so unit aliases, offline cache
# reuse and real logins are not covered here (see the unit tests).
#
# Usage: scripts/test-unix-drop-in.sh [--no-build] [image]
#   --no-build  reuse target/release artifacts (built with
#               KUBIDM_BUILD_PROFILE=release_debian)
#   image       container image, default debian:bookworm. It needs the glibc of this machine or
#               a newer one
# Requires: cargo-deb, docker (or CONTAINER_ENGINE=podman).
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

build=1
if [ "${1:-}" = "--no-build" ]; then
    build=0
    shift
fi
image="${1:-debian:bookworm}"
engine="${CONTAINER_ENGINE:-docker}"
fixtures=unix_integration/common/fixtures/kanidm-v1.12.4
out=target/debian-drop-in

rm -rf "$out"
options=(-o "$out")
[ "$build" = 1 ] || options+=(--no-build)
./scripts/build-debian-packages.sh "${options[@]}" nss_kubidm pam_kubidm kubidm_unix_int

# shellcheck source=scripts/container-pull-lib.sh disable=SC1091
source scripts/container-pull-lib.sh
ensure_image "$image"

"$engine" run --rm -i \
    -v "$PWD/$out:/debs:ro" \
    -v "$PWD/$fixtures:/fixtures:ro" \
    "$image" bash -s <<'EOF'
set -euo pipefail
fail() { echo "FAIL: $*" >&2; exit 1; }

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null
apt-get install -y -qq libpam-runtime binutils pamtester >/dev/null

# State left behind by upstream Kanidm's packages.
old=/tmp/kanidm-unixd
mkdir -p "$old"/DEBIAN "$old"/etc/kanidm "$old"/etc/ssh/sshd_config.d "$old"/usr/lib/systemd/system
cp /fixtures/unixd "$old"/etc/kanidm/unixd
cp /fixtures/kanidm "$old"/etc/kanidm/config
echo 'AuthorizedKeysCommand /usr/sbin/kanidm_ssh_authorizedkeys %u' > "$old"/etc/ssh/sshd_config.d/10-kanidm.conf
for unit in kanidm-unixd kanidm-unixd-tasks; do
    printf '[Service]\nExecStart=/bin/true\n' > "$old/usr/lib/systemd/system/$unit.service"
done
configs="/etc/kanidm/unixd /etc/kanidm/config /etc/ssh/sshd_config.d/10-kanidm.conf"
printf '%s\n' $configs > "$old"/DEBIAN/conffiles
cat > "$old"/DEBIAN/control <<'CONTROL'
Package: kanidm-unixd
Version: 1.12.4
Architecture: all
Maintainer: Kubidm <noreply@example.com>
Description: Stand-in for upstream Kanidm's package
CONTROL
dpkg-deb --root-owner-group -b "$old" /tmp/kanidm-unixd.deb >/dev/null
dpkg -i /tmp/kanidm-unixd.deb >/dev/null
config_sums=$(md5sum $configs)
sed -i -E 's/^(passwd|group):(.*)$/\1:\2 kanidm/' /etc/nsswitch.conf

# For a check below. apt refuses once the packages are in without tpm-udev.
apt-get install -y -qq sudo >/dev/null

# tpm-udev is not available in every release; it is only needed for TPM use.
dpkg -i --force-depends /debs/*.deb >/dev/null

[ ! -e /etc/kubidm/unixd ] || fail "/etc/kubidm/unixd was created and shadows /etc/kanidm/unixd"
[ ! -e /etc/kubidm/config ] || fail "/etc/kubidm/config was created and shadows /etc/kanidm/config"

for bin in kanidm_unixd kanidm_unixd_tasks kanidm_ssh_authorizedkeys kanidm-unix; do
    [ -x "/usr/sbin/$bin" ] || fail "/usr/sbin/$bin missing"
done

pam_dir=$(dirname "$(dpkg -L libpam-kubidm | grep '/pam_kubidm.so$')")
[ -e "$pam_dir/pam_kanidm.so" ] || fail "pam_kanidm.so missing"

nss=$(dpkg -L libnss-kubidm | grep '/libnss_kanidm.so.2$')
[ -e "$nss" ] || fail "libnss_kanidm.so.2 missing"
nm -D --defined-only "$nss" | grep -q ' _nss_kanidm_getpwnam_r$' || fail "_nss_kanidm_getpwnam_r not exported"

# glibc must load the module for `passwd: kanidm` and look up its symbols. No
# daemon runs, so the lookup itself returns not found.
lookups=$(LD_DEBUG=symbols getent passwd testaccount1 2>&1 || true)
grep -q 'symbol=_nss_kanidm_getpwnam_r;.*libnss_kanidm\.so\.2' <<<"$lookups" \
    || fail "glibc did not look up _nss_kanidm_getpwnam_r in libnss_kanidm.so.2"

# sudo opens a PAM session, and scripts read what it writes. With no daemon the module has an error
# to report, which must not be in there.
sudo -n echo the-output </dev/null >/tmp/sudo.out 2>/tmp/sudo.err || { cat /tmp/sudo.err; fail "sudo failed"; }
[ "$(cat /tmp/sudo.out)" = the-output ] || { cat /tmp/sudo.out; fail "sudo wrote more than the command"; }
grep -q 'Unix socket stream setup error' /tmp/sudo.err || { cat /tmp/sudo.err; fail "sudo did not run our module"; }

[ "$(cat /usr/lib/tmpfiles.d/kubidm-*.conf | grep -c '^L /run/kanidm-unixd ')" = 1 ] \
    || fail "expected exactly one tmpfiles entry for /run/kanidm-unixd"

# The upstream config, including its [kanidm] section, is what unixd uses.
cfg=$(/usr/sbin/kanidm_unixd --skip-root-check --configtest 2>&1 || true)
grep -q '/etc/kanidm/unixd' <<<"$cfg" || { echo "$cfg"; fail "unixd did not read /etc/kanidm/unixd"; }
grep -q 'posix_group' <<<"$cfg" || { echo "$cfg"; fail "pam_allowed_login_groups from [kanidm] was lost"; }

# Local accounts that must not be used are refused in the account phase, which is the only one that
# a sign-in with an SSH key has. All others pass, whatever their password is. In the stack of
# Debian pam_unix comes first. In the other one our module decides alone.
grep -q pam_kubidm /etc/pam.d/common-account || fail "common-account does not use pam_kubidm"
grep -q pam_kubidm /etc/pam.d/common-auth || fail "common-auth does not use pam_kubidm"
printf '%s\n' '@include common-auth' '@include common-account' > /etc/pam.d/local-debian
printf '%s\n' 'auth sufficient pam_kubidm.so ignore_unknown_user' 'auth required pam_deny.so' \
    'account sufficient pam_kubidm.so ignore_unknown_user' 'account required pam_deny.so' \
    > /etc/pam.d/local-alone
# The password of a new account is locked.
for user in local-valid local-expired local-inactive local-late; do
    useradd "$user"
done
# After the last date that the daemons can have.
chage --expiredate 9999999 local-late
usermod --expiredate 1970-01-02 local-expired
chage --lastday 2020-01-01 --maxdays 30 --inactive 10 local-inactive

passes() { pamtester "$1" "$2" acct_mgmt </dev/null >/tmp/pamtester.log 2>&1; }
retry() {
    for _ in $(seq 30); do
        if "$@"; then return 0; fi
        sleep 1
    done
    return 1
}
check_local_accounts() {
    local service user
    for service in local-debian local-alone; do
        for user in root local-valid local-late; do
            passes "$service" "$user" || { cat /tmp/pamtester.log; fail "$1: $service refused $user"; }
        done
        for user in local-expired local-inactive; do
            ! passes "$service" "$user" || fail "$1: $service accepted $user"
        done
    done
    echo "ok local accounts, $1"
}
check_local_accounts "without the daemons"

# Local passwords: a change counts at once, for the old password and for the new one. There is one
# line of input, so a second prompt fails.
accepts() { printf '%s\n' "$3" | pamtester "$1" "$2" authenticate >/tmp/pamtester.log 2>&1; }
# As a screen locker does it, which can't read /etc/shadow.
accepts_own() {
    printf '%s\n' "$2" | setpriv --reuid="$1" --regid="$1" --clear-groups \
        pamtester local-debian "$1" authenticate >/tmp/pamtester.log 2>&1
}
# Not through PAM, which can refuse a simple password.
set_password() { printf '%s:%s\n' "$1" "$2" | chpasswd -c SHA512; }
# The daemon says it if it does not have the current file.
left_to_others='is left to pam_kubidm or pam_unix'
daemon_checks() {
    : > /tmp/unixd.log
    accepts local-alone "$1" "$2" || return 1
    sleep 1
    ! grep -q "$left_to_others" /tmp/unixd.log
}
tasks=
# What the daemon has is this password, also if kubidm_unixd_tasks does not run any more.
set_old_password() {
    set_password "$1" old-password
    [ -z "$tasks" ] || retry daemon_checks "$1" old-password ||
        { cat /tmp/unixd.log /tmp/tasks.log; fail "the daemon does not check the password of $1"; }
}
check_local_passwords() {
    local user service
    for user in root local-valid; do
        for service in local-debian local-alone; do
            set_old_password "$user"
            set_password "$user" new-password
            ! accepts "$service" "$user" old-password || fail "$1: $service accepted the old password of $user"
            accepts "$service" "$user" new-password ||
                { cat /tmp/pamtester.log; fail "$1: $service refused the new password of $user"; }

            set_old_password "$user"
            passwd -l "$user" >/dev/null
            ! accepts "$service" "$user" old-password || fail "$1: $service accepted the locked password of $user"
            passwd -u "$user" >/dev/null
            accepts "$service" "$user" old-password ||
                { cat /tmp/pamtester.log; fail "$1: $service refused the unlocked password of $user"; }
        done
    done

    set_old_password local-valid
    set_password local-valid new-password
    ! accepts_own local-valid old-password || fail "$1: the old password was accepted without root"
    accepts_own local-valid new-password ||
        { cat /tmp/pamtester.log; fail "$1: the new password was refused without root"; }
    echo "ok local passwords, $1"
}
check_local_passwords "without the daemons"

mkdir -p /run/kubidm-unixd /var/cache/kubidm-unixd /var/lib/kubidm-unixd
printf '%s\n' "version = '2'" 'hsm_type = "soft"' > /tmp/unixd-local
kubidm_unixd --skip-root-check --unixd-config /tmp/unixd-local </dev/null >>/tmp/unixd.log 2>&1 &
unixd=$!
retry test -S /run/kubidm-unixd/sock || { cat /tmp/unixd.log; fail "kubidm_unixd did not start"; }
# Nobody is locked out as long as the daemon does not know the dates. A program that runs as root can
# read them itself, one that runs as the account gets the answer of the daemon.
allowed_own() {
    setpriv --reuid="$1" --regid="$1" --clear-groups \
        pamtester local-alone "$1" acct_mgmt </dev/null >/tmp/pamtester.log 2>&1
}
refused_own() { ! allowed_own "$1"; }
for user in root local-valid local-late; do
    passes local-alone "$user" || { cat /tmp/unixd.log; fail "$user was refused without kubidm_unixd_tasks"; }
    allowed_own "$user" || { cat /tmp/unixd.log; fail "$user was refused without kubidm_unixd_tasks and root"; }
done
retry grep -q 'has not sent its shadow entry' /tmp/unixd.log || { cat /tmp/unixd.log; fail "the daemon was not asked"; }

kubidm_unixd_tasks </dev/null >/tmp/tasks.log 2>&1 &
tasks=$!
retry refused_own local-expired || { cat /tmp/unixd.log /tmp/tasks.log; fail "the daemon accepted local-expired"; }
check_local_accounts "with the daemons"
retry grep -q 'Refusing a local account that has expired' /tmp/unixd.log || { cat /tmp/unixd.log; fail "the daemon did not refuse local-expired"; }

# A change of the dates counts at once, and the daemon learns about it.
usermod --expiredate '' local-expired
passes local-alone local-expired || { cat /tmp/unixd.log; fail "local-expired is still refused"; }
usermod --expiredate 1970-01-02 local-valid
! passes local-alone local-valid || fail "local-valid is still accepted"
usermod --expiredate '' local-valid
passes local-alone local-valid || { cat /tmp/unixd.log; fail "local-valid is still refused"; }
retry allowed_own local-expired || { cat /tmp/unixd.log /tmp/tasks.log; fail "the daemon still refuses local-expired"; }
echo "ok local dates, right after a change"

check_local_passwords "right after a change"

# Without kubidm_unixd_tasks the daemon doesn't learn about a change, but it says so.
set_old_password root
set_old_password local-valid
kill "$tasks"
wait "$tasks" || true
tasks=
: > /tmp/unixd.log
check_local_passwords "without kubidm_unixd_tasks"
retry grep -q "$left_to_others" /tmp/unixd.log || { cat /tmp/unixd.log; fail "no warning about old passwords"; }
: > /tmp/unixd.log
usermod --expiredate 1970-01-02 local-valid
! passes local-alone local-valid || fail "local-valid was accepted without kubidm_unixd_tasks"
allowed_own local-valid || { cat /tmp/unixd.log; fail "the daemon does not use the dates that it has"; }
retry grep -q 'has not sent the last change' /tmp/unixd.log || { cat /tmp/unixd.log; fail "no warning about old dates"; }
# Its password was not changed in time. With a new one, the account can be used again.
! passes local-alone local-inactive || fail "local-inactive was accepted without kubidm_unixd_tasks"
set_password local-inactive new-password
accepts local-alone local-inactive new-password ||
    { cat /tmp/pamtester.log /tmp/unixd.log; fail "the new password of local-inactive was refused"; }
passes local-alone local-inactive || { cat /tmp/unixd.log; fail "local-inactive is still refused"; }
echo "ok local dates, without kubidm_unixd_tasks"

kill "$unixd"
wait "$unixd" || true
rm -rf /run/kubidm-unixd
for user in local-valid local-expired local-inactive local-late; do
    userdel "$user"
done

# dpkg removed kanidm-unixd, but still knows its configuration files. Purging it
# must not take them away from kubidm-unixd.
dpkg -s kanidm-unixd | grep -q '^Status: .* config-files$' || fail "kanidm-unixd was not replaced"
dpkg --purge kanidm-unixd >/dev/null 2>&1
[ "$(md5sum $configs)" = "$config_sums" ] || fail "purging kanidm-unixd changed the configuration in use"

# The way back: nothing of kubidm-unixd may keep upstream's units from starting.
# systemd-tmpfiles makes this link on a real host.
ln -s /run/kubidm-unixd /run/kanidm-unixd
[ -L /etc/systemd/system/kanidm-unixd.service ] || fail "the kanidm-unixd.service alias is missing"
dpkg -r kubidm-unixd >/dev/null
dpkg -i --force-confold /tmp/kanidm-unixd.deb >/dev/null
left=$(find /etc/systemd/system /run -lname '*kubidm*'; dpkg-divert --list | grep kubidm || true)
[ -z "$left" ] || fail "left behind by kubidm-unixd: $left"
[ "$(md5sum $configs)" = "$config_sums" ] || fail "going back changed the configuration in use"

# A diversion of the administrator must not stop the switch halfway, and it must stay.
sshd=/etc/ssh/sshd_config.d/10-kanidm.conf
dpkg-divert --local --rename --divert "$sshd.site" --add "$sshd" >/dev/null
cp "$sshd.site" "$sshd"
dpkg -i --force-depends /debs/*.deb >/dev/null || fail "the switch stopped at the diversion of the administrator"
dpkg --purge kanidm-unixd >/dev/null 2>&1
[ "$(md5sum $configs)" = "$config_sums" ] || fail "with a diversion, purging kanidm-unixd changed the configuration"
dpkg -r kubidm-unixd >/dev/null
[ "$(dpkg-divert --listpackage "$sshd")" = LOCAL ] || fail "the diversion of the administrator is gone"

# Without upstream's package there is nothing to protect, also when dpkg knows its name.
dpkg -i --force-depends /debs/kubidm-unixd_*.deb >/dev/null
[ -z "$(dpkg-divert --list | grep kubidm)" ] || fail "diversions on a host without kanidm-unixd"

echo "OK: drop-in checks passed on $(. /etc/os-release; echo "$PRETTY_NAME")"
EOF
