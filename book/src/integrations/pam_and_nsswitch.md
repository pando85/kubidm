# PAM and nsswitch

[PAM](http://linux-pam.org) and [nsswitch](https://en.wikipedia.org/wiki/Name_Service_Switch) are the core mechanisms
used by Linux and BSD clients to resolve identities from an IDM service like Kubidm into accounts that can be used on
the machine for various interactive tasks.

## The UNIX Daemon

Kubidm provides a UNIX daemon that runs on any client that wants to support PAM and nsswitch. This service has many
features which are useful even without Kubidm as a network authentication service.

The Kubidm UNIX Daemon:

- Caches Kubidm users and groups for users with unreliable networks, or for roaming users.
- Securely caches user credentials with optional TPM backed cryptographic operations.
- Automatically creates home directories for users.
- Caches and resolves the content of `/etc/passwd` and `/etc/group` improving system performance.
- Has a small set of hardened libraries to reduce attack surface.

On Debian and Ubuntu, install the daemon with [our packages](../packaging/ppa_packages.md). On Arch Linux, see
[Arch Linux](#arch-linux). The packages of upstream Kanidm also work with a Kubidm server, but their files, services and
commands have [other names](../migrating-from-kanidm.md#unix-clients) than on this page.

You can check the daemon is running on your Linux system with:

```bash
systemctl status kubidm-unixd
```

You can check the privileged tasks daemon is running with:

```bash
systemctl status kubidm-unixd-tasks
```

> [!NOTE]
>
> `kubidm-unixd-tasks` is required, which is a change where it was previously optional.

You can configure unixd with the file /etc/kubidm/unixd:

> [!NOTE]
>
> All users in Kubidm can change their name (and their spn) at any time. If you change `home_attr` from `uuid` you
> _must_ have a plan on how to manage these directory renames in your system. We recommend that you have a stable ID
> (like the UUID), and symlinks from the name to the UUID folder. Automatic support is provided for this via the unixd
> tasks daemon, as documented here.
>
> Ubuntu users please see:
> [Why aren't snaps launching with home_alias set?](../frequently_asked_questions.md#why-arent-snaps-launching-with-home_alias-set)

```toml
{{#rustdoc_include ../../../examples/unixd}}
```

If you are using the Kubidm provider features, you also need to configure `/etc/kubidm/config`. This is the covered in
[client_tools](../client_tools.md#kubidm-configuration). At a minimum the `uri` option must be set.

You can start, and then check the status of the daemon with the following commands:

```bash
systemctl enable --now kubidm-unixd
kubidm-unix status
```

If the daemon is working, you should see:

```text
system: online
Kubidm: online
```

If it is not working, you will see an error message:

```text
[2020-02-14T05:58:10Z ERROR kubidm-unix] Error ->
   Os { code: 111, kind: ConnectionRefused, message: "Connection refused" }
```

If the unixd daemon is running but not configured to use the Kubidm provider, only system status is reported:

```text
system: online
```

For more information, see the [Troubleshooting](pam_and_nsswitch/troubleshooting.md) section.

## Accounts with the UID of a local account

Linux and BSD systems only know the UID of a session. If a Kubidm account and an account in `/etc/passwd` have the same
UID, the system can't tell them apart: they share their files and their rights. So the UNIX daemon refuses a Kubidm
account whose UID belongs to a local account of the host: it can't sign in there, `getent passwd` does not show it, and
it gets no SSH keys. The local account keeps its password and the keys in its `~/.ssh/authorized_keys`, but keys that
are only stored in Kubidm don't open it.

This does not happen with the UIDs that Kubidm chooses by itself. It can happen when you set the UID of an account by
hand, for example to keep the ownership of files.

The person sees a failed sign-in (`Permission denied` with SSH). The log of `kubidm-unixd` has the reason:

```text
Refusing the account william@idm.example.com on this host: its uid 1000 belongs to the local account william. See `allow_shared_uid` in the unixd configuration.
```

- **If they are different people**, give one of them another UID, and change the owner of its files.
- **If you have moved a local user to Kubidm**, remove the local account and keep its files: `userdel william`, without
  `-r`. The Kubidm account can sign in right after that. Add it to the groups and sudo rules it needs first.
- **If both must exist for a while**, allow it for this pair of accounts in `/etc/kubidm/unixd`, and restart
  `kubidm-unixd`:

```toml
version = '2'

[kubidm]
pam_allowed_login_groups = ["posix_group"]

[[kubidm.allow_shared_uid]]
local = "william"
with = "william@idm.example.com"
```

> [!WARNING]
>
> With `allow_shared_uid`, the Kubidm account has all rights of the local account. With `%U` in `AuthorizedKeysCommand`,
> its SSH keys also open the local account, as long as the Kubidm account is in one of the `pam_allowed_login_groups`.
>
> The section needs `version = '2'`. Without it, `kubidm-unixd` does not start.

To find such accounts, run this on the host. It lists the accounts that have the UID of another account, among the local
ones and the Kubidm ones that were used on this host. Kubidm accounts that were never looked up on the host are missing,
so no output does not prove that there are none. A version that refuses them only has them in the log.

```bash
getent passwd | awk -F: '!name[$1]++ && uid[$3]++'
```

The daemon reads `/etc/passwd` and `/etc/group` when it starts and whenever they change, also while `kubidm-unixd-tasks`
is not running. Accounts from other sources, such as NIS, LDAP or `systemd-homed`, are not compared. If the daemon can't
read the files, only accounts with a UID that Kubidm chose can sign in until `kubidm-unixd-tasks` has sent them.

### Groups with the GID of a local group

The same goes for groups. A Kubidm group whose GID belongs to a group in `/etc/group` is not a group on that host, so
its members don't get the rights of the local group. They can still sign in. An account whose own GID, which is always
the same as its UID, belongs to a local group is refused.

The log says `Refusing the group` or `Refusing the account`. Change one of the GIDs, or remove the local group. If the
members should have the rights of the local group, map it. The GIDs can then be the same:

```toml
[[kubidm.map_group]]
local = "developers"
with = "developers"
```

`with` can be a group, or an account whose own GID it is. To find such groups, run this on the host before the upgrade:

```bash
getent group | awk -F: '!name[$1]++ && gid[$3]++'
```

It only finds Kubidm groups that were already looked up on that host: no output does not prove that there are none.

### Accounts and groups with the name of a local one

`uid_attr_map` and `gid_attr_map` choose the names that the host shows for the accounts and groups of Kubidm. The
default is `spn`, such as `william@idm.example.com`, which is never the name of a local account or group.

With `name`, the host shows `william`. Programs such as `sudo` then can't tell this account from a local `william`. So
the UNIX daemon also compares the names, without regard to upper and lower case, each time and also offline:

- With `uid_attr_map = "name"`, an account with the name of a local account or group is refused.
- With `gid_attr_map = "name"`, a group with the name of a local group is not a group on that host, and an account with
  the name of a local group is refused.
- A refused account is not shown as a member of any group.

The log says `Refusing the account` or `Refusing the group` with the name. If the two belong together, allow it as
above: `allow_shared_uid` for an account, `map_group` for a group. This also works when only the names are the same.

To find accounts and groups that have the same name on both sides, run this on the host **before** the upgrade. A
version that refuses them no longer shows them, and has them in the log instead:

```bash
getent passwd | awk -F: '{n=tolower($1)} n in u && u[n]!=$3 {print $1} !(n in u){u[n]=$3}'
getent group  | awk -F: '{n=tolower($1)} n in g && g[n]!=$3 {print $1} !(n in g){g[n]=$3}'
```

They only find what was already looked up on that host: no output does not prove that there are none. An account with
the name of a local group is found by the second command, and only if `gid_attr_map` is `name`.

> [!WARNING]
>
> We recommend `spn` for both options. People can change their own name in Kubidm by default, and the daemon only knows
> the names in `/etc/passwd` and `/etc/group`. With `name`, a rule for another name, for example in `/etc/sudoers`,
> `/etc/security/access.conf` or in the member list of a local group, applies to whoever has that name in Kubidm, now or
> later. If you need `name`, write no rules for names that don't exist on the host, or take away the right to change
> names: remove the members of the group `idm_people_self_name_write`.
>
> For `with` in `allow_shared_uid` and `map_group`, and for `pam_allowed_login_groups`, a UUID is the safest value,
> because it never changes.

If the daemon can't read `/etc/passwd` and `/etc/group`, and `kubidm-unixd-tasks` has not sent them, it can't compare
the names. Until then people must sign in with their SPN, and nobody can sign in if one of these options is `name`.

## Using a service account

By default kubidm-unixd relies on anonymous access to Kubidm for queries. In environments where the anonymous account is
disabled you will need to use a service-account to allow kubidm-unixd to resolve user information.

See the [Service Accounts](../accounts/service_accounts.md) chapter to create a unixd user.

The service account must be a member of the group `idm_unix_authentication_read`

```
kubidm group add-members idm_unix_authentication_read <service account name>
```

The service account token should be put into a file on a single line. The must not contain trailing whitespace. The file
may contain blank lines and comment lines. The path to the service account token is configured in kubidm-unixd with:

```
version = "2"
[kubidm]
service_account_token_path = "/etc/kubidm/unixd_token"
```

Alternately, `systemctl edit kubidm-unixd.service` has comments on how to use systemd credentials to load the token.

## nsswitch

When the daemon is running you can add the nsswitch libraries to /etc/nsswitch.conf

```text
passwd: kubidm compat # ... other modules
group:  kubidm compat
```

> NOTE: Unlike other remote nsswitch modules, Kubidm should be before all other modules, even `compat` or `files`. This
> is because `kubidm` provides a cached view of the `files` module, and to ensure that identities resolve in a
> deterministic order.

> [!WARNING]
>
> The `systemd` module _must_ always be _last_ if in use. For example:

```text
passwd: kubidm compat systemd
group:  kubidm compat systemd
```

Then [create a user](../accounts/intro.md) and
[enable POSIX feature on the user](../accounts/posix_accounts_and_groups.md#enabling-posix-attributes-on-accounts).

Test that the POSIX extended user is able to be resolved with:

```bash
getent passwd <account name>
getent passwd testunix
testunix:x:3524161420:3524161420:testunix:/home/testunix:/bin/sh
```

You can also do the same for groups.

```bash
getent group <group name>
getent group testgroup
testgroup:x:2439676479:testunix
```

> [!NOTE]
>
> Remember to also create a UNIX password with something like
> `kubidm person posix set-password --name idm_admin demo_user`. Otherwise there will be no credential for the account
> to authenticate with.

## PAM

> [!WARNING]
>
> Modifications to PAM configuration _may_ leave your system in a state where you are unable to login or authenticate.
> You should always have a recovery shell open while making changes (for example, root), or have access to single-user
> mode at the machine's console.

Pluggable Authentication Modules (PAM) is the mechanism a UNIX-like system that authenticates users, and to control
access to some resources. This is configured through a stack of modules that are executed in order to evaluate the
request, and then each module may request or reuse authentication token information.

### Before You Start

You _should_ backup your /etc/pam.d directory from its original state as you _may_ change the PAM configuration in a way
that will not allow you to authenticate to your machine.

```bash
cp -a /etc/pam.d /root/pam.d.backup
```

### Configuration Examples

Documentation examples for the following Linux distributions are available:

- [FreeBSD](pam_and_nsswitch/freebsd.md)
- [SUSE / OpenSUSE](pam_and_nsswitch/suse.md)
- [Fedora](pam_and_nsswitch/fedora.md)
- Debian / Ubuntu - Configured by the [packages](../packaging/ppa_packages.md).
- [Arch Linux](#arch-linux)

## Arch Linux

The Unix integration is in the AUR, for x86_64 and aarch64, as `kubidm-unixd-clients-bin` (the binaries of the release)
and `kubidm-unixd-clients` (built from its source). Both come with the next release of Kubidm: until then they are not
in the AUR.

They install the daemon, the PAM and NSS modules and the systemd units. They change no file in `/etc/pam.d` and not
`/etc/nsswitch.conf`, and they start nothing. That is what you do here.

> [!WARNING]
>
> A mistake in the PAM configuration can lock you out of the host. Keep a root shell open (`sudo -i` in a second
> terminal) until you have signed in with a Kubidm account and with a local one. Don't log out and don't reboot before
> that.

If the host uses the packages of upstream Kanidm, see
[Move from the packages of upstream Kanidm](#move-from-the-packages-of-upstream-kanidm-on-arch-linux) instead of steps 1
to 4.

### 1. Install

```bash
git clone https://aur.archlinux.org/kubidm-unixd-clients-bin.git
cd kubidm-unixd-clients-bin
makepkg -si
```

The command line tool `kubidm` is in [other packages](../installing_client_tools.md#arch-linux). You don't need it on
the host.

### 2. Configure and start the daemon

Write the address of your server, and the groups whose members may sign in. Put your own values in place of
`https://idm.example.com` and `posix_group`. If the certificate of the server comes from your own CA, add
`ca_path = "/etc/kubidm/ca.pem"` to `/etc/kubidm/config` and copy the CA there.

<!-- arch-test: configure -->

```bash
sudo install -d -m 755 /etc/kubidm
sudo tee /etc/kubidm/config >/dev/null <<'EOF'
uri = "https://idm.example.com"
EOF
sudo tee /etc/kubidm/unixd >/dev/null <<'EOF'
version = '2'

[kubidm]
pam_allowed_login_groups = ["posix_group"]
EOF
sudo chmod 644 /etc/kubidm/config /etc/kubidm/unixd
```

All options are in `/usr/share/kubidm-unixd/unixd`. Then start the daemon. The second command must say `Kubidm: online`.
It also warns that `nsswitch.conf` is not set up yet: the next step does that.

<!-- arch-test: start -->

```bash
sudo systemctl enable --now kubidm-unixd kubidm-unixd-tasks
sudo kubidm-unix status
```

### 3. nsswitch

Put `kubidm` first for `passwd` and `group`. Run this only once:

<!-- arch-test: nsswitch -->

```bash
sudo cp /etc/nsswitch.conf /root/nsswitch.conf.backup
sudo sed -i -E 's/^(passwd|group):[[:space:]]*/\1: kubidm /' /etc/nsswitch.conf
grep -E '^(passwd|group):' /etc/nsswitch.conf
```

On a new Arch Linux the two lines are then:

```text
passwd: kubidm files systemd
group: kubidm files [SUCCESS=merge] systemd
```

Check that `getent passwd <account name>` shows your account before you go on.

### 4. PAM

Back up the PAM configuration:

<!-- arch-test: backup -->

```bash
sudo cp -a /etc/pam.d /root/pam.d.backup
```

On Arch Linux, `sshd`, `sudo`, the console and the display managers all use `/etc/pam.d/system-auth`. It is enough to
change that file. This is the file of the package `pambase` with the lines for Kubidm. If you never changed yours, you
can replace it. If you did, change it by hand:

- Add the lines with `pam_localuser.so` and `pam_kubidm.so`, in the same places, and the line with `pam_deny.so` of the
  `account` part.
- Raise these numbers after `success=`. They count the lines to skip, so they must be exact:
  - `pam_systemd_home.so`: from 2 to 4 in its `auth` line, and from 1 to 4 in its `account` line. Its `password` line
    stays at 1.
  - `pam_unix.so`: from 1 to 3 in its `auth` line.
- In the `auth` line of `pam_unix.so`, change `default=bad` to `default=ignore`.

<!-- arch-test: system-auth -->

```text
#%PAM-1.0

auth       required                    pam_faillock.so      preauth
# Optionally use requisite above if you do not want to prompt for the password
# on locked accounts.
-auth      [success=4 default=ignore]  pam_systemd_home.so
auth       [success=3 default=ignore]  pam_unix.so          try_first_pass nullok
# Refuses a local account whose password pam_unix has refused, whatever comes later.
auth       [success=bad default=ignore] pam_localuser.so
auth       [success=1 default=ignore]  pam_kubidm.so        ignore_unknown_user use_first_pass
auth       [default=die]               pam_faillock.so      authfail
auth       optional                    pam_permit.so
auth       required                    pam_env.so
auth       required                    pam_faillock.so      authsucc
# If you drop the above call to pam_faillock.so the lock will be done also
# on non-consecutive authentication failures.

-account   [success=4 default=ignore]  pam_systemd_home.so
# A local account is for pam_unix alone. Kubidm decides for its own accounts.
account    [success=1 default=ignore]  pam_localuser.so
account    [success=2 ignore=ignore module_unknown=ignore default=die]  pam_kubidm.so  ignore_unknown_user
# Always ignored. pam_localuser skips this line if the pam_kubidm line is missing.
account    [default=ignore]            pam_deny.so
account    required                    pam_unix.so
account    optional                    pam_permit.so
account    required                    pam_time.so

-password  [success=1 default=ignore]  pam_systemd_home.so
password   required                    pam_unix.so          try_first_pass nullok shadow
password   optional                    pam_permit.so

-session   optional                    pam_systemd_home.so
session    required                    pam_limits.so
session    required                    pam_unix.so
session    optional                    pam_kubidm.so
session    optional                    pam_permit.so
```

**To take Kubidm out again, put the whole file back. Never delete or comment out single lines of it.** The lines skip
each other by number, so a file with lines missing can allow what it should refuse.

With this file, a wrong password of a local account or of root ends as "permission denied". So `login` on the console
does not ask again after it, but starts over.

When an update of `pambase` changes this file, pacman keeps yours and writes the new one as
`/etc/pam.d/system-auth.pacnew`. Merge them.

The lines with `pam_faillock.so`, which the file of `pambase` has already, now count failed passwords of Kubidm accounts
too. After 3 failures within 15 minutes, this host refuses the account for 10 minutes. `faillock --user <account name>`
shows the failures, and `sudo faillock --user <account name> --reset` removes them.

`su` has its own file, which does not use `system-auth`, so it does not take Kubidm accounts. `passwd` does not change
the password of a Kubidm account: change it in Kubidm.

Now, with your root shell still open, sign in with a Kubidm account and with a local account in another terminal.

### 5. SSH keys and sudo

To sign in with the SSH keys that are stored in Kubidm:

<!-- arch-test: sshd -->

```bash
sudo tee /etc/ssh/sshd_config.d/10-kubidm.conf >/dev/null <<'EOF'
PubkeyAuthentication yes
UsePAM yes
AuthorizedKeysCommand /usr/bin/kubidm_ssh_authorizedkeys %U
AuthorizedKeysCommandUser nobody
EOF
sudo sshd -t && sudo systemctl try-reload-or-restart sshd
```

To let the members of a Kubidm group use `sudo`, put your group in place of `posix_group`:

<!-- arch-test: sudo -->

```bash
gid="$(getent group posix_group | cut -d: -f3)"
echo "%#${gid} ALL=(ALL:ALL) ALL" | sudo tee /etc/sudoers.d/kubidm
sudo chmod 440 /etc/sudoers.d/kubidm
sudo visudo -cf /etc/sudoers.d/kubidm
```

### Move from the packages of upstream Kanidm on Arch Linux

Our packages replace `kanidm-unixd-clients` and `kanidm-unixd-clients-bin`. They have the files and names of Kanidm too,
so `/etc/kanidm`, `pam_kanidm.so` in PAM, `kanidm` in `nsswitch.conf`, your `sshd` configuration and the offline cache
stay in use. Keep a root shell open until you have tested a sign-in.

1. Back up the configuration, and stop the daemon of Kanidm:

   <!-- arch-test: move-before -->

   ```bash
   sudo cp -a /etc/kanidm /root/kanidm.backup
   sudo systemctl disable --now kanidm-unixd kanidm-unixd-tasks
   ```

2. If the package `kanidm` or `kanidm-bin` is installed, remove it: `sudo pacman -R kanidm` or
   `sudo pacman -R kanidm-bin`. It only pulls in the other packages of Kanidm, and pacman can't replace one of them
   while it is there.
3. [Install](#1-install) our package. pacman asks to remove the package of Kanidm: answer yes.
4. pacman saves a configuration file that you changed, and that belonged to the removed package, with the ending
   `.pacsave`. Move it back, and start the daemon:

   <!-- arch-test: move-after -->

   ```bash
   for file in /etc/kanidm/unixd /etc/kanidm/config; do
       if [ -e "${file}.pacsave" ] && [ ! -e "${file}" ]; then sudo mv "${file}.pacsave" "${file}"; fi
   done
   sudo systemctl daemon-reload
   sudo systemctl enable --now kubidm-unixd kubidm-unixd-tasks
   sudo kubidm-unix status
   ```

Our packages do not use a TPM, and the packages of Kanidm may. If `/etc/kanidm/unixd` has `hsm_type = "tpm"`, change it
to `"soft"`. If the log of `kubidm-unixd` says `Unable to load machine root key`, the old cache needs the TPM: remove
the cache file that the log names, and start the daemon again. People can then sign in without the server again after
one sign-in with it.

### Undo it on Arch Linux

For a host that was set up with the steps above. If yours moved from the packages of Kanidm, you have no backups of PAM
and nsswitch: [go back to the package of Kanidm](#go-back-to-the-package-of-kanidm) instead.

PAM and nsswitch go back first, and the package goes last. Run the commands in a root shell (`sudo -i`). They put all of
`/etc/pam.d` and `/etc/nsswitch.conf` back to how they were before steps 3 and 4, and each one runs only if the ones
before it worked. If nothing changes at all, a backup is missing or already names the modules: then
[put the PAM file of pambase back](#put-the-pam-file-of-pambase-back) instead.

<!-- arch-test: undo -->

```bash
sudo test -f /root/pam.d.backup/system-auth -a -f /root/nsswitch.conf.backup &&
! sudo grep -rqE 'pam_(kubidm|kanidm)' /root/pam.d.backup &&
! sudo grep -qE '^(passwd|group):.*(kubidm|kanidm)' /root/nsswitch.conf.backup &&
sudo cp -a /root/pam.d.backup/. /etc/pam.d/ &&
sudo cp /root/nsswitch.conf.backup /etc/nsswitch.conf &&
sudo rm -f /etc/ssh/sshd_config.d/10-kubidm.conf /etc/sudoers.d/kubidm &&
{ ! systemctl cat sshd >/dev/null 2>&1 || sudo systemctl try-reload-or-restart sshd; } &&
sudo systemctl disable --now kubidm-unixd kubidm-unixd-tasks &&
sudo pacman -R "$(pacman -Qq | grep -xE 'kubidm-unixd-clients(-bin)?')"
```

The last command removes the one of `kubidm-unixd-clients` and `kubidm-unixd-clients-bin` that is installed.

### Go back to the package of Kanidm

A host that moved still has the names of Kanidm everywhere, so the package of Kanidm can take over again. Keep a root
shell open.

1. Stop our daemons:

   <!-- arch-test: back-before -->

   ```bash
   sudo systemctl disable --now kubidm-unixd kubidm-unixd-tasks
   ```

2. Install `kanidm-unixd-clients-bin` or `kanidm-unixd-clients` from the AUR. pacman asks to remove our package: answer
   yes.
3. Start the daemon of Kanidm:

   <!-- arch-test: back-after -->

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now kanidm-unixd
   ```

If you changed `/etc/kanidm` for the move, the old files are in `/root/kanidm.backup`.

To use neither, [put the PAM file of pambase back](#put-the-pam-file-of-pambase-back) before you remove the package.

### Put the PAM file of pambase back

For a host without a usable backup. Don't take the lines of the modules out of `system-auth` by hand: put the whole file
of the package `pambase` back. This replaces your file, and keeps a copy of it as `/root/system-auth.replaced`. What you
changed in it yourself, such as a second factor, is not in the new file: add it there again. In a root shell
(`sudo -i`):

<!-- arch-test: pambase -->

```bash
sudo pacman -Sw --noconfirm pambase &&
package="$(pacman -Sp pambase)" &&
bsdtar -xOf "${package#file://}" etc/pam.d/system-auth | sudo tee /root/system-auth.pambase >/dev/null &&
sudo test -s /root/system-auth.pambase &&
sudo cp -a --backup=numbered /etc/pam.d/system-auth /root/system-auth.replaced &&
sudo install -m 644 /root/system-auth.pambase /etc/pam.d/system-auth
```

If you changed other files in `/etc/pam.d` for these modules, put those back whole too. Then take `kubidm` and `kanidm`
out of the `passwd` and `group` lines of `/etc/nsswitch.conf`, remove your `sshd` and `sudo` configuration for them, and
remove the package.
