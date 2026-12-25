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

Kubidm does not publish packages of the client daemon yet. On Debian and Ubuntu, use the
[packages of upstream Kanidm](../packaging/ppa_packages.md), which work with a Kubidm server. Their files, services and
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

> [!HINT]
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
