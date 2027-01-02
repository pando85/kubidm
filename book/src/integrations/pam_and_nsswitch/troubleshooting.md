# Troubleshooting PAM/nsswitch

## Check POSIX-status of Group and Configuration

If authentication is failing via PAM, make sure that you enabled the Kubidm provider and that a list of valid groups is
configured in `/etc/kubidm/unixd`. The `[kubidm]` line is important!

You can check the provider status, the second line is only shown if enabled:

```bash
> kubidm-unix status
system: online
Kubidm: online
```

Run it as root to see the current state. For other users it can still show `offline` for up to about 40 seconds after
the server is back, because they can't make the host ask the server each time.

Example of a minimum `/etc/kubidm/unixd` config:

```toml
[kubidm]
pam_allowed_login_groups = ["example_group"]
```

Check the status of the group with `kubidm group posix show example_group`. If you get something similar to the
following example:

```bash
> kubidm group posix show example_group
Using cached token for name idm_admin
Error -> Http(500, Some(InvalidAccountState("Missing class: account && posixaccount OR group && posixgroup")),
    "b71f137e-39f3-4368-9e58-21d26671ae24")
```

POSIX-enable the group with `kubidm group posix set example_group`. You should get a result similar to this when you
search for your group name:

```bash
> kubidm group posix show example_group
[ spn: example_group@kubidm.example.com, gidnumber: 3443347205 name: example_group, uuid: b71f137e-39f3-4368-9e58-21d26671ae24 ]
```

Also, ensure the target user is in the group by running:

```bash
>  kubidm group list-members example_group
```

## The UID Belongs to a Local Account

If the log of `kubidm-unixd` says `Refusing the account ... on this host`, see
[Accounts with the UID of a local account](../pam_and_nsswitch.md#accounts-with-the-uid-of-a-local-account).

## Increase Logging

For the unixd daemon, you can increase the logging with:

```bash
systemctl edit kubidm-unixd.service
```

And add the lines:

```ini
[Service]
Environment="RUST_LOG=kubidm=debug"
```

Then restart the kubidm-unixd.service.

The same pattern is true for the kubidm-unixd-tasks.service daemon.

To debug the pam module interactions add `debug` to the module arguments such as:

```text
auth sufficient pam_kubidm.so debug
```

## Passwords of Local Accounts

`kubidm-unixd` gets the passwords of local accounts from `kubidm-unixd-tasks`, some seconds after each change of
`/etc/shadow`. Until then it doesn't use the ones that it has, and its log says that the password
`is left to pam_kubidm or pam_unix`:

- In programs that run as root, such as `login`, `sshd` and `sudo`, `pam_kubidm` reads the file itself.
- In others, such as some screen lockers, only `pam_unix` can check the password. If it is not in their PAM stack, as in
  the one for [SUSE](suse.md), they refuse local passwords until `kubidm-unixd` has the change.

The expiry dates of local accounts work in the same way, but programs that don't run as root use the dates that
`kubidm-unixd` has until it gets the new ones.

If the message stays, check that `kubidm-unixd-tasks` is running and has the same version as `kubidm-unixd`.

## Check the Socket Permissions

Check that the `/var/run/kubidm-unixd/sock` has permissions mode 777, and that non-root readers can see it with ls or
other tools.

Ensure that `/var/run/kubidm-unixd/task_sock` has permissions mode 700, and that it is owned by the kubidm unixd process
user.

## Verify that You Can Access the Kubidm Server

You can check this with the client tools:

```bash
kubidm self whoami --name anonymous
```

## Ensure the Libraries are Correct

You should have:

```bash
/usr/lib64/libnss_kubidm.so.2
/usr/lib64/security/pam_kubidm.so
```

The Debian packages put them in `/usr/lib/<architecture>-linux-gnu/`, for example
`/usr/lib/x86_64-linux-gnu/libnss_kubidm.so.2` and `/usr/lib/x86_64-linux-gnu/security/pam_kubidm.so`.

The exact path _may_ change depending on your distribution, `pam_unixd.so` should be co-located with pam_kubidm.so. Look
for it with the find command:

```bash
find /usr/ -name 'pam_unix.so'
```

For example, on a Debian machine, it's located in `/usr/lib/x86_64-linux-gnu/security/`.

## Increase Connection Timeout

In some high-latency environments, you may need to increase the connection timeout. We set this low to improve response
on LANs, but over the internet this may need to be increased. By increasing the conn_timeout, you will be able to
operate on higher latency links, but some operations may take longer to complete causing a degree of latency.

By increasing the cache_timeout, you will need to refresh less often, but it may result in an account lockout or group
change until cache_timeout takes effect. Note that this has security implications:

```toml
# /etc/kubidm/unixd
# Seconds
conn_timeout = 8
# Cache timeout
cache_timeout = 60
```

## Invalidate or Clear the Cache

You can invalidate the kubidm_unixd cache with:

```bash
kubidm-unix cache-invalidate
```

You can clear (wipe) the cache with:

```bash
kubidm-unix cache-clear
```

There is an important distinction between these two - invalidated cache items may still be yielded to a client request
if the communication to the main Kubidm server is not possible. For example, you may have your laptop in a park without
wifi.

Clearing the cache, however, completely wipes all local data about all accounts and groups. If you are relying on this
cached (but invalid) data, you may lose access to your accounts until other communication issues have been resolved.

## Home directories are not created via SSH

Ensure that `UsePAM yes` is set in `sshd_config`. Without this the pam session module won't be triggered which prevents
the background task being completed.
