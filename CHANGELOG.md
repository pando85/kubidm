# Changelog

All notable changes to Kubidm will be documented in this file. Changes inherited from upstream Kanidm are documented in
the [Kanidm release notes](https://github.com/kanidm/kanidm/blob/master/RELEASE_NOTES.md); see also
[RELEASE_NOTES.md](RELEASE_NOTES.md).

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/). Kubidm `MAJOR.MINOR` follows the
storage-compatible upstream Kanidm series and `PATCH` is Kubidm's own.

## [Unreleased]

Target: Kubidm 1.13.0 (Cargo version `1.13.0-dev`).

### Added

- Web interface: **Admin > Access rules** shows the members of `idm_access_control_admins` who may do what, and when
  each rule applies. Its conditions can be changed there: a confirmation that it is you, how recent, and from when until
  when. Before saving, the page says whether the rule gives more or less access than now, and whether you lose something
  yourself. See
  [Manage the Conditions in the Web Interface](https://pando85.github.io/kubidm/master/access_control/intro.html#manage-the-conditions-in-the-web-interface)
- Web interface: **Admin > Sign-in policies** lets the members of `idm_oauth2_admins` add, change and delete sign-in
  policies. The page of an OAuth2 client lists its policies. A new policy only reports until you enforce it, and before
  that the page says who can't sign in any more, as far as the server can know. See
  [Managing policies](https://pando85.github.io/kubidm/master/integrations/oauth2/sign_in_policies.html#managing-policies)
- Web interface: **Admin > Identity providers** lets the members of `idm_oauth2_client_admins` add, change and delete
  outside identity providers, and replace their client secret. The page of a person has the new part **Signs in
  through**, where those who may link accounts do so. See
  [OAuth2 Federation](https://pando85.github.io/kubidm/master/integrations/oauth2_federation.html#in-the-web-interface)
- Login page: **Sign in with ...** buttons for outside identity providers. People who are linked with one sign in
  without typing their username. A provider only has a button if it has a display name. **If you set
  `oauth2_display_name` before, when it did nothing, that provider has a public button after the update, and everybody
  sees the name.** Add a button with `kubidm system federation set <name> display-name "<text>"`, or in the web
  interface. The same command without a text removes the button. See
  [Sign-in buttons](https://pando85.github.io/kubidm/master/integrations/oauth2_federation.html#sign-in-buttons)
- Backups: after a change of the encryption key, the old ones can stay in the configuration as
  `[[online_backup.encryption.previous_keys]]`. Restores, verifications and point-in-time recovery then open old backups
  with them, also if the key was changed several times between the base backup and the target. Before, `recover` refused
  that. New backups always use the current key. An old key that is missing only logs a warning until a restore needs it.
  Keep each one as long as a backup or WAL segment that needs it. Older versions ignore the setting. `recover` refuses a
  base backup of an older version that only a previous key opens, unless the new flag `--allow-previous-key-base` is
  set. So take an online backup before the first change of the key after this upgrade: targets after it don't need the
  flag. With base backups in S3, wait for the scheduled one. In the Helm chart it is
  `config.onlineBackup.encryption.previousKeys`. See
  [Previous Keys](https://pando85.github.io/kubidm/master/backup_and_restore.html#previous-keys)
- Backups: the manifest of the WAL archive now lists the SHA-256 of every base backup. `recover` refuses a base backup
  that was damaged or replaced. See
  [The Sealed Manifest](https://pando85.github.io/kubidm/master/backup_and_restore.html#the-sealed-manifest)

### Changed

- Sign-in through an outside identity provider: an `OAuth2Client` provider that was set up in Kanidm can't have an
  `oauth2_issuer`, so the issuer (`iss`) in its answer was not checked. A bad provider could pass off the answer of
  another one as its own, and sign in as somebody else. Now the sign-in is refused if the issuer is the one of another
  provider that you have set up, unless both sign people in on the same host. Any other issuer is accepted, with a
  warning in the log. Providers from Kanidm go on working, and you don't have to change them. See
  [Changes during a login](https://pando85.github.io/kubidm/master/integrations/oauth2_federation.html#changes-during-a-login)
- Login page: a page of another website can no longer begin a sign-in in your browser, neither with a button nor with a
  username. Another host below your domain counts as another website too. Links to the login page still work
- Outbound SCIM: switching a target off, or to a trial, also stops a run that has already started. Before, it went on
  for 10 minutes or longer. Only the change that is being sent at that moment can still arrive, and the next run after
  switching on does the rest. See
  [Outbound SCIM Provisioning](https://pando85.github.io/kubidm/master/integrations/scim_provisioning.html#in-the-web-interface)

### Fixed

- Sign-in through an outside identity provider: an application that waits for the sign-in is opened afterwards. Before,
  the browser forgot it on the way, and the page with your applications came up
- Sign-in through an outside identity provider: if the provider refuses, or the sign-in is over when you come back, the
  page says so and offers to start again. Before, it was a general error. An answer that names another issuer (`iss`)
  than the `oauth2_issuer` of the provider is now refused
- Backups to S3: an `endpoint` that has a path but no `/` at the end, such as `https://example.com/storage/v1/s3`, now
  works. Before, the name of the bucket was added without a `/` in between. This comes with an update of the AWS SDK
- Web interface: the admin pages no longer offer to unlock in a session that can never be unlocked, for example after
  signing in with an external identity provider. The button led to an error. They now say that the session is read only
- Web interface: the arrow of a list with choices no longer covers a long choice on a narrow screen

## [v1.13.0-rc.7] - 2027-01-02

Seventh Kubidm release candidate, a pre-release: the `1.13` and `latest` image tags are not moved; pin
`ghcr.io/pando85/kubidmd:1.13.0-rc.7` (and `kubidm-tools`, `radius`). Stable 1.13.0 follows once the rc has soaked and
upstream Kanidm finalises its 1.13 storage series.

**Upgrading from 1.13.0-rc.6:** back up first, and **upgrade every server** in the same window. Update the Unix packages
on each host too, and then restart `kubidm-unixd` and `kubidm-unixd-tasks`. There are two things to check before: the
minimum password lengths that you set, and the dates of local accounts on hosts with `kubidm-unixd`, both below. Like
every release candidate, this one adds the default members of built-in groups again at every start: see
[Remove default members again](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html#remove-default-members-again).
The Kubidm extension level stays at 8. To go back, stop every server and restore the backup with 1.13.0-rc.6. If you set
`password_minimum_strength`, remove it from `server.toml` first. See
[Roll back](https://pando85.github.io/kubidm/master/runbooks/upgrade_kubidm.html#roll-back). If you come from an older
release candidate, read the sections below too. To migrate from Kanidm 1.12, see
[Migrating from Kanidm](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html).

**Check before upgrading:** a password minimum length that you set earlier can take effect now, and be shorter than what
was in force. Until now a value below 15 was silently ignored if a password alone is enough to sign in, and one below 10
always. For example, with 12 set and password-only sign-in, new passwords needed 15 characters and will need 12. The
same goes for a migration from Kanidm. To list the groups that set a value (with `kanidm` in place of `kubidm` before a
migration):

```bash
kubidm group list -D idm_admin -o json | jq -r '
    .[] | select(.auth_password_minimum_length)
    | "\(.spn[0]): \(.auth_password_minimum_length[0])"'
```

If you don't want such a value, take it away with
`kubidm group account-policy reset-password-minimum-length <group name>`, or set the one that you want.

Also, `kubidm person posix set-password` now accepts shorter UNIX passwords for accounts that need a second factor: 10
characters by default, and no longer 15. If you want 15, set it. We recommend that for people who use a UNIX password on
machines that can be reached from the internet, and where `allow-primary-cred-fallback` is enabled.

In two cases this command asks for more than before:

- It counts characters and no longer bytes. If a password alone is enough to sign in, a password with characters such as
  `ñ` can now be too short: `contraseña-mía` has 14 characters but 16 bytes.
- A value above 15 that a group sets now counts for this command too. It was ignored.

Whoever may add members to a group can now also lower the minimum of a person, administrators included, with a group
that sets a low value. Before, joining a group could only raise it. A value on `idm_all_persons` prevents that. See
[Set a Lower Limit for All People](https://pando85.github.io/kubidm/master/accounts/account_policy.html#set-a-lower-limit-for-all-people).

Tools that write the value, such as Kaniop, now get an error (HTTP 400) if they set one outside 8 to 128, on a new group
or on one that has another value. Correct it in their configuration before the upgrade. Writing the value that a group
already has is still accepted.

**Behaviour changes operators must know:**

- Whoever may reset the credentials of a person can now also see and end their sessions: members of `idm_people_admins`,
  `idm_service_desk` and `idm_people_on_boarding`. As for the reset, this excludes the sessions of members of
  `idm_high_privilege`. The built-in rule `idm_acp_people_credential_reset` changed for it:
  - The first start of the new version updates the rule. The extension level stays at 8, and older release candidates
    can still open the database
  - From now on, each start resets what this rule grants. If somebody removed rights from it, which old versions
    allowed, they are back. Its conditions stay, and can narrow it instead
  - **Upgrade every server.** Stable 1.13.0 and a release candidate refuse each other's changes, so the rule does not
    reach the other one, and neither does a session that was ended
  - Next to a later release candidate, 1.13.0-rc.6 and older also use the changed rule once it has replicated, but there
    nobody has to confirm that it is them before they end a session of somebody else. If the older one starts again,
    nobody can end the sessions of others on any server, until it is upgraded. If you remove it instead, restart one of
    the upgraded servers
- Ending the session of another account, also of a service account, now needs a privileged session: a person has to
  re-authenticate first, and a read-only API token is refused. Until now a read-only session was enough for those who
  had the right. Ending your own session still needs nothing
- `/v1/account/{id}/_user_auth_token` answers 403 (`accessdenied`) if you may not see the sessions of the account, or if
  no account has this UUID. It used to answer with an empty list, as if there were none, and
  `kubidm person session status` said "No sessions exist"
- These three groups now also get the sessions of a person wherever they read all attributes of one: `/v1/person` and
  `/scim/v1/Person`, for one person and in lists, the raw search, and LDAP searches for all attributes. For each session
  this is when it was issued and expires or that it was ended, who issued it, the ID of the credential, its scope, and
  over SCIM also the authentication type. They hold no secret
- Hosts with `kubidm-unixd`: expired local accounts are refused in the account phase of PAM, as `pam_unix` does. This
  matters for a sign-in without a password, such as with an SSH key, for `cron` and for `su` as root:
  - It counts for accounts past their expiry date, and for accounts whose password has expired and was not changed
    within its inactivity period. Root is no exception
  - **This includes accounts with a locked password that only use SSH keys.** If one of their dates is today or has
    passed, they could sign in until now, and can't after the upgrade
  - **Before you upgrade**, run `chage -l <account>` for each local account that you need. If "Account expires" is today
    or in the past, remove the date with `chage -E -1 <account>`. If "Password inactive" is today or in the past,
    `chage -M -1 <account>` switches the password age off. To keep it, use `chage -I -1 <account>`, which removes only
    the inactivity period: then the person is asked for a new password, which doesn't work for a locked one
  - In programs that run as root, `pam_kubidm` reads the dates itself, so a change counts at once. In others they come
    from `kubidm-unixd-tasks`. If it does not run, a change of the dates has no effect there until it runs again, and if
    it has not sent any since `kubidm-unixd` started, every local account passes. `kubidm-unixd` logs a warning in both
    cases

### Added

- Arch Linux: the Unix integration (daemon, PAM and NSS modules) in the AUR as `kubidm-unixd-clients` and
  `kubidm-unixd-clients-bin`, published after each release. See
  [PAM and nsswitch](https://pando85.github.io/kubidm/master/integrations/pam_and_nsswitch.html#arch-linux)
- The Debian and Ubuntu package `kubidm-unixd` has shell completions for `kubidm-unix` and `kubidm_ssh_authorizedkeys`
- Administrators can end the sessions of another person, with `kubidm person session status` and `destroy`. Before, the
  server answered 404, because no built-in rule allowed it. The audit event `session.revoked` says who did it. See
  [Ending the Sessions of a Person](https://pando85.github.io/kubidm/master/accounts/authentication_and_credentials.html#ending-the-sessions-of-a-person)
- The strength that new passwords need can be configured, for home servers: `password_minimum_strength` in `server.toml`
  or `KUBIDM_PASSWORD_MINIMUM_STRENGTH`, with 2, 3 or 4. The default stays 4. It counts for account and UNIX passwords.
  The minimum length, the refusal of names and the bad list don't change, and existing passwords stay valid. Use 3 or 4
  if the server can be reached from the internet. If you have several servers, set the same value on all of them. See
  [Password Quality](https://pando85.github.io/kubidm/master/accounts/account_policy.html#password-quality). Before you
  go back to an older version, remove the line from `server.toml`: older versions don't start with it, and
  `kubidmd database restore` refuses it too. The environment variable does no harm
- `kubidm system pw-badlist upload --minimum-strength` for servers that ask for less than 4. Without it, passwords that
  such a server accepts are left out of the upload
- Web interface: **Admin > SCIM targets** shows the members of `idm_scim_provisioning_admins` whether each target works,
  its last error, and which people and groups it gets. A target can be switched on and off there, tried without sending
  anything, and compared with Kubidm at once. Before it is switched on, the page says what is deactivated or deleted
  there. **Admin > This server** links to the targets that need a look. See
  [Outbound SCIM Provisioning](https://pando85.github.io/kubidm/master/integrations/scim_provisioning.html#in-the-web-interface)
- Web interface: if an access rule lets somebody read only after they confirmed that it is them, the admin pages now
  offer to unlock. Before, the lists were empty and said to ask an administrator. The offer doesn't say whether there is
  more to see. No built-in rule is like this, unless you
  [set a condition](https://pando85.github.io/kubidm/master/access_control/intro.html#step-up-and-time-restrictions-on-access-control-profiles)

### Changed

- The minimum password length can be configured in both directions. The value of
  `kubidm group account-policy password-minimum-length` now also counts below the defaults, for the account password and
  for the UNIX password. If several groups set one, the largest counts, and groups that set none don't take part.
  Without a value the defaults stay: 10 characters with a second factor, and 15 if a password alone is enough. The value
  can be from 8 to 128, others are refused. A stored value out of this range counts as 8 or 128. By default the strength
  check still refuses practically every password with 10 characters or fewer. Existing passwords stay valid. See
  [Setting Minimum Password Length](https://pando85.github.io/kubidm/master/accounts/account_policy.html#setting-minimum-password-length)
- `kubidm person posix set-password` uses the same minimum length as the web interface and
  `kubidm person credential update`: the one of the account policy. It always asked for 15, whatever the policy said. It
  also counts characters now, not bytes. While servers run different versions, the server that sets the password decides
- `kubidm person posix set-password` says why a password is too weak, like the web interface. It said that the password
  was on the bad list, also if it was not
- `kubidm person posix set-password` refuses a password that has the name, the display name or the mail address of the
  person in it, like the web interface
- If `kubidmd` can't read `server.toml`, it prints the number of the line, the name of the setting and the reason. It no
  longer prints the content of the file, which can have secrets
- Replication: a server no longer rebuilds all its indexes each time it pulls changes. That took longer the more entries
  the database had, and other changes had to wait for it. Indexes are still rebuilt when the schema changes, on a
  refresh, and at start up if they are not those of this version
- Replication: when every supplier of a server refuses to send it its changes, the server now says so loudly. It still
  signs people in with its old data, also people who were deleted on other servers, and `/readyz` still answers 200. New
  metric `kubidm_replication_peers_refusing`, `peers.refusing` in `/readyz`, another `message` there, and an error in
  the log at once and then every 10 minutes. **Add an alert**, see
  [Every supplier refuses](https://pando85.github.io/kubidm/master/runbooks/replication.html#every-supplier-refuses)
- Replication: a server that was off for more than 7 days now refreshes itself, if a supplier has `automatic_refresh`.
  Before, this only worked until its first purge, right after the start. Then every supplier refused it, and the repair
  was by hand
  - The supplier must have every change that the server knew when it stopped, and must have been running all the time.
    This is now also checked before the first purge. If anything is in doubt, nothing is changed, and the log says why.
    See
    [The server does not repair itself](https://pando85.github.io/kubidm/master/runbooks/replication.html#the-server-does-not-repair-itself)
  - **Keep such a server out of the load balancer until it is repaired.** After the first change on it, and a login is
    one, it doesn't refresh itself any more, because the change would be lost. The same goes for `kubidmd configtest`
    before the start. Then refresh it by hand
  - It asks each supplier 4 times at most. A supplier that runs Kanidm, or a release candidate before 1.13.0-rc.4, is
    always refused, as it doesn't send all that the check needs
  - A server that is started on a backup or a copy of the data volume of more than 7 days ago can refresh itself too, as
    before. To keep the restored content, use
    [`allow-pull`](https://pando85.github.io/kubidm/master/backup_and_restore.html#restoring-old-content-in-a-replicated-deployment)
  - A server without `automatic_refresh`, or one that was running but cut off, works as before

### Fixed

- Hosts with `kubidm-unixd`: the PAM module wrote its error messages to the standard output of the program that loaded
  it. While `kubidm-unixd` was stopped, a script that read the output of `sudo` got error lines in it, also for local
  accounts. The messages now go to the standard error output
- Hosts with `kubidm-unixd`: a changed or locked local password counts at once, for the old password and for the new
  one. Until now it took some seconds, and with `kubidm-unixd-tasks` stopped it had no effect on `pam_kubidm` until that
  ran again. Until `kubidm-unixd` has the change, `pam_kubidm` reads the file itself if the program runs as root, and
  otherwise leaves the password to `pam_unix`. It does the same if `kubidm-unixd` doesn't answer
- Hosts with `kubidm-unixd`: `kubidm-unixd-tasks` could stop sending changes of local accounts until its next start,
  after many changes in a short time. It now goes on, and also looks at `/etc/shadow` every 30 seconds. And if
  `kubidm-unixd` stops during a sign-in, `pam_kubidm` notices it at once instead of after the timeout
- An OAuth2 client with the same group in two custom claims: after the group was removed from one of them, a search for
  the clients of that group missed this one. If the group was then deleted, the client still referred to it. A pull from
  another server repaired the index, so this mostly affects single servers. The upgrade repairs the index. Kanidm has
  the same code
- Debian and Ubuntu packages: to go back to the packages of upstream Kanidm on Debian 12 or Ubuntu 24.04, apt needs all
  four package names. The [package page](https://pando85.github.io/kubidm/master/packaging/ppa_packages.html) now gives
  the command
- Replication: if two servers each emptied the same deleted entry from their recycle bin before they pulled from each
  other, or one of them restored it in that time, the purge of one of them failed later with `ReplInvalidRUVState`. Then
  it deleted no old entries at all, for as long as the two changes were apart. Now it deletes them at once. Nothing was
  lost, and there is nothing to repair
- Replication: a server that was cut off for 7 days but kept running could bring deleted accounts back, if another
  server pulled from it in the 10 minutes after that. Now the other server refuses its changes, and its log links to the
  steps that find the server to refresh. Upgrade every server: one that is not upgraded still accepts such changes. See
  [The Supplier Has Missed Changes](https://pando85.github.io/kubidm/master/runbooks/replication.html#the-supplier-has-missed-changes)
- Replication: a server that refuses the changes of its only supplier, because one of the two missed changes for too
  long, no longer answers 503 on `/readyz` after 5 minutes. It can be the healthy one. Now it is `degraded` with 200, so
  an alert on 503 no longer covers this. The new metric `kubidm_replication_peers_rejected` counts such suppliers: **add
  the alert `KubidmSupplierRejected`**, and find out which server is outdated before you refresh one, see
  [This Node Refuses a Supplier](https://pando85.github.io/kubidm/master/runbooks/replication.html#this-node-refuses-a-supplier)
- Web interface: after unlocking, you only get back to a page of this server that offers to unlock. With a prepared
  link, another site could send you to an address of its own after you confirmed that it is you, or sign you out. It got
  no credentials and no session. If you come from a list, it now keeps your search

## [v1.13.0-rc.6] - 2026-12-31

Sixth Kubidm release candidate, a pre-release: the `1.13` and `latest` image tags are not moved; pin
`ghcr.io/pando85/kubidmd:1.13.0-rc.6` (and `kubidm-tools`, `radius`). Stable 1.13.0 follows once the rc has soaked and
upstream Kanidm finalises its 1.13 storage series.

**Upgrading from 1.13.0-rc.5:** back up first. There is nothing to check or change before or after. The Kubidm extension
level stays at 8. To go back, stop the server and restore the backup with 1.13.0-rc.5, see
[Roll back](https://pando85.github.io/kubidm/master/runbooks/upgrade_kubidm.html#roll-back). If you come from an older
release candidate, read the sections below too. To migrate from Kanidm 1.12, see
[Migrating from Kanidm](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html).

### Added

- Arch Linux: the command line tool in the AUR as `kubidm-clients` and `kubidm-clients-bin`, published after each
  release. See
  [Installing Client Tools](https://pando85.github.io/kubidm/master/installing_client_tools.html#arch-linux)
- The release archive of the command line tool has its shell completions and a sample configuration
- Web interface: **Admin > Delegations** shows the members of `idm_access_control_admins` which groups have rights over
  the members of others, and what these rights are in plain words. Delegations can be added and ended there. The page of
  a group lists those about it. See
  [Delegated Administration](https://pando85.github.io/kubidm/master/access_control/delegation.html#in-the-web-interface)
- The book describes how to install the Debian and Ubuntu packages from our repository, see
  [Debian and Ubuntu Packages](https://pando85.github.io/kubidm/master/packaging/ppa_packages.html)

### Fixed

- Web interface: a group that a delegation or an access profile needs can't be deleted. The page now says so, and no
  longer that something went wrong

## [v1.13.0-rc.5] - 2026-12-26

Fifth Kubidm release candidate, a pre-release: the `1.13` and `latest` image tags are not moved; pin
`ghcr.io/pando85/kubidmd:1.13.0-rc.5` (and `kubidm-tools`, `radius`). Stable 1.13.0 follows once the rc has soaked and
upstream Kanidm finalises its 1.13 storage series.

**Upgrading from 1.13.0-rc.4:** back up first, and **upgrade every server** in the same window: the fixes protect only
servers that have them. **The upgrade can take access away from people and give it to others**, through dynamic groups,
and some accounts can no longer sign in to Unix hosts: look for them before the upgrade. The Kubidm extension level
stays at 8. To go back, stop the server and restore the backup with 1.13.0-rc.4, which can restore over the database,
see [Roll back](https://pando85.github.io/kubidm/master/runbooks/upgrade_kubidm.html#roll-back). The
[release notes](https://github.com/pando85/kubidm/blob/master/RELEASE_NOTES.md) list what to check before and after. If
you come from an older release candidate, read the sections below too. To migrate from Kanidm 1.12, see
[Migrating from Kanidm](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html).

**Security:**

- Replication: people could keep access on other servers after it was taken away. If a group was taken out of its parent
  group and also changed, for example its description, before another server pulled, the members of the group kept what
  the parent grants on that server, up to high privilege. The same happened on the server that first saw two groups with
  the same name, which moves both to the recycle bin. Also, after two servers created a group with the same UUID,
  members of the group that stays could lose their membership on one server. Affects v1.13.0-rc.1 to rc.4, and Kanidm
  has the same code. **Upgrade every server.** See
  [Access Stays on One Node](https://pando85.github.io/kubidm/master/runbooks/replication.html#access-stays-on-one-node)
- Groups that are members of each other: when one of them was taken out of another group, or that group lost access or
  was deleted, all of them and their members kept the access, also on a single server. Such a loop is unusual, but it
  can be built. Affects v1.13.0-rc.1 to rc.4, and Kanidm has the same code
- Replication: a dynamic group could keep an account on one server that no longer matched its rule. This happened if the
  account was in a name conflict, and was then revived and changed. Affects v1.13.0-rc.1 to rc.4, and Kanidm has the
  same code
- Replication: a live group could be deleted on all servers. If two servers changed the same group before they
  replicated, and both changes needed a new class, the group went to the recycle bin. Examples are a first temporary
  member, POSIX attributes or an account policy. A revive failed, and sometimes only one server had it in the recycle
  bin, and deleted it everywhere after a week. Now both changes stay. If one server switched something off that the
  other one changed, the group stays live with less access, and the log names what was removed. Once all servers have
  this version, a deletion counts more than a change that another server made without knowing. Until now, a group could
  be live again if it was in no other group, for example. This includes built-in groups, and the server then restores
  those that protect others. A privileged group now stays in `idm_high_privilege` unless someone takes it out: it could
  get lost if two servers changed the members at the same time, after a conflict and a revive, and during the upgrade,
  as an older server can take groups out by itself. **After the upgrade, check that your own privileged groups are in
  `idm_high_privilege`.** Affects v1.13.0-rc.1 to rc.4, and Kanidm has the same code. **Upgrade every server, and look
  for `An entry is in the recycle bin of this server` in the log of the first start.** See
  [Changes that don't fit together](https://pando85.github.io/kubidm/master/runbooks/replication.html#changes-that-dont-fit-together)
- **A dynamic group that is in a built-in group, directly or through other groups, or whose rule depends on its own
  membership, now has no members until this is corrected. People who have access through it lose it at the upgrade**,
  also that of its other groups and their account policy. Kubidm refuses to create this, but earlier versions accepted
  it, and so could two servers that each accepted one half of it. Then whoever came to match the rule got the privileges
  of the built-in group. A dynamic group whose rule excludes the members of such a group has no members either, so that
  it doesn't let them in. The server logs each such group as an error, with the reason, who lost their membership and
  the command to correct it. The members are back at once after the correction. Built-in dynamic groups are not
  affected, and neither are dynamic groups in groups that you created. **Before the upgrade, look for such groups**,
  give people who need the access a membership of their own, and make sure that you can sign in as `idm_admin`. If you
  come from Kanidm, see
  [Check your dynamic groups](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html#check-your-dynamic-groups).
  See also
  [Dynamic Groups Without Members](https://pando85.github.io/kubidm/master/accounts/groups.html#dynamic-groups-without-members).
  Upgrade every server: one that is not upgraded still gives the members access
- **The same goes for a dynamic group whose rule leads back to itself through a group that only matches another rule**,
  for example because of its description. People could stay in such a group, and in the groups that it is in, after they
  no longer matched, also on a single server, and servers could differ. It has no members until this is corrected. The
  log names the groups and rules that form the loop. A change that closes such a loop is refused with the same
  explanation, also an edit of a description. Affects v1.13.0-rc.1 to rc.4, and Kanidm has the same code
- A dynamic group that matches the rule of another dynamic group is now a member of it as soon as it matches, and no
  longer when it stops. Until now this was only decided when the other group was created or its rule changed, so servers
  could differ. **Members of such a group can gain or lose access when it is changed after the upgrade.** Kanidm has the
  same code
- **The migration from Kanidm corrects wrong memberships once. People can lose access that they should not have had, and
  gain access that they should have had**, for example if they match the rule of a dynamic group but were missing from
  it. The log of the first start has a line `Corrected the access of an entry` for each person and group affected, with
  the groups that they gained and lost. An upgrade from a release candidate does not correct them, but
  `kubidmd database verify` now reports them, except for dynamic groups
- A search gave wrong results if its filter has a "not" anywhere but directly in an "and", or a "not" around a condition
  that no index can answer exactly, such as a part of a name. **A dynamic group with such a rule could let in entries
  that don't match it, or miss some that do**, and servers could differ. Access rules are not affected, because they are
  compared with each entry. Affects v1.13.0-rc.1 to rc.4. **At each start, every server now evaluates the rules with a
  "not" again, so people can gain or lose access at the upgrade.** The log has a line
  `Corrected the members of a dynamic group that did not follow its rule` for each group it changed, with who joined and
  who left
- Replication: changes to built-in groups that are made while the servers are upgraded from Kanidm one after another now
  survive. The upgrade from Kanidm 1.12, and the first start on a database of Kanidm 1.13, add members to
  `idm_high_privilege`. On the server that was upgraded last, that undid what was changed on the others after their
  upgrade: **a group that you added lost the protection of privileged groups**. A limit for temporary access on
  `idm_people_self_name_write` removed that group. Affects v1.13.0-rc.1 to rc.4, and Kanidm 1.12 has the same code. What
  was undone is not repaired: if you run more than one server, compare the members of `idm_high_privilege`. See
  [Replicated deployments](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html#replicated-deployments)
- Replication: a session now ends on every server when its credential is removed or replaced. If someone signed in on
  another server before that server had the change, the session was still accepted there and on all other servers, until
  it expired or the account was changed again. OAuth2 sessions that were started from it were accepted too. Affects
  v1.13.0-rc.1 to rc.4, and Kanidm has the same code. **Upgrade every server.** Sessions that should already have ended
  are refused after the upgrade, without further steps
- OAuth2: token introspection of an encrypted access token now also checks the session it was started from, as userinfo
  and refresh already did
- OAuth2: a code is no longer exchanged for tokens, the ID token included, once the session it was issued for has ended.
  A session that is known to have ended is also refused at once if the server does not know the OAuth2 session yet
- OAuth2: a sign-in with a TLS client certificate or an API token now ends when the certificate or the token expires or
  is deleted, also if the client refreshes its tokens often
- OAuth2: the session of a service account that exchanged its API token now also ends when that API token is deleted or
  expires. **After the upgrade, a refresh token from an exchange before it is refused once with `invalid_grant`.** The
  service has to exchange its API token again. Until every server is upgraded, this can happen more than once
- OAuth2: a reset of a client's basic secret now ends the sessions that the client started for itself with client
  credentials, on every server. People who signed in to the client stay signed in

**Behaviour changes operators must know:**

- Monitoring: a server that gets no changes from a partner because the partner refuses to send them is now `degraded` in
  `/readyz` and `/metrics`, after a minute. Until now it looked `healthy`, although it misses changes, also access that
  was taken away. This happens after one of the two was away for more than 7 days, and nothing repairs it by itself.
  `/readyz` still answers 200, and `message` says
  `Degraded: N peer(s) refuse to send their changes; operator action required`. `peers.stale` and
  `kubidm_replication_peers_stale` count the partner too. The log no longer says to refresh the partner, which can be
  the wrong one. **An alert on `degraded` can fire after the upgrade for a problem that was there before.** See
  [A node was away for more than 7 days](https://pando85.github.io/kubidm/master/runbooks/replication.html#a-node-was-away-for-more-than-7-days)
- **A migration file that names an existing entry that files can't change now fails as a whole**, with an error that
  names the entry. Until now such an entry could be skipped without a message, while the rest of the file was applied.
  Examples are `idm_admins` and `idm_all_persons`, like all built-in groups and accounts, the domain name, and people
  with a linked external login. This affects new and edited files, and all files on a new server. Files that were
  already applied and have not changed are not affected. Take these entries out of the files. See
  [Entry Management](https://pando85.github.io/kubidm/master/entry_management.html#valid-attributes)
- The systemd units of the server and the health check of the server image allow 30 minutes for the start, instead of 90
  and 60 seconds, because the first start after an upgrade can take several minutes with a very large database, and
  began again if it was stopped. For other setups, see
  [Migrating from Kanidm](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html#2-change-the-image)
- Approvals with more than one server: if a high privilege group has a member that a server knows no approval for after
  replication, the server now reports it when it arrives and, if a request put the group there, at every start. The
  server logs an error and writes the audit event `approval.action` with the action `member_unapproved`. It says which
  member, group and server it is about, and what to do. **The member is not removed**: check each report. A report can
  also be about a member that is meant to be there, such as one that a migration file added. See
  [Approvals](https://pando85.github.io/kubidm/master/access_control/approvals.html#more-than-one-server)
- **While an approval request to add a group to a high privilege group is open, nobody new can be added to that group or
  the groups nested in it.** The answer is `AP0005GroupMembersHeld` with the request. Removing members still works, and
  who was in them when the request was filed can come back. The hold ends when the request is executed, rejected,
  cancelled or past its time, and whoever filed it or an approval admin can now also cancel it when it is approved
  already. Filing a request only holds groups that the requester manages; other ones are held once it is approved. See
  [Held groups](https://pando85.github.io/kubidm/master/access_control/approvals.html#held-groups)
- An approval request to add a group to a high privilege group no longer lists temporary members of the group. They
  don't count there, and can't be made permanent members while the request is open. Such a request can now be executed
  when a temporary membership started or ended meanwhile. **Cancel open requests from before the upgrade that list
  temporary members, and file new ones.** They can't be executed while these members are temporary, but they can again
  if someone makes them permanent
- Replication: a server now also tells the others which changes it has. Older servers ignore this, and nothing is
  stored. The reports of members without an approval use it to say if the approval and the change of the members were
  made on servers that had not heard of each other
- An approval request that was executed stays `consumed`, also if a server that had not heard of it ended it later
- Enabling an approval policy that is enabled already no longer counts as a break in what it covers, and still wins over
  an older change that disabled it on another server
- Unix clients: a Kubidm account can no longer sign in to a host where its UID belongs to an account in `/etc/passwd`.
  It gets no SSH keys there and `getent passwd` does not show it. The two shared their files and rights, whatever name
  was used. The UIDs that Kubidm chooses by itself are not affected, only those that were set by hand
  - **If you use the same UID on both sides on purpose, for example while you move local users to Kubidm, act before the
    upgrade**, or these people can't sign in with Kubidm. Remove the local account, or list the pair under
    `[[kubidm.allow_shared_uid]]` in `/etc/kubidm/unixd`. In a configuration with `version = '2'`, older versions ignore
    that section, so you can add it first. **Without `version = '2'` the section stops `kubidm-unixd` from starting**
  - **If you sign in to a local account with an SSH key that is only stored in Kubidm, that stops too.** This works
    today with `%U` in `AuthorizedKeysCommand`, if a Kubidm account has the same UID. Put the key in
    `~/.ssh/authorized_keys` of the local account before the upgrade, or you can be locked out. With `allow_shared_uid`
    the key keeps working, but only if the Kubidm account is in one of the `pam_allowed_login_groups`
  - To find these accounts, compare the UIDs in `/etc/passwd` with those that you have set in Kubidm. On a host,
    `getent passwd | awk -F: '!name[$1]++ && uid[$3]++'` helps before the upgrade, but it only finds Kubidm accounts
    that were already looked up there: no output does not prove that there are none. After the upgrade, the log of
    `kubidm-unixd` has `Refusing the account`. See
    [Accounts with the UID of a local account](https://pando85.github.io/kubidm/master/integrations/pam_and_nsswitch.html#accounts-with-the-uid-of-a-local-account)
- Unix clients: the same goes for GIDs. A Kubidm group whose GID belongs to a group in `/etc/group` is no longer a group
  on that host, and an account whose own GID does can't sign in there. GIDs that Kubidm chooses by itself are not
  affected
  - **If members of such a group need the rights of the local one, list the pair under `[[kubidm.map_group]]` before the
    upgrade.** To find these groups, run `getent group | awk -F: '!name[$1]++ && gid[$3]++'` on the host. It only finds
    Kubidm groups that were already looked up there. After the upgrade, the log has `Refusing the group`. See
    [Groups with the GID of a local group](https://pando85.github.io/kubidm/master/integrations/pam_and_nsswitch.html#groups-with-the-gid-of-a-local-group)
- Unix clients: **if `uid_attr_map` or `gid_attr_map` is `name` in `/etc/kubidm/unixd`, the names are compared too.**
  The default `spn` is not affected. An account that the host would show with the name of a local account or group can't
  sign in there, and a group with the name of a local group is no longer a group on that host. Upper and lower case are
  the same
  - **If you use the same names on both sides on purpose, act before the upgrade**, or these people can't sign in, or
    lose the rights of the group. List the accounts under `[[kubidm.allow_shared_uid]]`, which also allows the same
    name, and the groups under `[[kubidm.map_group]]`, or change the option to `spn` and adapt your sudo rules
  - To find them, run these two commands on a host before the upgrade. They only find what was already looked up there.
    After the upgrade, the log has `Refusing the account` or `Refusing the group`

    ```bash
    getent passwd | awk -F: '{n=tolower($1)} n in u && u[n]!=$3 {print $1} !(n in u){u[n]=$3}'
    getent group  | awk -F: '{n=tolower($1)} n in g && g[n]!=$3 {print $1} !(n in g){g[n]=$3}'
    ```

  - We recommend `spn`. With `name`, a rule for a name that the host does not have, for example in `/etc/sudoers`,
    applies to whoever has that name in Kubidm, and people can change their own name by default. See
    [Accounts and groups with the name of a local one](https://pando85.github.io/kubidm/master/integrations/pam_and_nsswitch.html#accounts-and-groups-with-the-name-of-a-local-one)
- LDAP, SCIM and API searches: a filter that has only a "not", or a "not" in an "or" without anything else that limits
  the search, is now refused with a resource limit, because the server would have to look at every entry. Until now the
  answer was empty or had only a part of the entries. Add what you search for, for example
  `(&(class=person)(!(name=alice)))`
- A search with a "not" around a condition that no index can answer exactly, such as a part of a name, now tests every
  entry that the rest of the filter finds. On a large server it can reach the limit for tested entries (2048 by
  default), and is then refused. To raise it for some people, use
  `kubidm group account-policy limit-search-max-filter-test`. See
  [People Accounts](https://pando85.github.io/kubidm/master/accounts/people_accounts.html)

### Added

- Replication: the state of each partner is kept on its own. **Admin > This server** says which partner sends changes
  that the server can't apply, and which one refuses to send them
- Web interface: **Admin > This server** shows `domain_admins` what is wrong with a server and what to do about it, with
  the state of its maintenance, replication, backups, audit events and SCIM targets. It says what the server can't know.
  It changes nothing, and is about the one server that answers. See
  [State of a server for its operators](https://pando85.github.io/kubidm/master/runbooks/health_and_metrics.html#state-of-a-server-for-its-operators)
- API: `domain_admins` can read how a server is doing, at `/v1/server_status/backup`, `/v1/server_status/audit` and
  `/v1/server_status/replication`: the last and next backup, lost audit events, and how far behind each replication
  partner is. See
  [State of a server for its operators](https://pando85.github.io/kubidm/master/runbooks/health_and_metrics.html#state-of-a-server-for-its-operators)
- Web interface: **Admin > OAuth2** has a page for each client, and a search. The page shows who can use the client,
  with which scopes and claims, its addresses and its settings, as far as the rights of the person allow. People who may
  read the client secret can show it after they confirm that it is them, and people who may delete the client can do so.
  People who may create clients can add one, with its redirect addresses and the group that can use it. Changing a
  client still needs the command line tool. See
  [In the Web Interface](https://pando85.github.io/kubidm/master/integrations/oauth2.html#in-the-web-interface)
- Web interface: **Admin > Groups** makes groups with a rule (dynamic groups) from a list of conditions or as JSON, and
  changes the rule. The page of such a group shows its rule in words, and says what to correct if it is in a built-in
  group or its rule depends on itself. See
  [Rule-Based Groups](https://pando85.github.io/kubidm/master/accounts/groups.html#rule-based-dynamic-groups)
- Web interface: "Admin" no longer needs the group `idm_ui_enable_experimental_features`. It appears for everyone who
  can manage people, groups or OAuth2 clients, also for the entry manager of a single group, and has only the pages that
  are of use to them. **Members of that group without such rights no longer see it.** No access rights change: the pages
  show and do what the rights of the person allow, as before. See
  [Who Sees the Administration](https://pando85.github.io/kubidm/master/accounts/groups.html#who-sees-the-administration)
- CLI and Rust client: `kubidm system access-rule` shows access rules (access control profiles) in words, and sets and
  removes their conditions: re-authentication, its maximum age, and a start and an end. Until now this needed the raw
  API. A change is shown first, with the conditions that stay and whether the rule then gives more or less access. See
  [Manage the conditions with the CLI](https://pando85.github.io/kubidm/master/access_control/intro.html#manage-the-conditions-with-the-cli)
- The server restores `idm_high_privilege`, `idm_all_persons` and `idm_all_accounts` by itself if one of them is in the
  recycle bin. Nobody can delete these groups, but two servers that change one at the same time can still end up without
  it, and then people can do more than before. The server checks at the start and every minute. A server that replicates
  from others gets their changes first, so that it doesn't replace a newer member list. If a group can't be restored,
  the log repeats the `SECURITY` error every hour. The new metrics `kubidm_protecting_groups_missing` and
  `kubidm_protecting_groups_last_restore_timestamp_seconds` show both. See
  [Groups That Protect Others](https://pando85.github.io/kubidm/master/developers/designs/missing_builtin_entries.html#groups-that-protect-others)
- Debian and Ubuntu packages for the command line tool and for sign-in to hosts, in a signed apt repository, for amd64
  and arm64. They replace the packages of upstream Kanidm on a host and keep its configuration. See
  [Debian and Ubuntu Packages](https://pando85.github.io/kubidm/master/packaging/ppa_packages.html)

### Fixed

- Replication: a new server no longer reports itself ready after a refresh that was given up before it was applied
- SCIM searches with "greater than" and "greater or equal" (`gt` and `ge`), for example for a GID number, now find the
  entries. The answer was always empty for attributes with an index
- A search for an empty part of a name now finds every entry that has a name. It found none, while a rule with it
  matched all of them
- Dynamic groups: a refused change that would make a rule depend on its own membership no longer describes the groups on
  the way if you can't read one of them. The answer then says to ask an administrator, and the log of the server has the
  details. Changes of groups are also faster if many rules follow each other
- OAuth2: the public key of a client that uses `RS256` had zero bytes in front of its exponent, which the standard for
  such keys forbids. Applications with a strict check refused it: for example, the cryptography interface of Chromium
  reports `The JWK "e" member contained a leading zero`. Existing keys, also from Kanidm, are now published correctly.
  The keys, their ids and the tokens that they signed stay valid. Kanidm 1.12 has the same fault
- Documentation: the ownCloud guide used a command that no longer exists. It now selects `RS256` with
  `kubidm system oauth2 set-asymmetric-algorithm`
- Replication no longer stops when two servers give the same name or gid number to two groups and one of them is the
  only receiver of an access rule. It failed with `MissingMustAttribute([AcpReceiverGroup])` in both directions, until
  someone changed the name or number. Now both groups go to the recycle bin, as other entries with the same name do, and
  the rule grants nothing until the group is revived. The log names both groups and the rule. A server with an older
  version works again once it pulls from an upgraded one. See
  [Two Entries With the Same Name or Number](https://pando85.github.io/kubidm/master/repl/administration.html#troubleshooting-two-entries-with-the-same-name-or-number)
- The first stable release now updates the built-in entries of a database that a release candidate used, once at its
  first start. Without this, changes to them after that release candidate, for example to an access rule, would not
  arrive. Members of built-in groups and the password badlist stay as you set them. The log says that the database was
  used by a pre-release. If you run more than one server, don't start one on the release candidate again once another
  runs the stable release. See
  [Replicated Servers](https://pando85.github.io/kubidm/master/server_updates.html#replicated-servers). A migration
  straight from Kanidm is not affected. Kanidm has the same code
- Migration files: a change to a group that allows temporary memberships was skipped without a message, and the file
  counted as applied. Such groups can now be changed and deleted, and a file can allow temporary memberships. A file
  that turns them off, because it sets `class` without `time_bounded_grant`, logs a warning. A file that was skipped
  before is not applied again by itself: change it, for example with a comment
- Migration files: a file no longer has to name the classes that the server manages itself, such as `memberof`. Until
  now, a file that set the `class` of an existing person or group that is in a group failed without it
- The help links in errors of the server, in its API documentation and in the packages now open the published book
- Migration guide: compare the memberships before and after the migration, and stop all Kanidm nodes first. The
  migration from Kanidm 1.12.4 and 1.11 is now tested with a build that has a stable version
- `kubidm-unixd` knows the local accounts and groups from its start, and sees changes at once, also when
  `kubidm-unixd-tasks` is not running. A line in `/etc/passwd`, `/etc/shadow` or `/etc/group` that can't be read, such
  as `+::::::` for NIS, no longer hides all other local accounts and groups
- Unix clients: a password sign-in works with the cached credentials when the server is lost during the sign-in. Until
  now it was denied, and so were the next ones until the cache of the account expired. An answer of the server is still
  final: a wrong password, an expired account or an error is denied, whatever is cached
- Unix clients: when the server refuses the password that is cached, for example because it was changed, `kubidm-unixd`
  forgets it. Before, it still worked as soon as the server could not be reached. The person can sign in offline again
  after the next successful sign-in with the server. A wrong password does not delete the cached one, but a right one is
  also forgotten if it is typed while a server with an older version has locked the account after too many wrong ones.
  That lock can last until midnight UTC. An upgraded server tells the host that it did not check the password, and the
  host keeps what it has. This means that a password that was changed can still be used offline on a host where nobody
  has tried it with the server outside of a lock. **Upgrade the servers and the hosts** for this. Kanidm's own packages
  keep working. An account that the server reports as expired or deleted can't sign in offline afterwards
- Unix clients: after a restart of `kubidm-unixd`, a sign-in asks the server first. Until now it used the cache for a
  few minutes, so that a password that was changed still worked. The cache is used if the server can't be reached. The
  first sign-in can then wait for it, up to `request_timeout` (4 seconds by default). Sign-ins try again 30 seconds
  after the server was lost, or 5 seconds in the first 3 minutes, because the network of a host can come up later than
  its first lookups. Until then, a password that was changed meanwhile still works on hosts that have it cached
- Unix clients: while the server did not answer, others could make everybody wait for it, and offline sign-ins could
  fail: with sign-ins for names that are not in the cache, with many sign-ins that were waiting for a password when the
  server was lost, or with `kubidm-unix status` as a local user. Now these ask the server again at the earliest 30
  seconds after it was lost, or 5 seconds in the first 3 minutes. Somebody who signs in to a host for the first time may
  have to try again when the server is back, for up to about 40 seconds. `kubidm-unix status` can show the server as
  offline for as long. As root, it always asks the server
- Unix clients: while the server can't be reached, wrong passwords are limited. After three wrong ones for an account,
  the same source has to wait 3 seconds before the next one, and 10 seconds after ten. Others can still sign in to that
  account
- Unix clients: the PAM and NSS modules wait 2 seconds longer for `kubidm-unixd` than it waits for the server, and
  respect a longer `request_timeout`. They could give up just before the answer from the cache
- Unix clients: the example for `sshd` in the packages passes `%U` to `AuthorizedKeysCommand`, as the documentation
  says. It passed `%u`. If you copied it, change it on your hosts: with the name, an account from another source, such
  as LDAP, can get the SSH keys of the Kubidm account with the same name
- OAuth2: a sign-in to a client that was started with a TLS client certificate now lasts as long as any other, while the
  certificate exists and is valid. Until now userinfo and refresh refused it after 5 minutes. A sign-in that a service
  account started with an API token no longer ends when the account is changed
- OAuth2: the session of a service account that exchanged its API token, and of a client that signed in with client
  credentials, no longer ends early when the account or the client is changed
- Replication: when the API tokens of one service account or sync account change on two servers at the same time, the
  servers now merge the changes more strictly, and more often remove a new token. The log then has a line with
  `Removing an API token`. Change the tokens of an account on one server at a time, and **upgrade every server**. See
  [With more than one server](https://pando85.github.io/kubidm/master/accounts/service_accounts.html#with-more-than-one-server)
  - **Check your tokens after every server is upgraded.** Until now a token that was destroyed could come back when the
    tokens of the same account changed on two servers at the same time, also in Kanidm. The upgrade does not remove such
    a token. List the service accounts with `kubidm service-account list` and the tokens of each with
    `kubidm service-account api-token status ACCOUNT_ID`. Destroy those that should be gone with
    `kubidm service-account api-token destroy ACCOUNT_ID TOKEN_ID`. If you destroyed or replaced the token of a sync
    account, do it again with `kubidm system sync destroy-token` and `kubidm system sync generate-token`, and give the
    new token to the sync tool
- Debian packages, on a host that moved from upstream Kanidm's packages:
  - Purging the old `kanidm-unixd` package deleted `/etc/kanidm/unixd`, `/etc/kanidm/config` and the `sshd`
    configuration that `kubidm-unixd` still used, and nobody could sign in. The files now stay
  - Going back to upstream Kanidm's packages left `kanidm-unixd` stopped, because its unit names and runtime directory
    were still links to those of Kubidm
  - Removing only `kubidm-unixd` and installing it again left its PAM profile out, so passwords were refused
- openSUSE units: the LDAP sync unit started the IPA sync, and the mail sender unit did not pass its configuration. Both
  now use their own. The example `server.toml` has the paths of the Debian package

### Removed

- Web UI: the player for an animation of the crab that was never made (Rive, 1.3 MB). The crab stays as it is, because
  it never used the player. `KUBIDM_GUIDED_MOTION=full` now means the same as `auto`: the crab moves about on the page.
  Until now it only showed still pictures

## [v1.13.0-rc.4] - 2026-12-25

Fourth Kubidm release candidate, a pre-release: the `1.13` and `latest` image tags are not moved; pin
`ghcr.io/pando85/kubidmd:1.13.0-rc.4` (and `kubidm-tools`, `radius`). Stable 1.13.0 follows once the rc has soaked and
upstream Kanidm finalises its 1.13 storage series.

**Upgrading from 1.13.0-rc.3:** back up first, and **upgrade every server**: the replication fixes protect only servers
that have them. Upgrade a server before you refresh it. Servers that already differ are not repaired by the upgrade and
need a refresh by hand. After the upgrade, stop each server that ran a release candidate once and run
`kubidmd database reindex`. The Kubidm extension level stays at 8. To go back, move the database file aside and restore
the backup into a new one with 1.13.0-rc.3, see
[Roll back](https://pando85.github.io/kubidm/master/runbooks/upgrade_kubidm.html#roll-back). The
[release notes](https://github.com/pando85/kubidm/blob/master/RELEASE_NOTES.md) list what to check before. If you come
from an older release candidate, read the sections below too. To migrate from Kanidm 1.12, see
[Migrating from Kanidm](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html).

**Security:**

- 1.13.0-rc.1 to 1.13.0-rc.3: access through a dynamic group whose rule names another group, with `memberof` or
  `directmemberof`, outlived the membership in that group. This includes temporary memberships and just-in-time access
  that had ended. The first start after the upgrade takes this access away. See the first item below
- In a replicated deployment, a server that was away for more than 7 days could keep deleted accounts and revoked
  sessions, and bring them back on other servers. See the replication item below
- Outbound SCIM: a target that repeated its bearer token in an error could get it stored as the target's last error, and
  from there logged and audited. The detail of a `401` is now dropped, another detail that holds the token, or a piece
  of it, is withheld, and transport and parse errors no longer name the URL or quote the response. Affects v1.13.0-rc.1
  to rc.3. Nothing already written is rewritten: if a target may have repeated its token, set a new one. See
  [SCIM target failing](https://pando85.github.io/kubidm/master/runbooks/scim_target_failing.html#a-token-in-an-old-error)
- Replication: a server that starts no longer undoes changes to built-in groups that were made on another server while
  it was down. Until now **a member removed from `idm_admins` or another built-in group could come back on all
  servers**, and an added member or a change of the password badlist could be lost. Affects v1.13.0-rc.1 to rc.3 at
  every start, `kubidmd domain remigrate`, and the upgrade to a new `MAJOR.MINOR`. Kanidm 1.12 has the same code
  - In v1.13.0-rc.2 and rc.3, a built-in group that got a limit for temporary access (`enable-temporary --max`) in that
    way **could disappear from all servers**, and it can't be revived from the recycle bin
  - **If you run more than one server, check the members of the built-in groups once all are upgraded.** What was undone
    is not repaired. See
    [A Removed Member Is Back](https://pando85.github.io/kubidm/master/runbooks/replication.html#a-removed-member-is-back-in-a-built-in-group)
  - The upgrade from Kanidm 1.12 adds a member to `idm_high_privilege`, so there it still undoes a change that was made
    on another server in the meantime. Check the members of this group once all servers are upgraded

**Behaviour changes operators must know:**

- Dynamic groups with a rule on `memberof` or `directmemberof` now follow the membership they name. Until now such a
  rule was evaluated only when the dynamic group itself was changed. People who left the named group stayed in the
  dynamic group, also after a temporary membership or just-in-time access ended, and people who joined later were
  missing. Now they join and leave in the same transaction as the change, and outbound SCIM provisioning follows. Rules
  on other attributes were not affected
  - **Each server corrects its dynamic groups at the first start after the upgrade. This takes access away from people
    who no longer match a rule, and gives it to people who match and were missing.** Before the upgrade, look at the
    dynamic groups that have such a rule. The log then has
    `Corrected the members of a dynamic group that did not follow its rule` for each group that changed, with who joined
    and who left
  - **A rule that refers to a group that does not exist now matches nobody**, wherever the group stands in the rule.
    Until now "persons who are not in `contractors`" matched everyone once `contractors` was renamed or deleted. The log
    has an error with the rule and the missing name. If a group was renamed after a rule named it, set that rule again
    before the upgrade. See
    [Dynamic Groups](https://pando85.github.io/kubidm/master/accounts/groups.html#rule-based-dynamic-groups)
  - **A group can't be renamed while a dynamic group rule names it, and can't be deleted while a rule refers to it.**
    The error says which rule to change first. A rule with the UUID of the group allows the rename. This also applies to
    tools that manage groups, such as Kaniop
  - **A new or changed rule can only name groups that exist.** Create the group before the rule: this also applies to
    tools. To refer to anything else, such as a person in `entry_managed_by`, use the UUID, because people can rename
    themselves. Rules that are already stored keep working, but replace the name of a person in them with the UUID
- Reviving a person or a group from the recycle bin no longer adds it as a static member of the dynamic groups it was
  in. It stayed there when it no longer matched the rule. Now only the rule decides. Static members that an earlier
  revive left in the `member` attribute of a dynamic group are not removed: remove them by hand
- Replication: a server that was off or cut off for more than 7 days is now always told to refresh, or refused. Until
  now it could go on as if nothing had happened. It then **kept deleted accounts and revoked sessions**, and could bring
  them back on a healthy server. With `automatic_refresh`, a healthy server could even replace its content with the old
  one
  - **Upgrade every server.** One that is not upgraded can still accept a server that was away for too long
  - **The upgrade does not repair servers that already differ.** If a server was ever away for more than 7 days and was
    not refreshed after that, refresh it by hand from one that was not away. See
    [A Node Was Away for More Than 7 Days](https://pando85.github.io/kubidm/master/runbooks/replication.html#a-node-was-away-for-more-than-7-days)
  - This includes a server that could not pull from another one for more than 7 days, while the other direction still
    worked. It now refuses the changes of that server instead of taking only a part of them
  - `automatic_refresh` does not repair every such server. If its log says
    `the supplier has indicated that our RUV is ahead` or
    `this server has missed changes of another server for too long`, a server must be refreshed by hand. The page above
    says which one
- Members of a nested group that is deleted now also leave the outer groups on the other servers of a replicated
  deployment, and a revived group gives its members their memberships back at once

### Added

- Web interface: when a sign-in policy denies a sign-in, the page says why in general words: not from this network, not
  at this time, a stronger or more recent sign-in is needed, or the policy is broken. It never shows the networks, the
  times or the policy. OAuth2 clients and the JSON authorise API get the same answers as before. See
  [What the person sees](https://pando85.github.io/kubidm/master/integrations/oauth2/sign_in_policies.html#what-the-person-sees)
- `kubidmd database restore`, `restore-s3` and `recover` can replace a database that this version can't load, such as
  one a newer version wrote. So going back to 1.13.0-rc.4 or later needs no file moved by hand. The backup is restored
  into a new file that takes the place of the database once it is complete, with its owner and mode. The old database is
  kept as `<database>.replaced-<time>`, and the command prints that name. It needs free space for a second database and
  a file system with hard links. A failed restore changes nothing, and a database that is locked, in use, not readable
  or damaged as a file is never replaced. See
  [Roll back](https://pando85.github.io/kubidm/master/runbooks/upgrade_kubidm.html#roll-back)
- OAuth2: ID tokens say how the person signed in, with the `acr` and `amr` claims, and discovery lists
  `acr_values_supported`. The consent page tells the person. Access tokens and userinfo don't change, and a custom claim
  named `acr` or `amr` keeps its values. See
  [How the person signed in](https://pando85.github.io/kubidm/master/integrations/oauth2/sign_in_policies.html#how-the-person-signed-in-acr-and-amr)
- Web interface: the sign-in page says when an application needs a stronger or a more recent sign-in, and offers "Sign
  in with a passkey" if that is what it needs
- Web interface: "My access", under "My account", shows people which groups they are in, which of these memberships end
  and when, which come through another group, and which of their access requests wait. It shows nothing about others.
  See [My Access](https://pando85.github.io/kubidm/master/accounts/my_access.html)
- `kubidm system federation` manages external sign-in providers, and `kubidm person federation` links people to them.
  The client secret is read from a hidden prompt or a file, and never printed
- `kubidmd database list-backups` shows the key identifier of encrypted local backups. The plan of a recovery says how
  many records are replayed and skipped, and how many entries they change

### Fixed

- An upgrade to a new domain level and `kubidmd domain remigrate` no longer stop the server if a built-in entry was
  deleted. Before, a tombstone of one made the server panic, and a group in the recycle bin that other built-in entries
  refer to made the migration fail. Now the entry is skipped, and the log names it and says how to get it back. If
  people can do more without it, as without `idm_high_privilege`, each start logs an error that says so. See
  [Deleted Built-in Entries](https://pando85.github.io/kubidm/master/developers/designs/missing_builtin_entries.html)
- Replication: an entry that is created with the UUID of a deleted one now reaches servers that have not purged the
  deletion yet. Until now they ignored it, and a later change left them with a part of the entry. Such a server could
  not start again. Before you upgrade, check that online backups succeed on every server: see
  [Entries That Are Not Complete](https://pando85.github.io/kubidm/master/runbooks/replication.html#entries-that-are-not-complete)
- Replication: a server that gets a change of an entry that it does not have now refuses it and changes nothing. An
  administrator has 7 days to refresh one of the two by hand. After that `automatic_refresh` can apply, or the server
  keeps refusing that supplier with another log line. **Alert on the log line**
  `the supplier sent a change of an entry that this server does not have`, because `/readyz` can stay 200. See
  [The Node Refuses Changes](https://pando85.github.io/kubidm/master/runbooks/replication.html#the-node-refuses-changes)
- If the domain info, the system config or the key provider was deleted, the server refuses to start, names the entry
  and says what to do. Before, a deleted domain info was taken for a new database
- `kubidmd --help` no longer shows the server settings as positional arguments. It lists their environment variables
- A deleted entry no longer keeps its name in the index, and a synchronised entry no longer keeps an external ID that it
  gave up. If the old value was looked up in the transaction that removed it, it was stored again, until the next
  reindex. An upgrade from 1.12 reindexes. If the server already ran a 1.13.0 release candidate, stop it and run
  `kubidmd database reindex` once to remove such values
- Replication: if one entry gave up a name or an external ID and another one took it, both since the last replication,
  the other server could fail to find the new owner while it applied the changes

## [v1.13.0-rc.3] - 2026-12-24

Third Kubidm release candidate, a pre-release: the `1.13` and `latest` image tags are not moved; pin
`ghcr.io/pando85/kubidmd:1.13.0-rc.3` (and `kubidm-tools`, `radius`). Stable 1.13.0 follows once the rc has soaked and
upstream Kanidm finalises its 1.13 storage series.

**Upgrading from 1.13.0-rc.2:** back up first, and upgrade all replicas together. The first start raises the Kubidm
extension level from 7 to 8, after which 1.13.0-rc.2 refuses the database. Going back means moving the database file
aside and restoring the backup into a new one with 1.13.0-rc.2, see
[Roll back](https://pando85.github.io/kubidm/master/runbooks/upgrade_kubidm.html#roll-back). Don't restore over the
upgraded file: once a credential reset link has been made after the upgrade, 1.13.0-rc.2 can't read it. Starting it on
that file, or restoring over the file, then fails with `` unknown variant `KUBIDM_ISSUED` `` and `SerdeJsonError` in the
log, without a word about a newer release. The
[release notes](https://github.com/pando85/kubidm/blob/master/RELEASE_NOTES.md) list what to check before. If you come
from 1.13.0-rc.1, read the rc.2 section below too. To migrate from Kanidm 1.12, see
[Migrating from Kanidm](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html).

**Behaviour changes operators must know:**

- Credential reset links: a link works only while whoever made it may still reset that account. This is checked when the
  link is opened and when the changes are saved. So a link stops working when its issuer loses the right (also when
  their temporary access ends), expires or is deleted, and when the account becomes high privilege and the issuer may
  not reset such accounts
  - **Make links with a permanent role, or use them before your temporary access ends**
  - A service account can replace its API token: its links depend on its own rights, not on the token
  - Links from before the upgrade keep working, unless the account is high privilege. **Make a new link for those**
  - The page only says that the link no longer works and to ask for a new one (`CU0011IntentTokenRefused`, HTTP 403).
    The server log has the reason
- Sign-in policies: existing policies are now checked again when tokens are issued and renewed, that is when an OAuth2
  client exchanges the authorisation code and each time it uses a refresh token, not only when the person signs in.
  Nothing changes for clients without a policy
  - Outside a `time-window`, clients get no new tokens. Access tokens that were already issued work until they expire,
    at most 15 minutes
  - A session with a weaker credential than `credential-type-minimum` gets no new tokens. This also ends the renewals of
    people who signed in before the policy existed: they have to sign in again
  - `source-cidr` is checked again for public clients only, which run on the person's device. **If an application with
    its own server is registered as a public client and has a `source-cidr` policy, replace it with a confidential
    client before the upgrade**, or its server's address is checked
  - Renewals end when the session or the API token that was used to sign in expires, with any enforced policy, whatever
    it requires. **This matters for service accounts that sign in to a client with an API token that expires**: until
    now they could go on renewing after its expiry, now the client gets `invalid_grant`. Sign in again with a new API
    token before the old one expires
  - `max-auth-age` stays a requirement for signing in only
  - To find the clients that are denied, look for `policy.decision` audit events with a `grant_type`
  - A denied client gets `invalid_grant`, and its refresh token works again once the policy allows it. See
    [Sign-in Policies](https://pando85.github.io/kubidm/master/integrations/oauth2/sign_in_policies.html)
- Web UI: the animated crab is on by default. On the pages for credentials, the profile, Wi-Fi, adding a device and
  reset links it explains things in plain words, one short message at a time. Set `KUBIDM_GUIDED_UI=off` to have it for
  nobody, as before, or `KUBIDM_GUIDED_MOTION=static` to keep it still, with the messages in the page. See
  [Guided Web UI](https://pando85.github.io/kubidm/master/guided_web_ui.html)
- `kubidmd database backup --compression` now works. The option, and the environment variable
  `KUBIDM_BACKUP_COMPRESSION` (or `KANIDM_BACKUP_COMPRESSION`), were accepted and ignored, so
  `--compression nocompression` with a `.json` name was refused. They now replace the configured compression. A file
  named for the configured compression is still written with that one, with a warning, so commands that worked keep
  working
- `kubidmd domain remigrate` now repairs all built-in access rules, including those of Kubidm's own features. Before, it
  could not repair a broken one, although the server log asks to run it for that: the command failed and changed nothing
  - A rule of your own that was already invalid does not stop it; it stays skipped. It is still refused if it would
    leave a built-in rule invalid, or a rule of your own that was valid
  - As it always did for the other built-in rules, it also puts a changed receiver or target of these rules, and the
    attributes they may create or change, back to the shipped values; attributes you added to what a rule may search
    stay

**Security:**

- With the log level `trace`, the lines about creating and changing entries no longer show secrets such as passwords and
  client secrets. Their attribute names stay. Older `trace` logs may hold them: limit who can read those logs, and
  delete the ones you don't need

### Added

- New metrics for alerting: `/metrics`, served only with `online_backup.metrics_endpoint = true`, also has the
  replication state, the supplier peers (total, stale, foreign), the maintenance state and the time of the last
  successful check of temporary memberships. See
  [Health endpoints and metrics](https://pando85.github.io/kubidm/master/runbooks/health_and_metrics.html)
- Audit events: `policy.decision` reports each sign-in policy that denied a sign-in or a token request, with the reasons
- Web UI: the crab comes to what it explains, says it in a bubble, and then rests beside the content. It gets quieter
  the more often somebody has seen a message, and only fades with reduced motion. `KUBIDM_GUIDED_MOTION=auto`, the
  default, no longer loads the player for an animation that does not exist yet; `full` still does, for development
- Web UI: every message of the guide has a button that turns all of them off, and the profile has a switch. The choice
  is stored on the person's account (`ui_guide_hidden`). Behind a reset link only the browser remembers it

### Fixed

- Web UI: when only approved devices may hold a passkey and none is approved yet, the credentials page no longer says
  that nothing can be saved. A password can still be used if the rules allow one
- Web UI: "Unlock to edit" and "Unlock to save" lead back to the profile, not to the apps
- `kubidmd scripting healthcheck --help` said that `--verify-tls` disables TLS verification. It enables it
- The help of `kubidmd approval-policy disable` named a `kubidm` command that does not exist
- The upgrade runbook said to restore over the upgraded database to go back, which fails if the old version can't read
  it. It now says to move the database file aside first

## [v1.13.0-rc.2] - 2026-12-23

Second Kubidm release candidate, a pre-release: the `1.13` and `latest` image tags are not moved; pin
`ghcr.io/pando85/kubidmd:1.13.0-rc.2` (and `kubidm-tools`, `radius`). Stable 1.13.0 follows once the rc has soaked and
upstream Kanidm finalises its 1.13 storage series.

**Upgrading from 1.13.0-rc.1:** back up first, and upgrade all replicas together. The first start raises the Kubidm
extension level from 5 to 7, after which 1.13.0-rc.1 refuses the database: going back means moving the database file
aside and restoring the backup into a new one ([Roll back](book/src/runbooks/upgrade_kubidm.md#roll-back)). The
[release notes](RELEASE_NOTES.md) list what to check before. To migrate from Kanidm 1.12, see
[Migrating from Kanidm](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html).

**Behaviour changes operators must know:**

- Approvals: **file open requests again after the upgrade**. Those from before it can't be decided or executed
  (`AP0004ApprovalRequestOutdated`), only read and cancelled
- Approvals: an approver must be independent of the parties of a request. The parties are the requester and, for a
  `group_membership_high_privilege` request, the member it adds and that member's recorded nested members. They can't
  decide or fill a slot, whatever group they are in, including as a backup approver after escalation. Nor can an
  approver who controls the account of a party, for example as its entry manager, because they may reset its
  credentials, or because they can read the mails that the server queues. Decisions by any of them don't count. A
  request that nobody independent could approve is refused when it is created (`AP0001ApprovalQuorumUnreachable`)
  - Members of `idm_admins`, `idm_unix_admins` and `idm_radius_service_admins` control all people and service accounts
    in this sense, `idm_people_admins` all people, `idm_access_control_admins` (so also `system_admins`) high privilege
    service accounts, and `idm_message_admins` and `idm_message_senders` all accounts. On a new installation nobody can
    approve until you name a high privilege person without such rights
  - The approvers of a policy can't be changed: if they are all in `idm_admins`, replace the policy. See
    [Approval Workflows](book/src/access_control/approvals.md#naming-independent-approvers)
  - Control is followed for one step, through an account that controls the account or a group whose members do, and
    access through a temporary membership counts for 7 days after it ended. Who may decide is settled when the request
    is created: after adding someone to a group of approvers, file open requests again
- Approvals: a `group_membership_high_privilege` request can only be created by someone who may add members to the group
  at that time (HTTP 403 otherwise), and a group it adds can have at most 500 nested members (HTTP 400)
- Approvals: a policy needs a timeout between 1 second and 366 days. A stored timeout of 0, which meant never, now
  counts as 30 days, and stored requests without an expiry end 30 days after they were created. A requester can have at
  most 100 undecided requests (HTTP 400)
- Dynamic group rules: creating or changing a rule needs read access to every attribute it refers to, on every entry it
  matches and on every account and group you can look up that holds one of those attributes. Otherwise the write fails
  and names the attributes. A rule on `mail`, for example, now needs `idm_people_pii_read`. Stored rules keep working,
  with no migration, and internal writes (migrations, replication) are not checked
- Dynamic groups: a rule can have at most 128 terms, and can't depend on the membership it produces, directly or through
  other groups, nor test only whether `memberof` is present. Stored rules keep working and are logged. A stored rule
  that can't be evaluated, or a stored membership of a dynamic group in a built-in group, no longer blocks unrelated
  changes
- Dynamic groups: temporary memberships of a dynamic group are refused, and those already stored no longer make anyone a
  member (they are listed as `suppressed`, and can be revoked). **Check for them before the upgrade** if you used them
- Temporary memberships: `max_grant_duration` has a ceiling of 24 hours on a high privilege group and 366 days on any
  other. A higher stored value counts as the ceiling
- Delegated administration: while a delegation exists, its receiver group, its scope group and the groups nested in them
  can't be given an entry manager that is not high privilege (`DG0009DelegationEntryManaged`), nor a dynamic group or a
  group with such an entry manager as a member (`DG0010DelegationDynamicGroup`, `DG0009DelegationEntryManaged`).
  Previously this was only reported as drift. Replicated changes and SCIM synchronisations are still applied, and
  reported as drift
- High privilege accounts (members of `idm_high_privilege`, directly or nested) can't sign in through an OAuth2
  federation, and can't be linked to one: administrators who signed in through an external IdP must now use local
  credentials. An account that becomes high privilege loses federation login at once, also in the middle of a login.
  Existing links are kept, and can still be removed
- OAuth2 federation: the client secret can be written but not read or searched for, not even by
  `idm_oauth2_client_admins` or a custom access control profile. Keep your own copy if a tool compares it
- OAuth2 federation: an `id_token` that the IdP issued more than 15 minutes ago is refused, even if it has not expired
- Sign-in policies: `::/0` and other IPv6 source networks wider than `/96` no longer match IPv4 clients of a dual-stack
  listener, which are now seen with their IPv4 address. **If a policy uses `::/0` to allow every client, add
  `0.0.0.0/0`, or IPv4 clients are denied.** Networks of IPv4-mapped addresses, such as `::ffff:10.0.0.0/104`, are read
  as the IPv4 network and keep working
- A node drained for maintenance refuses changes, logins and re-authentication with HTTP 503 and
  `MT0001NodeInMaintenance`, because it can't record them. Changes were refused with HTTP 500 and `InvalidState`, and
  logins worked. Existing sessions keep reading, and anonymous logins, LDAP binds, RADIUS and Unix logins still work,
  because they record no session. Maintenance is ended with `kubidmd maintenance resume`, which needs no login. With a
  single node, nobody can log in to the web interface or the CLI while it is drained
- An overloaded node answers HTTP 503, not 500
- `/v1/authorize` refuses a request that names more than 256 attributes, and `/v1/authorize/batch` a batch with such a
  request
- `kubidm-scim-openfga`: a full sync refuses users and groups whose `externalId` and `id` are both not UUIDs (HTTP 400),
  and such entries in the state file are dropped with a warning. Kubidm always sends UUIDs
- Point-in-time recovery with backup encryption: the archive manifest is sealed with the backup key. The first start
  seals the existing manifest and logs one warning. `recover` refuses a manifest without a valid seal, such as the one
  of a server that was not upgraded, unless you pass `--allow-unencrypted`. After going back to 1.13.0-rc.1 and
  upgrading again, delete `pitr-manifest.sealed.json` from the WAL directory. See
  [The Sealed Manifest](book/src/backup_and_restore.md#the-sealed-manifest)
- `database backup` and `scripting backup` exit 1 while an offline `restore`, `restore-s3` or `recover` of the same
  database runs, and those exit 1 while a backup runs. Backups still run next to the server
- Backup retention no longer counts or deletes backups dated more than 5 minutes in the future, and warns about them
- Helm chart: `ingress.enabled` with `config.onlineBackup.metrics.enabled` and no `metrics.tokenSecret.name` is refused,
  because the Ingress would serve `/metrics` to everyone. Set a token, or
  `config.onlineBackup.metrics.allowUnauthenticatedIngress: true` to keep it as it was
- `kubidmd domain rename`, `database reindex` and every `db-scan` command exit 1 when they fail. Some failures exited 0
- The `uri` of a request in the log and in OpenTelemetry traces is now the path and the names of the query parameters,
  such as `/ui/reset?token=<hidden>`. The values, and the host that HTTP/2 requests showed, are gone. Adapt anything
  that reads them from the log
- The web interface has new colours, sizes and a new font (`/pkg/theme.css`). A custom `/hpkg/override.css` is still
  loaded last and still wins, but check how it looks: it was written against the old styles

**Security:**

- **Lost revocations in replication.** When the same account or key object changed on two replicas before they
  replicated, one replica could permanently miss part of the merged result, while replication reported being in sync. A
  logged-out session or a revoked key then stayed valid on that replica. A login could be lost the same way: OAuth2
  `userinfo` returned 401 once the grace window had passed. Merged content now always reaches every replica
  ([#708](https://github.com/pando85/kubidm/issues/708))
  - Severity: high with two or more write replicas. Single servers are not affected
  - Affected: Kubidm versions up to and including v1.13.0-rc.1
  - What to do: upgrade every replica, because one that is not upgraded can still lose a change. Then check past
    revocations on every replica, and revoke again on a replica where the session or key is still live. Revoking a key
    on a replica that already trimmed it fails with `KP0026KeyObjectNoSuchKey`
  - The upgrade does not repair replicas that already differ, and there it can undo an old revocation: once a replica
    has trimmed the revoked session or key, the copy that is still live on another replica can spread back to it
  - Emergency measure for an account: expire it with `kubidm person validity expire-at <account> now`. The expiry
    replicates reliably also on affected versions, and blocks existing sessions and new logins. Revoke the sessions
    before you clear the expiry. It does not help with a revoked key: revoke the key again
- **Approvals without an independent approver.** An approver could be less independent of a request than its approval
  implied, so a high privilege group membership could be granted without a real second person. The check on who may
  approve is now stricter, see the behaviour changes on approvals above
  - Severity: medium. The result is a high privilege membership, but it takes a named approver, who already has to be
    high privilege, and a request from an account that may add members to the group. Servers with no enabled approval
    policy for `group_membership_high_privilege` don't rely on this check
  - Affected: v1.13.0-rc.1
  - What to do: upgrade all replicas, because one that is not upgraded still accepts and uses such approvals. Until
    then, pause approvals: nobody approves or executes a request. Don't disable the approval policies for this, because
    members can then be added with no approval at all. File open requests again after the upgrade. Then review the high
    privilege memberships that were added through approvals (`kubidm system approval request list --state consumed`),
    and remove those that a second, independent person does not confirm. The upgrade does not change existing
    memberships
- **Secrets in the request log.** The server log and OpenTelemetry traces contained the full URL of every request,
  including the token of a credential reset link. The values of query parameters are no longer logged. With the log
  level `debug` or `trace`, the passwords, reset tokens and stored credentials of a credential change, OAuth2 tokens and
  codes, client secrets and session cookies are no longer logged either. At `trace`, the lines about a change made
  through the generic API still show the change as it was sent, secrets included: don't use that level in production
  - What to do: older logs and traces may hold reset links, which work until they expire or are used. Limit who can read
    those logs, and delete the ones you don't need

### Added

- Web interface: a new design for sign-in, consent, apps, account, people and groups, with readable contrast in light
  and dark, larger controls, a visible keyboard focus, no white flash before a dark page, no animation for people who
  asked their system for reduced motion, and the font Atkinson Hyperlegible, in which `I`, `l`, `1`, `O` and `0` differ.
  It is served by Kubidm itself (SIL Open Font License 1.1). All addresses stay the same. The experimental guide
  (`KUBIDM_GUIDED_UI`) stays off by default. When on, it appears on the account pages and for reset links, and no longer
  when signing in or out or on the apps page
- Web interface: new sign-in pages. Each step says in one sentence what is going on. When a passkey prompt is closed or
  fails, "Try again" opens it again and "Use another method" goes back to the list. The strongest method is marked as
  recommended, passwords can be shown, and a pending sign-in that the server no longer has starts again with a notice
  and no longer with an error page
- Web interface: new consent page. It shows the image of the application, where the browser goes next, who is signed in,
  and everything the application receives, with the current values. The old page listed the email address and SSH keys
  at most, and said that an application without them has no access to personal information, although it always receives
  the name, the username and the account ID. A new Cancel button goes back to the application with
  `error=access_denied`. Allow works as before. See [Consent page](book/src/integrations/oauth2.md#consent-page)
- Web interface: new navigation and apps page. Apps are grouped by their tags (`kubidm system oauth2 set-tags`), and an
  app without an image shows its first letter. "Persons" is now "People", "RADIUS" is "Wi-Fi" and "Enrol Device" is "Add
  a device". The apps page and signing out work without scripts
- Web interface: new pages for credentials, profile, "Add a device" and Wi-Fi, for reset links, and for account recovery
  and sign-up. The credentials page says how you can sign in, and names the changes that are not saved. It warns two
  minutes before the time to save them is up. Every removal asks first, and says so when it is the last way to sign in.
  The page now says before saving when a change signs out other sessions. The UNIX password can be changed without
  removing it first
- Web interface: new pages for people and groups, with search, pages of 50, and dialogs before deleting or removing. A
  list shows only what you may see, counts included, and a control that you may not use is absent or says why. Deleting
  and UUIDs moved from the lists to the page of the person or group
- Web interface: the pages for people and groups show until when each membership lasts, and a member can be added with
  an end date if the [group allows it](book/src/accounts/time_bounded_membership.md). The page of a person has "Add to a
  group" and "Create reset link", for those with the rights. A reset link is shown once and works once, for 1 hour.
  Adding a member to a group that needs approval explains how to request it
- Web interface: "Decisions" lists the access requests and access reviews that wait for you, and the navigation shows
  their number
- Web interface: approve or reject access requests in the browser, under "Decisions". The page of a request shows who
  asks, for whom, the group, the time, the reason, the policy, the decisions so far and what is still needed. The same
  rules apply as on the command line, a privileged session included. "Decisions" also lists your own requests and those
  that are over. See [Approval workflows](book/src/access_control/approvals.md#in-the-web-interface)
- Web interface: decide in access reviews in the browser, under "Decisions" and "Reviews". Choose who stays and who is
  removed for several members, and save them together. If another reviewer decided on one of them in the meantime,
  nothing is saved, and the page shows what they decided. Reviews that are over show what became of each member. See
  [Access reviews](book/src/access_control/access_reviews.md#in-the-web-interface)
- Web interface: [branding](https://pando85.github.io/kubidm/master/customising.html#branding) from the configuration.
  The `[branding]` section of `server.toml`, `KUBIDM_BRANDING_*` or the `branding` values of the Helm chart set the
  name, logo, icon, colours, colour mode, sign-in texts and footer links. They win over the display name and image that
  are stored in the domain, which keep working without them. `kubidmd configtest` checks the values
- Web interface: the error and denied pages say in one sentence what happened and what to do next. An address that does
  not exist, or that you may not open, shows a page instead of an error code or a blank page. The status codes stay the
  same. When the server answers a button with an error, or not at all, a message says so. Both show an ID for support,
  which is in the server log with the error code
- Access reviews (`kubidm access-review`): reviewers decide, once or periodically, who stays a member of a group, and
  the server removes the others after the deadline. Reviews are defined by the new built-in group
  `idm_access_review_admins` (by default the members of `idm_admins`). Installed by Kubidm extension level 6
- [Just-in-time access](https://pando85.github.io/kubidm/master/access_control/just_in_time_access.html): temporary
  membership of a high privilege group through an approved request, with `kubidm jit` and `/v1/jit_access`. It needs an
  approval policy that covers the new `group_membership_just_in_time` operation and a `max_grant_duration` on the group,
  which its entry managers can now set (Kubidm extension level 7, applied at the first start). Approvers must be
  independent of the requester, and a policy can name the groups it decides on. Upgrade every replica before using it.
  Direct time-bounded grants on these groups stay refused. Approval audit events now carry the decision and the
  operation type
- Helm chart: `config.onlineBackup.encryption` encrypts the backups with a passphrase or key from a Secret, and
  `networkPolicy` limits who can connect to the server. Both are off by default. The pod of `helm test` no longer gets a
  service account token

### Changed

- Includes the changes of upstream Kanidm up to 2026-12-21, among them tags for OAuth2 applications, a choice of the
  algorithm that signs ID tokens, and a separate built-in group, `idm_people_self_display_name_write`, for people who
  may change their own display name and legal name. Members of `idm_people_self_name_write` keep that right
- OAuth2: when the server sends an error back to an application, for example for `prompt=none`, it returns the `state`
  of the request, as RFC 6749 requires, and keeps the query of the redirect URI. Both were lost
- Uploaded images, of the domain and of OAuth2 applications, are served with a sandbox content security policy
- An indexed attribute added by a new version gets its index at the first start, without a manual reindex

### Fixed

- Web interface: signing in with a password and a security key works. After the key confirmed, the page failed with HTTP
  415
- Signing in with a passkey or security key that counts its uses no longer ends other sessions of the account that
  started with its password, and a sign-in with password and security key no longer ends its own session. Changing a
  credential still ends the sessions that started with it
- Web interface: the page that sets up an authenticator app was kept, with its secret, in the storage of the browser
  (htmx history), where it stayed after signing out. These pages are no longer stored
- Web interface: browsers are told not to store pages that show secrets or personal data (`Cache-Control: no-store`), as
  for the API
- Web interface: the server refuses changes of credentials, the profile and the Wi-Fi password that do not come from its
  own pages before it makes them. Before, it made the change and refused afterwards
- Web interface: credentials whose name has a quotation mark could not be removed
- Web interface: a credentials page whose time was up did nothing, or showed the apps page inside itself
- Web interface: `/ui/revoke` without a token was an empty page
- Web interface: a group can be deleted (the button did nothing), and deleting a person that the server refuses no
  longer looks as if it worked. The entry manager of a group can save its description. Someone who can change a group
  but not read people can add members without an error
- Web interface: the group links of a person led members of `idm_people_admins` to "not found". Only groups that you may
  open have a link, and the page of any other group or person says that you may lack the right to see it
- Web interface: the OAuth2 page no longer has links and buttons that lead nowhere
- Web interface: "Admin" stays in the navigation while you change your credentials
- The experimental guide (`KUBIDM_GUIDED_UI`) no longer freezes the page when part of it changes, and explains the steps
  for a passkey, a password and an authenticator app. Those texts were hidden again as soon as they appeared
- The credential reset page no longer asks for a script that does not exist (`cred_update.js`)
- IPv4 clients of a dual-stack listener are seen with their IPv4 address, not `::ffff:a.b.c.d`: the source networks of a
  sign-in policy now match them, and audit events show the same address for HTTPS and LDAP
- Backups: a gzip backup that expands without bound is refused (over 256 MiB and over 200 times its compressed size)
- Backups: errors and logs show only the scheme, host and port of the key endpoint, never the rest of its URL. The
  warning about a plain `http://` S3 endpoint no longer depends on static credentials
- `kubidmd database recover`: a base backup that the configured key does not open is reported as an encryption error
  with the name of the backup and of its key, not as a database error (`FsError`)
- `kubidmd database verify` reports an entry that can not be loaded with its UUID, name and attribute (`EntryCorrupt`)
  instead of `Unknown`
- Outbound SCIM: responses over 64 MiB are refused, and the operations of a run over one target stop after 10 minutes so
  that the other targets are served. The next run goes on where it stopped
- Audit: a full queue is logged once a minute with the number of dropped events, not once per event; at most 8 MiB of an
  Elasticsearch bulk response is read
- The trace logs of attribute values redact OAuth2 client secrets and SCIM bearer tokens
- Replication: when two replicas created the same system entry, the conflict entry kept for it could be missing on the
  other replicas if the server that recorded it restarted before they replicated
- Replication: a node no longer stays in `refresh_required` when a peer that asked for a refresh turns out to be in
  another domain

## [v1.13.0-rc.1] - 2026-12-20

First Kubidm release candidate, a pre-release: the `1.13` and `latest` image tags are not moved; pin
`ghcr.io/pando85/kubidmd:1.13.0-rc.1` (and `kubidm-tools`, `radius`). Stable 1.13.0 follows once the rc has soaked and
upstream Kanidm finalises its 1.13 storage series.

**Migrating from Kanidm 1.12:** change only the container images and keep the `/data` volume, `kanidm.db`,
`/data/server.toml`, `KANIDM_*` variables, the `kanidmd` command and the healthcheck. Back up first: the migration is
one-way. See [Migrating from Kanidm](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html).

**Behaviour changes operators must know:**

- `kubidmd configtest` and the offline database commands (`database restore`, `restore-s3`, `recover`, `vacuum`,
  `reindex`, `verify`, `domain rename`, `db-scan`) refuse to run, exit 1, while a server holds the database lock
  (`kanidm.klock`): stop the server first. Backups, `pitr-list`, `recover --dry-run` and the admin socket commands still
  run next to it
- The `kubidm` CLI exits 1 when a command fails or a `get` finds nothing, and `kubidmd scripting healthcheck` (the image
  `HEALTHCHECK`) requires a 2xx answer: scripts that relied on exit 0 see failures they used to miss
- With backup encryption enabled, restoring plain (unencrypted) base backups or WAL segments needs `--allow-unencrypted`
- Approval policy approvers and backup approvers must be high privilege (members of `idm_high_privilege`); policies
  whose approvers are not accept no new requests until they are
- Release candidates are development builds, like `devel` images: the database carries the development taint and each
  start re-runs the 1.13 domain migration, so stable 1.13.0 still applies upstream's final 1.13 migrations. Replication
  needs every node on the same kind of build: upgrade all nodes together

### Added

- Drop-in migration from Kanidm 1.12: change the container image and keep the `/data` volume, `kanidm.db`,
  `server.toml`, `KANIDM_*` environment variables, `kanidmd` command and healthcheck, ports and user
- Compatibility for upstream clients: `kanidm` CLI, sync tools, RADIUS, `pykanidm` (`import kanidm` shim), legacy HTTP
  headers, the SCIM sync URN and the `/etc/kanidm` and `~/.config/kanidm` client configuration paths
- Unix integration compatibility: `/etc/kanidm/unixd` `[kanidm]` section, `passwd: kanidm`, `pam_kanidm.so`,
  `kanidm_ssh_authorizedkeys`, `kanidm-unixd` unit aliases and the existing offline cache
- Required CI checks `compatibility-required` (upstream-generated database matrix) and `kanidm-image-swap-required`
  (container image swap end to end)
- Migration guide `book/src/migrating-from-kanidm.md`
- `linux/arm64` container images: `kubidmd`, `kubidm`, `kubidm-tools` and `radius` are published for `linux/amd64` and
  `linux/arm64` under the same tags, built and smoke tested on native runners of each architecture, so arm64 Kanidm
  deployments can swap images too
- Helm chart `charts/kubidm` and the `helm-lint` CI job
- Helm chart: `config.onlineBackup.s3` (S3 backups, credentials from a Secret) and `config.onlineBackup.metrics`
  (`/metrics` with a bearer token from a Secret); `helm-unittest` suites, `kubidmd configtest` of every rendered
  `server.toml` in `helm-lint`, and a `helm-kind` CI job that installs the chart on kind and migrates a Kanidm 1.12 PVC
- Backups: S3-compatible storage, cross-region replication, encryption with customer-managed keys, point-in-time
  recovery from a WAL archive, backup verification and metrics
- Temporary (time-bounded) group membership
- Delegated administration with scope-based permissions
- Approval workflows and an opt-in approval gate for high-privilege membership
- Outbound SCIM 2.0 provisioning targets: the `scim_provisioning_target` class, the `idm_scim_provisioning_admins`
  group, `/v1/scim_target` and `kubidm system scim-target` (Kubidm extension level 3)
- Outbound SCIM 2.0 provisioning engine: pushes people and groups (nested groups as group members) to the enabled
  targets from the node with `scim_provisioning_node` (`KUBIDM_SCIM_PROVISIONING_NODE`), following writes, dynamic
  groups, temporary memberships and account validity, with periodic full reconciles, retries with backoff, status on the
  target, `kubidm_scim_target_*` metrics and `scim.provisioning_completed` audit events
- SCIM to OpenFGA adapter `kubidm-scim-openfga` (`tools/scim_openfga`): turns outbound SCIM pushes into OpenFGA group
  membership tuples, with an idempotent full sync, a sample model and a Dockerfile. It only writes and deletes the
  `member` tuples on `group:` objects: deactivating or deleting a user, deleting a group and a full sync keep the tuples
  written by applications
- OAuth2 / OpenID Connect federation with upstream identity providers
- Policy Decision Point API (`/v1/authorize`): ACP-level decisions for the caller about directory operations
- Kubernetes probes (`/healthz`, replication-aware `/readyz`), node drain, replication fences and a maintenance control
  plane
- Access control profiles enforce `acp_reauth_max_age`: a profile only applies to a privileged session that
  authenticated at most that many seconds ago. It was rejected when the profile was loaded
- Access control admins can manage the step-up (`acp_require_reauth`, `acp_reauth_max_age`) and time restriction
  attributes of access control profiles (Kubidm extension level 2), and set them on the built-in profiles except
  `idm_acp_acp_manage`
- Structured audit events (`[audit]` in `server.toml`): authentication, session and credential events as versioned JSON,
  sent to the server log, a rotating JSON lines file or stdout, OpenTelemetry logs and an HTTP webhook (NDJSON, Splunk
  HEC, Loki, Elasticsearch bulk), with `kubidm_audit_events_{emitted,dropped,failed}_total` metrics
- Audit events for account enable, disable and validity changes, entry create, modify and delete, group membership,
  OAuth2 tokens and consent, LDAP binds, RADIUS, access control denials, approvals, delegation, time-bounded grants,
  admin socket recovery and maintenance, backups and restores
- Per-OAuth2-client sign-in policies (`kubidm system oauth2 sign-in-policy`): required credential strength, maximum
  authentication age, source networks and UTC time windows, per group, with report-only mode and per-decision logging.
  RFC 9470 `acr_values` (`urn:kubidm:acr:*`) are honoured at authorise. Kubidm extension level 4 installs the
  `idm_acp_sign_in_policy_manage` access control profile for `idm_oauth2_admins`. See
  `book/src/integrations/oauth2/sign_in_policies.md`
- Rule-based (dynamic) groups managed by administrators (`kubidm group create-dynamic`, `kubidm group set-rule`), on the
  upstream `dyngroup` class: members of `idm_dyngroup_admins` set the rule. Rules can't use secret attributes, and a
  dynamic group can't be nested into a built-in group. Kubidm extension level 5 installs `idm_dyngroup_admins` and
  `idm_acp_dyngroup_manage`. See `book/src/accounts/groups.md`
- Approvers can list and read the approval requests they are an approver of (`kubidm approval request list` and `get`,
  `GET /v1/approval/request`), including backup approvers once the request has escalated, with the member they decide
  on. They see no other request. Other persons now get an empty list instead of HTTP 403. See
  `book/src/access_control/approvals.md`

### Changed

- The `AuthenticationDenied` audit warning is replaced by the structured `auth.failed` event, written to the server log
  by default under the `kubidm::audit` target
- Preserve upstream Kanidm UUIDs, syntax IDs, domain and patch levels and serialised storage formats; fork identifiers
  are allocated from a project registry
- Book, README and release images point to `pando85/kubidm`, `https://pando85.github.io/kubidm/` and
  `ghcr.io/pando85/{kubidmd,kubidm-tools,radius}`
- Release notes now cover Kubidm only and refer to upstream for Kanidm history
- `kubidmd database restore`, `restore-s3` and `recover` exit with code 4, not 2, when they restored the database but
  the server records the abandoned history (the WAL archive could not be updated). Code 2 stays clap's usage error, as
  in `kanidmd`, so automation can tell a restored database from a command line that changed nothing
- With backup encryption enabled, `kubidmd database restore`, `restore-s3` and `recover` refuse plain (unencrypted) base
  backups and WAL segments, which the encryption key does not authenticate. Pass `--allow-unencrypted` to restore one
  taken before encryption was enabled
- `kubidmd scripting healthcheck` (the container `HEALTHCHECK`) requires a 2xx answer from `/healthz`; it passed on any
  HTTP status the listener returned
- `kubidmd database recover --dry-run` prints the `Result CID`, and `pitr-list` the recoverable window, in the
  `<nanoseconds>-<server uuid>` form `--target-cid` accepts

### Removed

- The Policy Information Point (PIP) framework: `acp_receiver_pip_condition`, `pip_config` and the external HTTP/LDAP
  attribute sources. A server configuration that still has a `[pip_config]` section now fails to start. Kubidm extension
  level 2 disables every access control profile that still has a PIP condition (it is logged at startup), and removes
  the attribute's grants from all profiles. See `book/src/developers/designs/policy_engine.md`
- Support for databases created by Kubidm pre-releases before the storage namespace reset

### Fixed

- The database lock (upstream bug): the server now holds an exclusive lock on the `.klock` file next to the database
  (`kanidm.klock`) for as long as it runs. It used to release it at once, so offline commands could run against the
  database of a running server. `configtest`, `database restore`, `restore-s3`, `recover` (without `--dry-run`),
  `vacuum`, `reindex`, `verify`, `domain rename` and the `db-scan` commands take the same lock and refuse to run, exit
  1, while a server holds it: stop the server before `configtest`. The lock file is no longer removed at exit, so a
  command can not unlink a lock another process holds
- The `kubidm` CLI exits 1 when a command fails, including a `get` that finds nothing (upstream bug: most failures
  exited 0). Any error the command logs fails it, also with `RUST_LOG=off`
- `kubidmd recover-account` logs the server's refusal at error level, and `refresh-replication-consumer` without its
  confirmation flag exits 1 instead of 0
- HTTPS client address behind a reverse proxy: `X-Forwarded-For` from a trusted proxy is now read from the right,
  skipping the configured proxies, so addresses the client prepends are ignored. Sign-in policy `source-cidr` relies on
  this address. List every proxy of a chain in `x-forward-for`
- Helm chart: top-level keys in `config.extra` were rendered inside the `[online_backup]` table, where the server
  ignored them; `config.extra` now comes before `[online_backup]`
- Regenerated Cargo.lock to resolve transient CI artifact update failures
- Replication: an automatic refresh is only taken from the supplier configured with `automatic_refresh` that required
  it. A fresh replica could be refreshed from another fresh replica, in another domain, and the domain mismatch guard
  then kept it from ever converging with the configured supplier
- `kubidmd database recover`: a target after a backup encryption key rotation that needs both keys (the base backup
  sealed with the previous key, segments with the new one) is refused before anything changes, naming both keys and the
  targets each can recover, instead of failing with an opaque `FsError`; a dry run with local base backups reports it
  too
- Online backup: a backup that fails because an entry in the database can not be loaded reports
  `DB0005BackupEntrySemanticInvalid` with the entry id instead of `InvalidState`
- `kubidmd database recover`: a malformed `--target-cid` is refused as a usage error (exit code 2) before anything runs
- Temporary group membership: an expired grant stops applying within about a second. It kept working until the next
  purge, up to 10 minutes later
- `acp_scope_filter` is documented as reserved: it has no effect and can not be set
- Approvals: `GET /v1/approval/request?state=` filters by state again (it listed every request), and an unknown state is
  refused with 400
- `kubidm system approval`: failures exit non-zero; `policy create` refuses an invalid approver, backup approver or
  operation type instead of dropping it (which changed the quorum); `request list --state` refuses an unknown state
  instead of listing every request; listing and reading no longer need a privileged session
- OAuth2 federation: a login in progress is denied when, while the user is at the IdP, the federation is deleted, or the
  account expires, is deleted or is relinked to another subject. The login used to complete with the state captured when
  it began
- OAuth2 federation: the schema descriptions of the reserved attributes (`oauth2_userinfo_endpoint`,
  `oauth2_email_domain`, `oauth2_display_name`, `oauth2_federation_id`, `oauth2_link_local_account`,
  `oauth2_auto_discovery`, `oauth2_idp_initiated_enabled`) no longer describe them as working features
- `kubidm person credential status` (and the service account equivalent) lists passkeys and attested passkeys, and says
  `no credentials` when there are none. It printed only passwords, so a passkey only account looked empty
- Approval workflows: approvers and backup approvers must be high privilege (members of `idm_high_privilege`), and a
  decision is refused from an approver who is not. A lower admin could otherwise take over an approver account or
  approver group and approve on its behalf. Existing policies with approvers that are not high privilege accept no new
  requests until their approvers are made high privilege or replaced

## [v1.10.0-alpha.3] - 2026-04-02

### Added

- Kubidm-compatible CI/maintainability setup with Renovate, git-cliff, DCO, and pre-commit hooks
- AGENTS.md for AI agent guidance
- GitHub Copilot instructions
- Auto-tag workflow from CHANGELOG version

### Changed

- Migrated from Dependabot to Renovate for dependency automation
- Updated PR template with AI disclosure checkbox
