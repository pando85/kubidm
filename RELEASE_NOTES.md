# Kubidm Release Notes

![Kubidm](artwork/brand/horizontal.svg)

Kubidm is an independent fork of [Kanidm](https://github.com/kanidm/kanidm). These notes cover Kubidm releases only.
Changes inherited from upstream are listed in the
[Kanidm release notes](https://github.com/kanidm/kanidm/blob/master/RELEASE_NOTES.md); every Kubidm release includes the
upstream changes of the matching upstream series.

## Getting Started

To get started, see the [kubidm book]. If you run Kanidm today, read [Migrating from Kanidm][migration guide].

## Versioning

Kubidm `MAJOR.MINOR` follows the upstream Kanidm series whose storage format it is compatible with: Kubidm 1.13 opens
Kanidm 1.12 and 1.13 databases. `PATCH` is Kubidm's own and does not correspond to upstream patch releases.

Container images are published to GHCR as `ghcr.io/pando85/kubidmd` (server), `ghcr.io/pando85/kubidm-tools` and
`ghcr.io/pando85/radius`, tagged `X.Y.Z`, `X.Y` and `latest` for releases and `devel` for the `master` branch.
Pre-releases (`X.Y.Z-rc.N`) are tagged only with their full version: they do not move `X.Y` or `latest`, and their
GitHub releases are marked as pre-releases.

## Feedback

We value your feedback! First, please see our [code of conduct]. If you have questions please join our
[gitter community channel] or open a [GitHub discussion]. Bugs and feature requests go to the [issue tracker].

## 2027-01-02 - Kubidm 1.13.0-rc.7

This is the seventh Kubidm release candidate: **fixes for local accounts on Unix hosts and for replication, Arch Linux
packages for the Unix integration, and a password length and strength that you can configure**. It is a pre-release, not
a stable version: try it on a copy of your data first. Pin `ghcr.io/pando85/kubidmd:1.13.0-rc.7` (and `kubidm-tools`,
`radius`); the `1.13` and `latest` tags are published with stable 1.13.0. The [changelog] has the full list of changes.
If you run Kanidm today, read [Migrating from Kanidm][migration guide] instead of the upgrade steps below. If you come
from an older release candidate, read its steps as well.

### 1.13.0-rc.7 Before You Upgrade

**Hosts with the Unix integration (`kubidm-unixd`)**

- **First, check your local accounts.** After the update, an expired local account is refused, also `root` and accounts
  that only sign in with an SSH key. So is an account whose password expired and was not changed within its inactivity
  period. Run this for each local account that you need:

  ```bash
  sudo chage -l <account>
  ```

  - If "Account expires" is today or in the past, remove the date: `sudo chage -E -1 <account>`.
  - If "Password inactive" is today or in the past, switch the password age off: `sudo chage -M -1 <account>`. Use this
    for an account with a locked password, such as one with only SSH keys. `chage -I -1` is not enough there.

- **Then update the Unix packages on every host**, and restart both services:
  `sudo systemctl restart kubidm-unixd kubidm-unixd-tasks`. An upgrade of the server does not fix the hosts.

**Servers**

- **Back up first.** The Kubidm extension level stays at 8.
- **Upgrade every server in the same window.** Replication between different pre-releases is not supported, and a server
  that is not upgraded does not have the fixes.
- **Check the minimum password lengths that you set.** A value below the defaults was ignored until now, and counts
  after the upgrade. New passwords can then be shorter than before. This lists the groups that set one:

  ```bash
  kubidm group list -D idm_admin -o json | jq -r '
      .[] | select(.auth_password_minimum_length)
      | "\(.spn[0]): \(.auth_password_minimum_length[0])"'
  ```

  - To remove a value: `kubidm group account-policy reset-password-minimum-length <group name>`.
  - UNIX passwords of accounts that need a second factor now need 10 characters by default, no longer 15.
  - Whoever may add members to a group with a low value can now also lower a person's minimum. A value on
    `idm_all_persons` prevents that, see [a lower limit for all people].
  - Tools that write a value outside 8 to 128, such as Kaniop, now get an error (HTTP 400). Writing the value that a
    group already has is still accepted.
- **More people can end sessions.** Members of `idm_people_admins`, `idm_service_desk` and `idm_people_on_boarding` can
  see and end the sessions of the people whose credentials they may reset. Sessions of members of `idm_high_privilege`
  are excluded. Ending the session of another account now needs a privileged session, also for automation: a read-only
  API token is refused.
- **Update your monitoring.** Add the alerts `KubidmAllSuppliersRefuse` and `KubidmSupplierRejected`, see
  [every supplier refuses] and [a node refuses a supplier]. `/readyz` no longer answers 503 for a supplier that is
  refused because one of the two servers missed changes.
- **A server that was off for more than 7 days:** keep it out of the load balancer until it is repaired, and don't run
  `kubidmd configtest` on it. See [a server does not repair itself].
- **Release candidates add the default members of built-in groups at every start.** If you removed one on purpose,
  [remove default members again] after the upgrade and after each restart.

**To go back**, stop every server and restore the backup with 1.13.0-rc.6. With more than one server, see
[how to roll back]. If you set `password_minimum_strength`, remove the line from `server.toml` first: older versions
don't start with it.

### 1.13.0-rc.7 Security Fixes

These affect 1.13.0-rc.1 to 1.13.0-rc.6.

- **Unix hosts accepted expired local accounts** in the account phase of PAM, for example for a sign-in with an SSH key.
- **Unix hosts could still accept an old local password** for some seconds after it was changed or locked, and longer
  while `kubidm-unixd-tasks` did not run.
- **A server that was cut off for 7 days but kept running could bring deleted accounts back.** The other servers now
  refuse its changes. It still has to be refreshed.
- **The Unlock button could lead to another site** after you confirmed that it is you, with a prepared link. That site
  got no credentials and no session.

### 1.13.0-rc.7 Release Highlights

- **Arch Linux** has the daemon and the PAM and NSS modules in the AUR, as `kubidm-unixd-clients` (from source) and
  `kubidm-unixd-clients-bin` (release binaries). They are published after the release. They change no PAM file and no
  `nsswitch.conf`, and start nothing: you do that. See [Arch Linux for the Unix integration].
- **Password length and strength** can be configured. The [minimum password length] can be from 8 to 128. The
  `password_minimum_strength` of new passwords can be 2, 3 or 4, and stays 4 by default, see [password quality]. Use 3
  or 4 if the server can be reached from the internet.
- **Administrators can end the sessions of another person** with the command line tool or the API, see
  [ending the sessions of a person].
- **Admin > SCIM targets** shows whether each target works, and can try it and switch it on and off. See
  [SCIM targets in the web interface].
- **Unlock offer:** if an access rule shows something only after you confirmed that it is you, the admin pages now offer
  to unlock.
- **Replication:** a pull no longer rebuilds all indexes. A server that every supplier refuses says so loudly. A server
  that was off for more than 7 days refreshes itself, if a supplier has `automatic_refresh` and that is safe. A purge no
  longer fails after two servers deleted the same entry.
- **Unix hosts:** the PAM module no longer writes its messages into the output of programs such as `sudo`.

### 1.13.0-rc.7 Known Limitations

- Replication: in a rare case with more than two servers, a deleted entry can still come back from a server that was cut
  off. Refresh every server that was cut off for more than 7 days, also if no other server refuses it.
- The web interface can't end the sessions of another person yet. To create a SCIM target, or to change its address,
  token or groups, use the command line tool.
- The other limitations are the same as in 1.13.0-rc.5, see below, except for delegations, the SCIM targets and the
  repair of a server that was off.

## 2026-12-31 - Kubidm 1.13.0-rc.6

This is the sixth Kubidm release candidate: **delegations in the web interface, and Arch Linux packages for the command
line tool**. It is a pre-release, not a stable version: try it on a copy of your data first. Pin
`ghcr.io/pando85/kubidmd:1.13.0-rc.6` (and `kubidm-tools`, `radius`); the `1.13` and `latest` tags are published with
stable 1.13.0. The [changelog] has the full list of changes. If you run Kanidm today, read
[Migrating from Kanidm][migration guide] instead of the upgrade steps below. If you come from an older release
candidate, read its steps as well.

### 1.13.0-rc.6 Release Highlights

- **Admin > Delegations** shows which groups have rights over the members of others, in plain words. You can add and end
  delegations there. Only members of `idm_access_control_admins` see it. A scope filter is still set with the command
  line tool. See [delegations in the web interface].
- **Arch Linux** users find the command line tool in the AUR: `kubidm-clients` builds it from source, and
  `kubidm-clients-bin` installs the release binary. They are published after the release. See [Arch Linux packages].
- **The release archive of the command line tool** now has shell completions and a sample configuration.
- **Debian and Ubuntu**: the book now says how to install our packages. See [Debian and Ubuntu packages].
- **Fix**: if a group can't be deleted because a delegation or an access profile needs it, the page says so.

### 1.13.0-rc.6 Before You Upgrade

- **Back up first.** The Kubidm extension level stays at 8. There is nothing else to check or change.
- **To go back**, stop the server and restore the backup with 1.13.0-rc.5. See [how to roll back].

### 1.13.0-rc.6 Known Limitations

- Delegations can now be managed in the web interface. SCIM targets and changes to an OAuth2 client still need the
  command line tool or the API.
- The other limitations are the same as in 1.13.0-rc.5, see below.

## 2026-12-26 - Kubidm 1.13.0-rc.5

This is the fifth Kubidm release candidate: **security fixes for group memberships, dynamic groups, sessions and Unix
clients**, more administration in the web interface, and a page that shows the state of a server. It is a pre-release,
not a stable version: try it on a copy of your data first. Pin `ghcr.io/pando85/kubidmd:1.13.0-rc.5` (and
`kubidm-tools`, `radius`); the `1.13` and `latest` tags are published with stable 1.13.0. The [changelog] has the full
list of changes. If you run Kanidm today, read [Migrating from Kanidm][migration guide] instead of the upgrade steps
below. If you come from an older release candidate, read its steps as well.

### 1.13.0-rc.5 Security Fixes

These affect 1.13.0-rc.1 to 1.13.0-rc.4.

- **People could keep access after it was taken away.** With more than one server, this happened when a nested group was
  also changed, or after a name conflict. With groups that are members of each other, it also happened on a single
  server.
- **Some dynamic groups could give privileges to whoever came to match their rule.** This is about dynamic groups in
  built-in groups, and rules that depend on their own group. They now have no members until you correct them.
- **Searches with a "not" could give wrong results**, so a dynamic group with such a rule could have the wrong members.
  Access rules are not affected.
- **Changes to `idm_high_privilege` could be undone** while several servers were upgraded from Kanidm. A group that you
  added there then lost its protection.
- **A group could be deleted on all servers** when two servers changed it before they replicated, for example a first
  temporary member on one and POSIX attributes on the other. Now both changes stay. A privileged group could also lose
  its place in `idm_high_privilege` in such a case, and now keeps it.
- **Sessions could outlive their credential.** A session now ends on every server when its credential is removed or
  replaced. An OAuth2 session also ends with the TLS client certificate or the API token that it was started with. A
  reset of a client's basic secret ends the sessions that the client started for itself.
- **On Unix hosts, a Kubidm account could share the UID of a local account**, and with it the files and rights. Such an
  account is now refused. The same goes for GIDs, and for names if the host shows short names.

### 1.13.0-rc.5 Release Highlights

- **[Admin > This server][state of a server]** shows `domain_admins` what is wrong with a server and what to do about
  it.
- **Admin > OAuth2** has a page for each client, and can add and delete clients. **Admin > Groups** can make dynamic
  groups and change their rules.
- **"Admin" appears for everyone who can manage something**, with the pages that are of use to them. The group
  `idm_ui_enable_experimental_features` no longer has an effect on this.
- **`kubidm system access-rule`** shows access rules in words, and changes their conditions.
- **Groups that protect others**, such as `idm_high_privilege`, are restored by the server if they were deleted.
- **Unix clients** sign people in more reliably while the server can't be reached, and forget a cached password that the
  server refuses.
- **Fixes**: replication goes on after two groups got the same name, applications with a strict check accept `RS256`
  keys, and searches with "greater than" find entries.

### 1.13.0-rc.5 Before You Upgrade

**Everyone**

- **Back up first.** The Kubidm extension level stays at 8.
- **Make sure that you can sign in as `idm_admin`.** You need it if a dynamic group loses its members.
- **After the upgrade, look for old memberships that are wrong.** The upgrade from a release candidate does not correct
  them. Stop each server once and run `kubidmd database verify`. If it reports `MemberOfInvalid`, follow
  [access stays on one node].
- **To go back**, stop the server and restore the backup with 1.13.0-rc.4. It can restore over the database, so you
  don't have to move a file. To go back to 1.13.0-rc.3 or older, move the database file aside first. See
  [how to roll back].

**If you created dynamic groups**

- **A dynamic group has no members after the upgrade if it is in a built-in group, directly or through other groups, or
  if its rule depends on its own membership.** The people in it lose the access that it gave them. The same goes for a
  rule that excludes the members of such a group. Before the upgrade, find these groups with the command in
  [dynamic groups without members], and give people who need the access a membership of their own.
- **If the rule has a "not", or if the group matches the rule of another dynamic group**, people can gain or lose
  access. Check these groups before the upgrade.
- After the upgrade, look for these lines in the log of each server. The first one comes with the command to correct the
  group, and the members are back at once:
  - `A dynamic group has no members until this is corrected`
  - `Corrected the members of a dynamic group that did not follow its rule`

**If you use migration files**

- **A file that names an existing entry that files can't change now fails as a whole.** Examples are built-in groups
  such as `idm_admins`, and the domain name. Take these entries out of new and edited files, and out of all files before
  you set up a new server. Files that were already applied and have not changed are not affected. See
  [entry management].
- A change to a group that allows temporary memberships was skipped before. Such a file is not applied again by itself:
  change it, for example with a comment.

**If you use OAuth2 token exchange**

- **A refresh token from an exchange before the upgrade is refused once with `invalid_grant`.** The service has to
  exchange its API token again. Until every server is upgraded, this can happen more than once.

**If you use LDAP, SCIM or API searches with a "not"**

- **A search that has only a "not", or a "not" in an "or" with nothing else that limits it, is now refused.** Check the
  filters of your applications, and add what they search for, for example `(&(class=person)(!(name=alice)))`.
- A search with a "not" around a part of a name can reach the limit for tested entries on a large server. Raise it for
  some people with `kubidm group account-policy limit-search-max-filter-test`.

**If you use approvals**

- **Cancel open requests that list temporary members, and file new ones.** They can't be executed while these members
  are temporary.
- While a request to add a group to a high privilege group is open, nobody new can be added to that group. The answer is
  `AP0005GroupMembersHeld`. See [held groups].
- If you run more than one server, each one now reports members of high privilege groups that it knows no approval for.
  It does not remove them: check each report. Look for the audit action `member_unapproved`.

**If you use Kubidm's Unix client on your hosts**

- **Look for UIDs and GIDs that Kubidm and the host both use, before you upgrade the host.** UIDs and GIDs that Kubidm
  chose by itself are not affected. These commands only find what was already looked up on that host, so also compare
  `/etc/passwd` and `/etc/group` with what you set in Kubidm:

  ```bash
  getent passwd | awk -F: '!name[$1]++ && uid[$3]++'
  getent group  | awk -F: '!name[$1]++ && gid[$3]++'
  ```

- **If `uid_attr_map` or `gid_attr_map` is `name`, also look for the same names on both sides**, with the commands in
  [names of local accounts]. We recommend `spn`.
- **If you share a UID, GID or name on purpose, allow it before the upgrade**, or people can't sign in or lose rights.
  List accounts under `[[kubidm.allow_shared_uid]]` and groups under `[[kubidm.map_group]]` in `/etc/kubidm/unixd`. The
  first one needs `version = '2'`: without it, `kubidm-unixd` does not start. See [UIDs of local accounts].
- **If you sign in to a local account with an SSH key that is only in Kubidm**, put the key in `~/.ssh/authorized_keys`
  of that account before the upgrade, or you can be locked out.
- If you copied the example for `sshd` from the packages, change `%u` to `%U` in `AuthorizedKeysCommand`.
- Upgrade the servers and the hosts. Only then does a host know when a server did not check a password.

**If you monitor your servers**

- `/readyz` and `/metrics` now show `degraded` when a partner refuses to send its changes. **An alert can fire after the
  upgrade for a problem that was there before.** See [a node was away for more than 7 days].

**If you run more than one server**

- **Upgrade every server in the same window.** One that is not upgraded can still keep access that was taken away,
  accept a session that has ended, or give the members of a dynamic group access. Until all are upgraded, don't enable
  POSIX, temporary members or account policies for a group.
- **Look for `An entry is in the recycle bin of this server` in the log of the first start.** A group that was deleted
  by mistake can then still be saved. See [changes that don't fit together].
- **Once all servers are upgraded, check that your own privileged groups are in `idm_high_privilege`.** A server that is
  not upgraded yet can take groups out.
- **Check your API tokens once all servers are upgraded.** A token that was destroyed can be back, and the upgrade does
  not remove it. List the service accounts with `kubidm service-account list`, the tokens of each with
  `kubidm service-account api-token status`, and destroy those that should be gone with
  `kubidm service-account api-token destroy`. If you destroyed or replaced the token of a sync account, do it again and
  give the new one to the sync tool.
- **Change the API tokens of one account on one server at a time**, or a new token can be removed. See
  [tokens with more than one server].
- **If you upgraded several servers from Kanidm, compare the members of `idm_high_privilege` on all of them** once all
  are upgraded. What was undone is not repaired. If a group of yours is missing on all servers, add it again. If the
  servers differ, follow step 7 of [replicated deployments].

### 1.13.0-rc.5 Known Limitations

- Like every release candidate, it is a development build: it marks the database with the development taint and runs the
  1.13 domain migration at every start. Stable 1.13.0 waits for upstream Kanidm to finalise its 1.13 storage series.
- Static members that a revive before 1.13.0-rc.4 left in a dynamic group are not removed: remove them by hand.
- `kubidmd database verify` does not find wrong members of dynamic groups, and does not check who is directly in a group
  that has temporary members.
- Replication:
  - If you removed a member that Kubidm ships from a built-in group, each start of a pre-release adds it again.
  - When a partner refuses to send its changes, `automatic_refresh` does not repair it. `/readyz` shows `degraded` and
    stays 200. The runbook says which server to refresh.
  - For up to 10 minutes after a server comes back from almost exactly 7 days, a healthy one that pulls from it can be
    told to refresh. Refresh the server that was away first, or turn `automatic_refresh` off on the others.
- Unix clients: a password that was changed can still be used offline on a host where nobody has tried it with the
  server since then.
- `acr` and `amr` are only on ID tokens, not on access tokens or in userinfo.
- The web interface is in English only. It has no buttons to sign in through another identity provider. Delegations and
  SCIM targets are managed with the command line tool or the API, and so are changes to an OAuth2 client. Access
  requests are created, cancelled and executed with the command line tool.
- The limitations of sign-in policies, reset links and the crab are the same as in 1.13.0-rc.3, see below.

What no test covers:

- Going back to Kanidm after a migration.
- The commands of the way back to 1.13.0-rc.4 with containers, packages or Kubernetes: the upgrade test moves the
  database aside instead of restoring over it.
- A restore over a database that can't be loaded, with a full disk or on a file system without hard links.

The tests that upgrade one and two servers from the previous release candidate exist, but CI does not run them on its
own before stable 1.13.0.

## 2026-12-25 - Kubidm 1.13.0-rc.4

This is the fourth Kubidm release candidate: **security fixes for dynamic groups, replication and outbound SCIM**, a
page that shows people their own access, and a simpler way back after an upgrade. It is a pre-release, not a stable
version: try it on a copy of your data first. Pin `ghcr.io/pando85/kubidmd:1.13.0-rc.4` (and `kubidm-tools`, `radius`);
the `1.13` and `latest` tags are published with stable 1.13.0. The [changelog] has the full list of changes. If you run
Kanidm today, read [Migrating from Kanidm][migration guide] instead of the upgrade steps below. If you come from an
older release candidate, read its steps as well.

### 1.13.0-rc.4 Security Fixes

- **Access through some dynamic groups outlived the membership** in 1.13.0-rc.1 to 1.13.0-rc.3. If the rule of a dynamic
  group names another group, people who left that group stayed in the dynamic group. This was also so when a temporary
  membership or just-in-time access ended. The upgrade corrects these groups. See [Dynamic groups].
- **A server that was away for more than 7 days** could keep deleted accounts and revoked sessions, and bring them back
  on other servers. Now it has to be refreshed first. This only matters if you run more than one server.
- **People removed from a built-in group could get their access back** in 1.13.0-rc.1 to 1.13.0-rc.3. If a member was
  removed from a group such as `idm_admins` on one server while another one was down, the start of the other server
  could add them again everywhere. In 1.13.0-rc.2 and 1.13.0-rc.3, a built-in group that got a limit for temporary
  access (`enable-temporary --max`) in that way could disappear from all servers. The upgrade stops both, but does not
  repair what was undone. This only matters if you run more than one server.
- **The bearer token of an outbound SCIM target** could be stored and logged in 1.13.0-rc.1 to 1.13.0-rc.3, if the
  target repeated it in an error. Now it is kept out. Errors that are already written are not changed.

### 1.13.0-rc.4 Release Highlights

- **[My access]**: people see which groups they are in, when a membership ends and which of their requests wait.
- **Denied sign-ins** say why in general words, and offer "Sign in with a passkey" if that is what is needed.
- **ID tokens** say how the person signed in, with the `acr` and `amr` claims.
- **External sign-in providers** are managed with `kubidm system federation`, and people are linked to them with
  `kubidm person federation`.
- **A restore can replace a database that the running version can't load.** This makes it easier to go back to this
  version from a later one.
- **Fixes**: an upgrade no longer fails if a built-in entry was deleted, and an entry that is created again with the
  UUID of a deleted one no longer damages other servers.

### 1.13.0-rc.4 Before You Upgrade

**Everyone**

- **Back up first.** The Kubidm extension level stays at 8.
- **Reindex once after the upgrade.** Every server that ran a 1.13.0 release candidate can have old names of deleted
  entries in its index. Stop the server, run `kubidmd database reindex` with the new version, and start it again. This
  is not needed if you come from Kanidm 1.12.
- **To go back**, move the database file aside and restore the backup into a new one with 1.13.0-rc.3, see
  [how to roll back]. That version can't replace a database that it can't load.

**If you use dynamic groups with a rule on `memberof` or `directmemberof`**

- **The first start takes access away from people who no longer match the rule, and gives it to people who match and
  were missing.** Look at these groups before the upgrade. The log then has
  `Corrected the members of a dynamic group that did not follow its rule` for each group that changed.
- A rule that names a group that does not exist now matches nobody. If a group was renamed after a rule named it, set
  that rule again before the upgrade.
- A group can't be renamed while a rule names it, nor deleted while a rule refers to it. New rules can only name groups
  that exist. This also applies to tools that manage groups, such as Kaniop.

**If you use outbound SCIM**

- If a target may have repeated its bearer token in an error, issue a new token on the target, revoke the old one, and
  set the new one with `kubidm system scim-target set-bearer-token`. The old one can be in the last error of the target,
  in server logs, audit logs and backups. See [a token in an old error].

**If you run more than one server**

- **Before the upgrade, check that online backups succeed on every server.** If they fail with
  `DB0005BackupEntrySemanticInvalid`, do not restart that server: see [entries that are not complete].
- **Upgrade every server.** All the replication fixes need this: one that is not upgraded can still accept a server that
  was away for too long, or store a part of an entry.
- **Upgrade a server before you refresh it.**
- **Servers that already differ need a refresh by hand.** The upgrade does not repair them. If a server was ever away
  for more than 7 days, or could not pull from another one for that long, and was not refreshed after that, follow
  [a node was away for more than 7 days]. It also says which server to refresh.
- **Check who is in the privileged built-in groups once all servers are upgraded.** Someone you removed can be back.
  Follow [a removed member is back], and also look at the groups that its list does not name, such as
  `idm_service_desk`. If you set a limit for temporary access on a built-in group in 1.13.0-rc.2 or 1.13.0-rc.3, check
  that the group still exists: it can be in the recycle bin, and it can't be revived from there.
- **If you upgrade several servers from Kanidm 1.12**, don't change the members of `idm_high_privilege` during the
  upgrade, and check them once all servers are upgraded. The upgrade adds a member to this group, which undoes a change
  that was made on another server in the meantime, without a message.
- **Alert on two new log lines.** `/readyz` can stay 200 with both. Each means that one of two servers must be refreshed
  by hand, and the runbook says which. For the second one, do it within 7 days:
  - `this server has missed changes of another server for too long`
  - `the supplier sent a change of an entry that this server does not have`

### 1.13.0-rc.4 Known Limitations

- Like every release candidate, it is a development build: it marks the database with the development taint and runs the
  1.13 domain migration at every start. Stable 1.13.0 waits for upstream Kanidm to finalise its 1.13 storage series.
- Static members that an earlier revive left in a dynamic group are not removed: remove them by hand.
- Replication:
  - If you removed a member that Kubidm ships from a built-in group, each start of a pre-release adds it again.
  - A server that was away for more than 7 days can still show `healthy`. The runbook has the log lines to look for.
  - For up to 10 minutes after a server comes back from almost exactly 7 days, a healthy one that pulls from it can be
    told to refresh. Refresh the server that was away first, or turn `automatic_refresh` off on the others.
- `acr` and `amr` are only on ID tokens, not on access tokens or in userinfo.
- The web interface is in English only. It has no buttons to sign in through another identity provider, and OAuth2
  applications, delegations, SCIM targets and the rules of dynamic groups are managed with the command line tool or the
  API. Access requests are created, cancelled and executed with the command line tool.
- The limitations of sign-in policies, reset links and the crab are the same as in 1.13.0-rc.3, see below.

What no test covers:

- Upgrading replicas together with real containers: the upgrade test has one server.
- Going back to Kanidm after a migration.
- The package and Kubernetes commands of the way back to 1.13.0-rc.3: the upgrade test goes back with Docker.
- A restore over a database that can't be loaded, with a full disk or on a file system without hard links.

## 2026-12-24 - Kubidm 1.13.0-rc.3

This is the third Kubidm release candidate: an animated guide for people's own settings, sign-in policies that also
count when tokens are renewed, reset links that end with their issuer's rights, more metrics and fixes. It is a
pre-release, not a stable version: try it on a copy of your data first. Pin `ghcr.io/pando85/kubidmd:1.13.0-rc.3` (and
`kubidm-tools`, `radius`); the `1.13` and `latest` tags are published with stable 1.13.0. The [changelog] has the full
list of changes. If you run Kanidm today, read [Migrating from Kanidm][migration guide] instead of the upgrade steps
below. If you come from 1.13.0-rc.1, read the steps for 1.13.0-rc.2 as well.

### 1.13.0-rc.3 Release Highlights

- **A crab that explains**: on the pages for people's own settings it says in plain words what a thing is and what to do
  next. It is on by default, and each person can turn it off. See [Guided Web UI].
- **[Sign-in policies]** are checked again when an OAuth2 client gets and renews tokens, not only at sign-in.
- **Credential reset links** work only while whoever made them may still reset the account.
- **Metrics** for replication, maintenance and temporary memberships, see [health endpoints and metrics].
- **Fixes**: `kubidmd domain remigrate` repairs built-in access rules, `database backup --compression` works, and the
  lines about changing entries in `trace` logs no longer show secrets.

### 1.13.0-rc.3 Before You Upgrade

**Everyone**

- **Back up, and upgrade all replicas together.** The first start raises the Kubidm extension level from 7 to 8, after
  which 1.13.0-rc.2 refuses the database.
- **To go back**, move the database file aside and restore the backup into a new one with the old version, see
  [how to roll back]. Don't restore over the upgraded file. Once a credential reset link has been made after the
  upgrade, 1.13.0-rc.2 can't read it, and the log only says `` unknown variant `KUBIDM_ISSUED` `` and `SerdeJsonError`.
- **The crab is on by default**, also if you never set anything. `KUBIDM_GUIDED_UI=off` removes it for everybody.
  `KUBIDM_GUIDED_MOTION=static` keeps it still.

**If you send credential reset links**

- A link stops working when whoever made it may no longer reset the account, also when their temporary access ends. Make
  links with a permanent role, or use them before the temporary access ends.
- Links from before the upgrade keep working, except for high privilege accounts: make a new link for those.

**If you use sign-in policies**

- Policies now also apply when clients get and renew tokens. Outside a time window, or with a credential that is too
  weak, a client gets `invalid_grant`, and people may have to sign in again.
- **An application with its own server that is registered as a public client** and has a `source-cidr` policy: replace
  it with a confidential client before the upgrade, or the address of its server is checked.
- With any enforced policy, renewals end when the session or the API token used to sign in expires. Replace the expiring
  API tokens of service accounts that sign in to clients before they expire.

**If you script backups**

- `--compression` and `KUBIDM_BACKUP_COMPRESSION` (or `KANIDM_BACKUP_COMPRESSION`) now take effect. A file named for the
  configured compression is still written with that one. Check the names and settings of your backup jobs.

**If the server log asks to repair the built-in access rules**

- `kubidmd domain remigrate` can do it now. It also puts a changed receiver or target of built-in rules, and the
  attributes they may create or change, back to the shipped values.

### 1.13.0-rc.3 Known Limitations

- Like every release candidate, it is a development build: it marks the database with the development taint and runs the
  1.13 domain migration at every start. Stable 1.13.0 waits for upstream Kanidm to finalise its 1.13 storage series.
- `database restore` can't replace a database that the running version can't load: going back needs the file moved aside
  by hand.
- Reset links made before the upgrade don't record who made them. Unless the account is high privilege, they work until
  they are used or expire.
- Sign-in policies:
  - Access tokens that were already issued stay valid until they expire, at most 15 minutes.
  - They don't cover LDAP and RADIUS, nor tokens of service accounts from the token exchange grant.
  - With a minimum credential strength, a replica that does not have a person's session yet denies the use of a refresh
    token, and accepts the exchange of a code.
- Database health has no metric: it is only in `/readyz`.
- Behind a reset link, only the browser remembers that somebody turned the crab off.
- The web interface is in English only. It has no buttons to sign in through another identity provider, and OAuth2
  applications, delegations, SCIM targets and the rules of dynamic groups are managed with the command line tool or the
  API. Access requests are created, cancelled and executed with the command line tool.

What no test covers:

- Upgrading replicas together with real containers: the upgrade test has one server.
- Going back to Kanidm after a migration.
- The package and Kubernetes commands of the way back to 1.13.0-rc.2: the upgrade test goes back with Docker.
- The crab with a real phone keyboard or a screen reader, and the moving crab in Firefox: its tests run in Chromium and
  WebKit.

## 2026-12-23 - Kubidm 1.13.0-rc.2

This is the second Kubidm release candidate: new web interface, access reviews, just-in-time access, and security fixes.
It is a pre-release, not a stable version: try it on a copy of your data first. Pin
`ghcr.io/pando85/kubidmd:1.13.0-rc.2` (and `kubidm-tools`, `radius`); the `1.13` and `latest` tags are published with
stable 1.13.0. The [changelog] has the full list of changes. If you run Kanidm today, read
[Migrating from Kanidm][migration guide] instead of the upgrade steps below.

If you run more than one server, or use approvals, read the **Security** section of the changelog: revocations could get
lost between replicas, and approvals could come from someone who is not independent. Upgrading every replica stops both.
It does not undo what already happened, so follow the checks described there.

### 1.13.0-rc.2 Release Highlights

- **A new web interface**
  - Sign-in and consent: each step says what is going on, a passkey prompt can be tried again, and the consent page
    shows everything that an application receives.
  - Home: apps grouped by tags, and "Decisions" when something waits for you.
  - Account: new pages for credentials, profile, devices, Wi-Fi, reset links, recovery and sign-up.
  - People and groups: search, end dates of memberships, "Add to a group" and one-time reset links. They still show only
    for members of `idm_ui_enable_experimental_features`.
  - Access requests and access reviews: decide in the browser.
- **[Branding]** from the configuration or the Helm chart: name, logo, icon, colours, sign-in texts and footer links.
- **[Access reviews]**: reviewers decide, once or periodically, who stays in a group.
- **[Just-in-time access]**: temporary membership of a high privilege group through an approved request.
- **Helm chart**: values for backup encryption and for a network policy, both off by default.

### 1.13.0-rc.2 Before You Upgrade

**Everyone**

- **Back up, and upgrade all replicas together.** After the first start, 1.13.0-rc.1 refuses the database. To go back,
  move the database file aside and restore the backup into a new one with the old version, see [how to roll back]. See
  also [our upgrade documentation].
- **Logs.** The server log and OpenTelemetry traces contained the full address of every request. Older logs may hold
  credential reset links, which work until they expire or are used: limit who can read those logs, and delete the ones
  you don't need. Now the log shows only the names of query parameters, such as `/ui/reset?token=<hidden>`. Adapt tools
  that read the values.
- **Custom `override.css`.** It is still loaded last, but it was written against the old pages. Check how it looks.
- **Exit codes.** `kubidmd domain rename`, `database reindex` and `db-scan` exit 1 when they fail. Offline backups and
  restores of the same database exclude each other, and the second one exits 1.

**If you use the Helm chart**

- `ingress.enabled` together with `config.onlineBackup.metrics.enabled` is refused without a token, because `/metrics`
  would be open to everyone. Set `config.onlineBackup.metrics.tokenSecret.name`, or
  `config.onlineBackup.metrics.allowUnauthenticatedIngress: true` to accept it.

**If you use point-in-time recovery with backup encryption**

- The archive manifest is now sealed with the backup key. The first start seals the existing one and logs one warning.
  `kubidmd database recover` refuses a manifest without a seal, such as one written by 1.13.0-rc.1: pass
  `--allow-unencrypted` if you trust the archive.
- If you go back to 1.13.0-rc.1, delete `pitr-manifest.sealed.json` from the WAL directory before you upgrade again.
  Otherwise nothing is archived. See [the sealed manifest].

**If you drain nodes for maintenance**

- A drained node refuses logins to the web interface, the command line tool and the API (HTTP 503,
  `MT0001NodeInMaintenance`). Anonymous access, LDAP, RADIUS and Unix logins keep working, and so do existing sessions,
  for reading.
- Nobody can confirm their identity on that node, so nobody can approve requests in the browser there. Use another node,
  or end the maintenance on the server with `kubidmd maintenance resume --operation-id <id>`, which needs no login
  (`kubidmd maintenance status` shows the ID).

**If you use approvals**

- File open requests again: those from before the upgrade can't be decided or executed.
- Approvers must be independent. Members of `idm_admins`, for example, can't approve, because they control the accounts
  of the people who ask. Check that every policy has [independent approvers] left.
- Every request ends. Policies need a timeout of 1 second to 366 days, a stored timeout of 0 counts as 30 days, and
  stored requests without an expiry end 30 days after they were created. A requester can have at most 100 undecided
  requests.

**If you use dynamic groups or temporary memberships**

- Temporary memberships of a dynamic group stop working with the upgrade, and new ones are refused. Look for them with
  `kubidm group list-temporary <group>`, and give access another way.
- Writing a rule needs read access to the attributes it uses, and has new limits. Stored rules keep working. The server
  logs those that you should correct.
- A temporary membership can last at most 366 days.

**If you use delegated administration**

- The groups of a delegation can't get an entry manager that is not high privilege, nor a dynamic group as a member.

**If people sign in through another identity provider**

- Members of `idm_high_privilege` can't sign in that way any more. **Give your administrators local credentials before
  the upgrade.**
- The client secret can be written but never read back. Keep your own copy.
- An `id_token` that was issued more than 15 minutes ago is refused. Check the clocks of both sides.

**If you use sign-in policies**

- `::/0` no longer matches IPv4 clients. If a policy uses it to allow everyone, add `0.0.0.0/0`, or IPv4 clients are
  denied.

**If you use the API or the OpenFGA adapter**

- `/v1/authorize` accepts at most 256 attributes per request, also for each request of a batch.
- A full sync of `kubidm-scim-openfga` accepts only UUIDs as ids. Kubidm always sends UUIDs.

### 1.13.0-rc.2 Known Limitations

- Like every release candidate, it is a development build: it marks the database with the development taint and runs the
  1.13 domain migration at every start. Stable 1.13.0 waits for upstream Kanidm to finalise its 1.13 storage series.
- With the log level `trace`, the lines about a change made through the generic API can show secrets as plain text.
  Don't use `trace` in production. Fixed after this release candidate.
- A credential reset link is not checked again when the account gets more rights before the link is used. Fixed after
  this release candidate.
- The web interface is in English only. It has no buttons to sign in through another identity provider, and OAuth2
  applications, delegations, SCIM targets and the rules of dynamic groups are managed with the command line tool or the
  API. Access requests are created, cancelled and executed with the command line tool.

## 2026-12-20 - Kubidm 1.13.0-rc.1

This is the first Kubidm release candidate and the first Kubidm release that is a supported drop-in replacement for an
existing Kanidm deployment. It is based on the upstream Kanidm 1.13 development series. It is a pre-release: pin
`ghcr.io/pando85/kubidmd:1.13.0-rc.1` (and `kubidm-tools`, `radius`); the `1.13` and `latest` tags are published with
stable 1.13.0, once the release candidate has soaked and upstream Kanidm finalises its 1.13 storage series.

Before upgrading you should review [our upgrade documentation] and the [support documentation].

### 1.13.0-rc.1 Important Changes

- **Drop-in migration from Kanidm.** A server running Kanidm 1.12.x migrates by changing only the container image.
  Kubidm keeps the `/data` volume and `kanidm.db`, `/data/server.toml`, `KANIDM_*` environment variables (the `KUBIDM_*`
  names take precedence when both are set), the `kanidmd` command and healthcheck, `kanidmd recover-account`, ports and
  container user. See the [migration guide].
- **Upstream clients keep working.** The upstream `kanidm` CLI, sync tools, RADIUS module and `pykanidm` (through the
  `import kanidm` shim) work against Kubidm, including the legacy HTTP headers and the SCIM sync URN. Client
  configuration in `/etc/kanidm/config`, `~/.config/kanidm` and `~/.cache/kanidm_tokens` is still read.
- **Unix integration compatibility.** `/etc/kanidm/unixd` with a `[kanidm]` section, `passwd: kanidm` in NSS,
  `pam_kanidm.so`, `kanidm_ssh_authorizedkeys`, the `kanidm-unixd` unit names and the existing offline cache are kept.
  Kubidm Debian packages provide and replace the upstream packages.
- **Migration is one-way.** A database opened by Kubidm can not be opened again by Kanidm. Back up first. Replicated
  topologies migrate all nodes in the same window; mixed Kanidm/Kubidm replication is not supported.
- **Storage compatibility is enforced in CI.** The required `compatibility-required` check migrates databases generated
  by unmodified upstream binaries, and `kanidm-image-swap-required` performs a real container image swap end to end. See
  the [storage compatibility contract].
- **The server holds the database lock.** The server keeps an exclusive lock on the `.klock` file next to the database
  for as long as it runs (upstream released it at once). `kubidmd configtest` and the offline database commands
  (`database restore`, `restore-s3`, `recover`, `vacuum`, `reindex`, `verify`, `domain rename`, `db-scan`) refuse to run
  and exit 1 while it is held: stop the server first. Backups, `pitr-list`, `recover --dry-run` and the admin socket
  commands still run next to it.
- **Failures exit non-zero.** The `kubidm` CLI exits 1 when a command fails or a `get` finds nothing, and
  `kubidmd scripting healthcheck` (the image `HEALTHCHECK`) requires a 2xx answer. Scripts that relied on exit 0 now see
  failures they used to miss.
- **Unencrypted restores are explicit.** With backup encryption enabled, restoring plain (unencrypted) base backups or
  WAL segments needs `--allow-unencrypted`.
- **Approvers must be high privilege.** Approval policy approvers and backup approvers must be members of
  `idm_high_privilege`; a policy whose approvers are not accepts no new requests until they are.
- **Release candidates are development builds.** Like the `devel` images, a release candidate marks the database with
  the development taint and re-runs the 1.13 domain migration at every start, so that stable 1.13.0 still applies
  upstream's final 1.13 migrations. Replication needs every node on the same kind of build: upgrade all nodes together.
- Fork-only built-in entries, schema and access controls use project-allocated UUIDs and syntax IDs that never collide
  with upstream. Databases from earlier Kubidm pre-releases are not supported; discard them.

### 1.13.0-rc.1 Release Highlights

Features that Kubidm adds on top of Kanidm:

- Backups: S3-compatible backup storage, cross-region backup replication, backup encryption with customer-managed keys,
  point-in-time recovery from a WAL archive, `verify-backup` and scheduled backup verification, and backup metrics.
- Temporary (time-bounded) group membership.
- Delegated administration with scope-based permissions and role templates.
- Opt-in approval workflows and an approval gate for high-privilege group membership.
- OAuth2 / OpenID Connect federation with upstream identity providers for linked accounts.
- A Policy Decision Point (`/v1/authorize`) API that answers which directory operations the caller may perform.
- Kubernetes-oriented operations: `/healthz` and replication-aware `/readyz` probes, node drain, replication fences and
  a maintenance control plane.
- Consistent referential integrity handling and diagnostics for dangling references.
- A Helm chart (`charts/kubidm`) for Kubernetes deployments.
- Kubidm branding and a guided web UI experience.

## Earlier releases

Kubidm pre-releases (`v1.10.0-alpha.*`) were development snapshots and are not supported. For the history of Kanidm
releases up to 1.12, see the [Kanidm release notes](https://github.com/kanidm/kanidm/blob/master/RELEASE_NOTES.md).

[issue tracker]: https://github.com/pando85/kubidm/issues
[GitHub discussion]: https://github.com/pando85/kubidm/discussions
[gitter community channel]: https://app.gitter.im/#/room/#kubidm_community:gitter.im
[code of conduct]: https://github.com/pando85/kubidm/blob/master/CODE_OF_CONDUCT.md
[kubidm book]: https://pando85.github.io/kubidm/master/
[migration guide]: https://pando85.github.io/kubidm/master/migrating-from-kanidm.html
[storage compatibility contract]: https://pando85.github.io/kubidm/master/kanidm-compatibility.html
[our upgrade documentation]: https://github.com/pando85/kubidm/blob/master/book/src/server_updates.md#general-update-notes
[how to roll back]: https://github.com/pando85/kubidm/blob/master/book/src/runbooks/upgrade_kubidm.md#roll-back
[support documentation]: https://github.com/pando85/kubidm/blob/master/book/src/support.md
[changelog]: https://github.com/pando85/kubidm/blob/master/CHANGELOG.md
[Branding]: https://pando85.github.io/kubidm/master/customising.html#branding
[Access reviews]: https://pando85.github.io/kubidm/master/access_control/access_reviews.html
[Just-in-time access]: https://pando85.github.io/kubidm/master/access_control/just_in_time_access.html
[the sealed manifest]: https://pando85.github.io/kubidm/master/backup_and_restore.html#the-sealed-manifest
[independent approvers]: https://pando85.github.io/kubidm/master/access_control/approvals.html#naming-independent-approvers
[Guided Web UI]: https://pando85.github.io/kubidm/master/guided_web_ui.html
[Sign-in policies]: https://pando85.github.io/kubidm/master/integrations/oauth2/sign_in_policies.html
[health endpoints and metrics]: https://pando85.github.io/kubidm/master/runbooks/health_and_metrics.html
[Dynamic groups]: https://pando85.github.io/kubidm/master/accounts/groups.html#rule-based-dynamic-groups
[My access]: https://pando85.github.io/kubidm/master/accounts/my_access.html
[entries that are not complete]: https://pando85.github.io/kubidm/master/runbooks/replication.html#entries-that-are-not-complete
[a node was away for more than 7 days]: https://pando85.github.io/kubidm/master/runbooks/replication.html#a-node-was-away-for-more-than-7-days
[a token in an old error]: https://pando85.github.io/kubidm/master/runbooks/scim_target_failing.html#a-token-in-an-old-error
[a removed member is back]: https://pando85.github.io/kubidm/master/runbooks/replication.html#a-removed-member-is-back-in-a-built-in-group
[state of a server]: https://pando85.github.io/kubidm/master/runbooks/health_and_metrics.html#state-of-a-server-for-its-operators
[changes that don't fit together]: https://pando85.github.io/kubidm/master/runbooks/replication.html#changes-that-dont-fit-together
[access stays on one node]: https://pando85.github.io/kubidm/master/runbooks/replication.html#access-stays-on-one-node
[dynamic groups without members]: https://pando85.github.io/kubidm/master/accounts/groups.html#dynamic-groups-without-members
[entry management]: https://pando85.github.io/kubidm/master/entry_management.html#valid-attributes
[held groups]: https://pando85.github.io/kubidm/master/access_control/approvals.html#held-groups
[UIDs of local accounts]: https://pando85.github.io/kubidm/master/integrations/pam_and_nsswitch.html#accounts-with-the-uid-of-a-local-account
[names of local accounts]: https://pando85.github.io/kubidm/master/integrations/pam_and_nsswitch.html#accounts-and-groups-with-the-name-of-a-local-one
[tokens with more than one server]: https://pando85.github.io/kubidm/master/accounts/service_accounts.html#with-more-than-one-server
[replicated deployments]: https://pando85.github.io/kubidm/master/migrating-from-kanidm.html#replicated-deployments
[delegations in the web interface]: https://pando85.github.io/kubidm/master/access_control/delegation.html#in-the-web-interface
[Arch Linux packages]: https://pando85.github.io/kubidm/master/installing_client_tools.html#arch-linux
[Debian and Ubuntu packages]: https://pando85.github.io/kubidm/master/packaging/ppa_packages.html
[Arch Linux for the Unix integration]: https://pando85.github.io/kubidm/master/integrations/pam_and_nsswitch.html#arch-linux
[remove default members again]: https://pando85.github.io/kubidm/master/migrating-from-kanidm.html#remove-default-members-again
[password quality]: https://pando85.github.io/kubidm/master/accounts/account_policy.html#password-quality
[minimum password length]: https://pando85.github.io/kubidm/master/accounts/account_policy.html#setting-minimum-password-length
[a lower limit for all people]: https://pando85.github.io/kubidm/master/accounts/account_policy.html#set-a-lower-limit-for-all-people
[ending the sessions of a person]: https://pando85.github.io/kubidm/master/accounts/authentication_and_credentials.html#ending-the-sessions-of-a-person
[every supplier refuses]: https://pando85.github.io/kubidm/master/runbooks/replication.html#every-supplier-refuses
[a node refuses a supplier]: https://pando85.github.io/kubidm/master/runbooks/replication.html#this-node-refuses-a-supplier
[a server does not repair itself]: https://pando85.github.io/kubidm/master/runbooks/replication.html#the-server-does-not-repair-itself
[SCIM targets in the web interface]: https://pando85.github.io/kubidm/master/integrations/scim_provisioning.html#in-the-web-interface
