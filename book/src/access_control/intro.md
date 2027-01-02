# Access Control

While Kubidm exists to make authorisation decisions on behalf of other services, internally it must make decisions about
writes operations to the entries within its database. To make these choices, Kubidm has an internal set of access
controls which are the rules describing who may perform what actions.

## Default Permissions

The project ships default access controls which are designed to limit and isolate the privileges of accounts whenever
possible.

This separation is the reason why `admins` and `idm_admins` exist as separate groups. There are two distinct access
silos within Kubidm. Access to manage Kubidm as a service (such as application integrations and domain naming) and
access to manage people and groups. This is to limit the possible harm that an attacker may make if they gain access to
these roles.

## Assigning Permissions to Persons

Kubidm supports [privilege access mode](../accounts/authentication_and_credentials.md) so that high-level permissions
can be assigned to users who must reauthenticate before using those privileges. The privileges then are only accessible
for a short period of time. This can allow you to assign high level permissions to regular person accounts rather than
requiring separate privilege access accounts (PAA) or privileged access workstations (PAW).

## Step-up and Time Restrictions on Access Control Profiles

An access control profile can carry extra conditions that must hold, in addition to its receiver and target, for it to
apply to a request:

| attribute                    | value                  | effect                                                                                                                                                                                            |
| ---------------------------- | ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `acp_require_reauth`         | `true` or `false`      | only applies to a privileged (read-write) session, so a person must re-authenticate first                                                                                                         |
| `acp_reauth_max_age`         | seconds                | only applies to a privileged session that authenticated, or re-authenticated, at most this many seconds ago. API tokens and other sessions that never verified a person interactively never match |
| `acp_time_restriction_start` | RFC 3339 date and time | only applies from this time on (inclusive)                                                                                                                                                        |
| `acp_time_restriction_end`   | RFC 3339 date and time | only applies before this time (exclusive)                                                                                                                                                         |

They apply to search, create, modify and delete. When re-authenticating would grant a request, `/v1/authorize` answers
`ReauthRequired` rather than denying it. `acp_reauth_max_age` measures from the authentication time that the session
already records, the issue time of the session token.

One `/v1/authorize` request can name at most 256 attributes, and one `/v1/authorize/batch` call can hold at most 100
requests.

Members of `idm_access_control_admins` can read and change these attributes through `idm_acp_acp_manage`, including on
the built-in profiles, whose receivers, targets and rights stay locked. The conditions only narrow when a profile
applies, so restricting a built-in profile can take rights away but never add them. The exception is
`idm_acp_acp_manage` itself: it can not be restricted, as that could leave no one able to lift the restriction. Several
built-in profiles can grant the same right: restrict all of them. For example, both `idm_acp_group_read` and
`idm_acp_group_entry_managed_by_modify` let access control admins read the names of groups.

If a profile that lets somebody read needs a re-authenticated session, the admin pages of the web interface offer to
unlock: above the lists of people, groups, OAuth2 clients and SCIM targets, and on the page for a record that isn't
there. The offer depends on the profiles only, so it doesn't say whether there is more to see. It can also show if there
is nothing more. Sessions that can't be unlocked get no offer, such as those of people who signed in with an external
identity provider.

### Manage the Conditions in the Web Interface

**Admin > Access rules** lists the access control profiles, which are called access rules there, for members of
`idm_access_control_admins`. The page of a rule says who may do what and when the rule applies, and its conditions can
be changed there in an unlocked session. Times are in UTC.

Nothing is saved before you have seen what the change does: whether the rule gives more or less access than now, and
whether you lose something yourself. The limits are the same as [below](#manage-the-conditions-with-the-cli): conditions
that would never apply are refused, `idm_acp_acp_manage` can't have any, and if somebody changed the conditions in the
meantime, nothing is saved. Rules of [delegations](delegation.md) are on the page of the delegation.

### Manage the Conditions with the CLI

The commands call an access control profile an access rule. `list` and `show` need no re-authentication. A change needs
a privileged session.

```bash
kubidm system access-rule list --with-conditions
kubidm system access-rule show idm_acp_group_read
```

`show` says who a rule applies to, which entries it is for, what it allows and on which conditions.

| option of `set-conditions` and name for `clear-conditions` | attribute                    |
| ---------------------------------------------------------- | ---------------------------- |
| `--require-reauth`, `require-reauth`                       | `acp_require_reauth`         |
| `--reauth-max-age`, `reauth-max-age`                       | `acp_reauth_max_age`         |
| `--from`, `from`                                           | `acp_time_restriction_start` |
| `--until`, `until`                                         | `acp_time_restriction_end`   |

For example, to require a re-authenticated session to read groups, change both profiles that allow it:

```bash
kubidm system access-rule set-conditions idm_acp_group_read --require-reauth
kubidm system access-rule set-conditions idm_acp_group_entry_managed_by_modify --require-reauth
```

To lift it again:

```bash
kubidm system access-rule clear-conditions idm_acp_group_read require-reauth
kubidm system access-rule clear-conditions idm_acp_group_entry_managed_by_modify require-reauth
```

`clear-conditions <rule> all` removes all conditions of a rule.

Both commands first show the rule, each condition that is added, removed or kept, and whether the rule then gives more
or less access. Then they ask for confirmation. `--dry-run` only shows this, and `--yes` doesn't ask, for scripts.

- Conditions that you don't name stay as they are. If the conditions of the rule were changed on the same server in the
  meantime, nothing is changed. Other changes of the rule are not checked.
- **With several servers, this check only covers the server that the command talks to.** Replication merges each
  condition on its own. If two people change the same rule on two servers before these have replicated, both changes are
  made. For example, if each removes a different condition, the rule can lose both, and gives more access than either
  expected. Change rules on one server, or look at the rule with `show` after the servers have replicated.
- Whether a start or an end has passed is shown by the clock of the machine that runs the command. The server decides by
  its own clock.
- Times are in RFC 3339 with an offset, such as `2030-01-31T18:00:00+01:00`. A time without an offset is refused.
- A maximum age of 0, an end that is not in the future and an end that is not after the start are refused: the rule
  would never apply. So is every condition on `idm_acp_acp_manage`.
- The commands only show rules that you may read completely, and leave out all others. For [delegations](delegation.md),
  use `kubidm delegation`.

The Rust client has the same checks in `idm_access_rule_set_conditions`. The raw API (`/v1/raw/modify`) does not have
them.

`acp_scope_filter` is reserved and has no effect: no profile can hold it. Use `acp_targetscope` to narrow the targets of
a profile.

## Assigning Permissions to Service Accounts

Service account tokens can be issued with read-only or read-write flags, where read-only tokens are unable to modify
content of Kubidm. This can allow the service account to have higher level permissions assigned but only usable with a
short lived or isolated read-write token.

## Permission Delegation

A number of types in Kubidm allow permission delegation such as groups and service accounts. This allows entries to be
assigned an entry manager who has write access to that entity but not all entities of the same class.

Kubidm can also delegate a fixed set of rights, such as credential resets, over the members of a group to the members of
another group. See [Delegated Administration](delegation.md).

## High Privilege Groups

Kubidm has a special group called `idm_high_privilege`. This acts as a "taint" on its members to indicate that they have
an elevated level of access within Kubidm or other systems.

This taint flag exists to prevent lateral movement from other roles that have higher levels of privilege.

An example is `idm_service_desk` which has the ability to trigger credential resets for users. This is an important
aspect of the service desk role. However, a member of the service desk should not be able to modify the credentials of
their peers, nor should they be able to escalate by accessing the credentials of users in a role such as `idm_admins`.
Since `idm_service_desk` and `idm_admins` are both tainted with `idm_high_privilege` then this lateral movement is not
possible. Only high privileged roles are able to then reset the accounts of high privilege users.

You may add other groups to `idm_high_privilege` to achieve the same taint effect for other services.

## Default Permission Groups

Kubidm ships with default permission groups. You can use these to enable (or disable) accounts to performing certain
actions or tasks within Kubidm as required by modifying the memberships of these groups.

| group name                   | description                                                                  |
| ---------------------------- | ---------------------------------------------------------------------------- |
| `domain_admins`              | modify the name of this domain                                               |
| `idm_access_control_admins`  | write access controls                                                        |
| `idm_account_policy_admins`  | modify account policy requirements for user authentication                   |
| `idm_group_admins`           | create and modify groups                                                     |
| `idm_mail_servers`           | read mail attributes needed to be a mail server                              |
| `idm_mail_service_admins`    | grant permissions to service accounts to act as mail servers                 |
| `idm_oauth2_admins`          | create and modify OAuth2 integrations                                        |
| `idm_people_admins`          | create and modify persons                                                    |
| `idm_people_on_boarding`     | create (but not modify) persons. Intended for use with service accounts      |
| `idm_people_pii_read`        | allow read to personally identifying information                             |
| `idm_people_self_mail_write` | allow self-modification of the mail attribute                                |
| `idm_people_self_name_write` | allow self-modification of the name related attributes                       |
| `idm_radius_servers`         | read user radius secrets. Intended for use with service accounts             |
| `idm_radius_service_admins`  | create and reset user radius secrets, and allow users to access radius       |
| `idm_recycle_bin_admins`     | modify and restore entries from the recycle bin                              |
| `idm_schema_admins`          | add and modify elements of schema                                            |
| `idm_service_account_admins` | create and modify service accounts                                           |
| `idm_unix_admins`            | enable posix attributes on accounts and groups                               |
| `idm_application_admins`     | create and modify ldap applications which use per-user application passwords |

## Default Roles

Kubidm ships with 3 high level permission groups. These roles have no inherent permissions, they are created by being
members of the default permission groups.

| group name         | description                                              |
| ------------------ | -------------------------------------------------------- |
| `idm_admins`       | manage persons and their groups                          |
| `idm_service_desk` | assist persons with credential resets or other queries   |
| `system_admins`    | manage the operation of Kubidm as a database and service |
