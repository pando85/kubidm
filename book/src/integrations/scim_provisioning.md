# Outbound SCIM Provisioning

Kubidm can push people and groups to other systems with SCIM 2.0 ([RFC 7643](https://www.rfc-editor.org/rfc/rfc7643),
[RFC 7644](https://www.rfc-editor.org/rfc/rfc7644)). Each system that receives them is a _provisioning target_. Typical
targets are SaaS applications that accept SCIM, and authorisation engines such as OpenFGA that need to know who is in
which group; the [SCIM to OpenFGA](scim_openfga.md) adapter covers the latter.

The design, including how changes are detected, is described in
[Outbound SCIM Provisioning](../developers/designs/outbound_scim.md).

## Who can manage targets

Members of `idm_scim_provisioning_admins` manage provisioning targets. `system_admins` is a member by default, so the
`admin` account can manage them. `idm_admin` cannot. The group is high privilege: a target decides which identities are
sent to, and removed from, another system.

```bash
kubidm group add-members idm_scim_provisioning_admins provisioning_operator --name admin
```

## Creating a target

```bash
kubidm system scim-target create my_app https://app.example.com/scim/v2 --description "My App" --name admin
```

A new target is disabled and pushes nothing until you enable it.

### Bearer token

The target authenticates Kubidm with a static bearer token, sent as `Authorization: Bearer <token>`. Kubidm stores it as
a secret: it can be replaced or removed, but never read back, not even by administrators.

```bash
# Prompts for the token
kubidm system scim-target set-bearer-token my_app --name admin
# Or read it from stdin, for scripts
printf '%s' "$TOKEN" | kubidm system scim-target set-bearer-token my_app --from-stdin --name admin
# Remove it
kubidm system scim-target remove-bearer-token my_app --name admin
```

The token is never accepted on the command line, so it does not end up in shell history.

### Scope and groups

The _scope groups_ decide which people are pushed: a person is in scope while they are a member of at least one scope
group, directly, through nested groups, through a rule-based (dynamic) group, or through a temporary membership that is
currently valid. Only persons are pushed, not service accounts.

The _groups_ decide which groups are pushed, with their members that are pushed too.

```bash
kubidm system scim-target add-scope-group my_app my_app_users --name admin
kubidm system scim-target add-group my_app my_app_admins my_app_editors --name admin
# Also push the scope groups themselves
kubidm system scim-target push-scope-groups my_app true --name admin
```

`remove-scope-group` and `remove-group` undo these.

### Options

```bash
# Compute and log what would be sent, send nothing
kubidm system scim-target dry-run my_app true --name admin
# When a person leaves the scope: deactivate (PATCH active=false, the default) or delete
kubidm system scim-target deprovision-mode my_app delete --name admin
# Full reconcile period, in seconds (default 3600, minimum 60)
kubidm system scim-target set-reconcile-interval my_app 900 --name admin
# Reconcile now, for example after changes were made on the target side
kubidm system scim-target reconcile my_app --name admin
# Start and stop pushing
kubidm system scim-target enable my_app --name admin
kubidm system scim-target disable my_app --name admin
```

## Running the provisioning engine

Targets are replicated to every server, but only the server with `scim_provisioning_node` set pushes. Set it on exactly
one writable server; it is off by default.

```toml
# server.toml
scim_provisioning_node = true
```

Or with the environment variable `KUBIDM_SCIM_PROVISIONING_NODE=true`.

The engine keeps the SCIM ids assigned by each target in `<db_path>.scim-provisioning.json`, next to the database. It is
not part of backups and is rebuilt by the next full reconcile when lost. To move the engine to another server, unset the
setting on the old one and set it on the new one.

Changes are pushed within seconds: when an entry changes on any server, when a temporary membership starts or ends, and
when an account becomes valid or expires. Every `reconcile-interval` the engine also compares the target with Kubidm and
repairs differences.

The target URL must use `https`, unless it is a loopback address (for example an adapter in the same pod). Redirects are
not followed.

## Status

```bash
kubidm system scim-target list --name admin
kubidm system scim-target status my_app --name admin
```

`status` shows the configuration and the state reported by the provisioning engine: the last successful run, the last
error, and the number of operations still to send. Failed runs are retried with a growing delay of up to about eight
minutes, or up to an hour if the target asks for that with `Retry-After`. Each `reconcile` causes one try at once. If
that fails too, the delay goes on.

With the metrics endpoint enabled (`metrics_endpoint = true` in `[online_backup]`, see
[Backup and Restore](../backup_and_restore.md)), the provisioning node also serves:

| Metric                                              | Meaning                                         |
| --------------------------------------------------- | ----------------------------------------------- |
| `kubidm_scim_target_operations_total`               | requests by `target`, `operation` and `result`  |
| `kubidm_scim_target_pending`                        | operations left after the last run              |
| `kubidm_scim_target_last_success_timestamp_seconds` | Unix time of the last successful run            |
| `kubidm_scim_target_up`                             | 1 when the last run succeeded, 0 when it failed |

Each run that changes a target, or fails, is also reported as a `scim.provisioning_completed`
[audit event](../audit_events.md), with the number of operations applied by kind.

## In the web interface

**Admin > SCIM targets** lists the targets with their state, for the members of `idm_scim_provisioning_admins`. The page
of a target shows the last good run, the last error, and which people and groups it gets. It never shows the bearer
token, only whether there is one. A user name, password or query in the address is left out too.

These actions need a confirmation that it is you:

| In the web interface | What it does                                                    | Command line tool                |
| -------------------- | --------------------------------------------------------------- | -------------------------------- |
| **Start trial**      | Works out the changes and sends nothing                         | `dry-run … true`, then `enable`  |
| **Switch on**        | Sends people and groups. This also ends a trial                 | `dry-run … false`, then `enable` |
| **Switch off**       | Stops all changes. What the target already has stays there      | `disable`                        |
| **Compare now**      | Asks for a full comparison with the target, also during a trial | `reconcile`                      |

**Switch on** also removes what was sent before and does not belong there any more, for example when the target was off
for a while. Accounts whose owner left the scope groups are deactivated, or **deleted** with the deprovision mode
`delete`. Groups that are not sent any more are always deleted. The dialog says which of them applies.

If somebody changed the address, the groups or the deprovision mode after you opened the page, **Switch on** does
nothing and asks you to look again. In the same way, ending a trial does not stop a target that somebody switched on in
the meantime.

**Switch off** also stops a run that has already started, and so does a trial that starts with the command line tool.
Only the change that is being sent at that moment can still arrive. If you have several servers, this counts from when
the one with the [provisioning engine](#running-the-provisioning-engine) has received the change. What was sent before
is known, so after **Switch on** the next run does the rest.

After a target was switched, the page says "No result yet" until the next run. After a failed run, that can take as long
as the delay above.

A trial shows how many changes there would be, with those that deactivate or delete. Which ones is in the log of the
server that runs the [provisioning engine](#running-the-provisioning-engine): look for `would apply`. To create or
delete a target, or to change its address, token, groups and options, use the command line tool.

## What is sent

People:

| SCIM          | Kubidm                                                          |
| ------------- | --------------------------------------------------------------- |
| `externalId`  | the entry UUID, which is also the `sub` of Kubidm OAuth2 tokens |
| `userName`    | `name`                                                          |
| `displayName` | `displayname`                                                   |
| `emails`      | `mail`                                                          |
| `active`      | false when the account has expired or is not valid yet          |

Groups:

| SCIM          | Kubidm                                                      |
| ------------- | ----------------------------------------------------------- |
| `externalId`  | the entry UUID                                              |
| `displayName` | `name`                                                      |
| `members`     | direct members that are pushed: people in scope, and groups |

Nested groups are sent as members of their parent group, not flattened. A group that is a member of a pushed group is
pushed too. A person that is not in scope is left out of the members.

People that leave the scope, or whose account expires, are deactivated (`active=false`) or deleted, depending on the
deprovision mode. Disabling or deleting a target stops the pushes but does not remove what was sent.

## API

| Method                         | Path                                 |
| ------------------------------ | ------------------------------------ |
| `GET`, `POST`                  | `/v1/scim_target`                    |
| `GET`, `DELETE`                | `/v1/scim_target/{id}`               |
| `GET`, `PUT`, `POST`, `DELETE` | `/v1/scim_target/{id}/_attr/{attr}`  |
| `PUT`, `DELETE`                | `/v1/scim_target/{id}/_bearer_token` |

The bearer token can only be set through `_bearer_token`, with the token as a JSON string body.
