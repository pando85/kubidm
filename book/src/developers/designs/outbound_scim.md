# Outbound SCIM Provisioning (2026)

Status: accepted. Implemented in three pull requests, each merged before the next:

1. This design, the provisioning target entries (schema, built-in group and ACP, Kubidm extension level 3), and their
   HTTP API and CLI.
2. The provisioning engine: change detection, the SCIM client, status and metrics, and end-to-end tests.
3. A SCIM-to-OpenFGA adapter (`tools/scim_openfga`).

Kubidm has no production users yet, so fork-only features may change incompatibly. Compatibility with upstream Kanidm
storage is not negotiable: upstream UUIDs, domain levels and serialised formats stay untouched, and every fork storage
change goes through the Kubidm extension migration marker (see
[Kanidm storage compatibility](../../kanidm-compatibility.md)).

## Why

Kubidm is an identity provider, not a policy decision point (see [Policy Engine (2026)](policy_engine.md)).
Application-level authorisation ("may alice approve invoice 42?") belongs to engines such as OpenFGA, OPA or Cedar.
Those engines need to know who exists and who is in which group, and they need to know it when it changes, not at the
next login. Outbound SCIM 2.0 ([RFC 7643](https://www.rfc-editor.org/rfc/rfc7643),
[RFC 7644](https://www.rfc-editor.org/rfc/rfc7644)) is the standard way an IdP pushes users and groups to other systems,
and most SaaS applications accept it as well. One mechanism serves both.

## Upstream Kanidm

Checked against `kanidm/kanidm` master in December 2026:

- Upstream SCIM is **inbound only**: the sync framework (`kanidm-ipa-sync`, `kanidm-ldap-sync`) pushes into Kanidm
  through `/scim/v1/Sync`, and a partial SCIM read and write API exists for entries (`/scim/v1/...`). `libs/scim_proto`
  holds the shared wire types.
- Issue [kanidm/kanidm#4227](https://github.com/kanidm/kanidm/issues/4227) "Kanidm -> System SCIM" (open, March 2026)
  asks for outbound SCIM. It has no design, assignee or branch. Issue
  [#211](https://github.com/kanidm/kanidm/issues/211) tracked the inbound implementation, and the maintainers confirmed
  there that it is inbound only. #4405 was closed as a duplicate of #4227. An old planning branch
  (`20221010-scim-planning`) predates the sync framework and has no outbound code.
- Upstream is reworking OAuth2 and session token formats (#4791, #4776, #4793, #4780, #4088, #4715). This design does
  not touch tokens, sessions or the OAuth2 code.

So there is nothing to reuse or conflict with. To keep a future upstream implementation easy to adopt:

- the feature is self-contained: one fork class, fork-only attributes in the fork namespace, and an engine that only
  reads the database;
- outbound wire types go in a new module of `libs/scim_proto` (`provisioning`), next to the existing types, rather than
  in a new crate. `ScimEntry` cannot be reused as is: its `id` is a `Uuid`, while ids assigned by a SCIM service
  provider are arbitrary strings;
- if upstream lands outbound SCIM, Kubidm switches to it and converts targets with a new extension level.

## Model

### Targets

A provisioning target is an entry of the fork class `scim_provisioning_target`, managed by administrators:

| Attribute                        | Type                          | Meaning                                                                   |
| -------------------------------- | ----------------------------- | ------------------------------------------------------------------------- |
| `name`, `description`            | upstream                      | Identity of the target                                                    |
| `scim_target_url`                | URL, required                 | SCIM base URL, for example `https://app.example.com/scim/v2`              |
| `scim_target_bearer_token`       | secret string                 | Static bearer token sent as `Authorization: Bearer`. Write-only           |
| `scim_target_scope_group`        | references, multi             | Users that are members (direct, nested, dynamic, time-bounded) are pushed |
| `scim_target_group`              | references, multi             | Groups to push                                                            |
| `scim_target_push_scope_groups`  | boolean, default false        | Also push the scope groups themselves                                     |
| `scim_target_enabled`            | boolean, default false        | Nothing is sent while false                                               |
| `scim_target_dry_run`            | boolean, default false        | Compute and log the operations, send nothing                              |
| `scim_target_deprovision_delete` | boolean, default false        | Deprovision with `DELETE` instead of `PATCH active=false`                 |
| `scim_target_reconcile_interval` | seconds, default 3600, min 60 | Full reconcile period                                                     |
| `scim_target_reconcile_request`  | UUID                          | A new value asks for a full reconcile now                                 |
| `scim_target_last_success`       | date-time, engine-written     | Last fully successful run                                                 |
| `scim_target_last_error`         | string, engine-written        | Last error, cleared on success                                            |
| `scim_target_pending`            | integer, engine-written       | Operations that are still to be sent                                      |

The bearer token is never readable back. The ACP does not grant search on it, so neither the API, LDAP nor SCIM reads
return it, even to administrators. It can only be set (replaced) or removed, through a dedicated endpoint, because the
generic modify path refuses secret values. OAuth2 client credentials for targets are deferred: no target asked for them
yet, and they add a token cache and an outbound OAuth2 client.

Targets start disabled. An administrator configures the scope, sets the token, optionally runs a dry run, and then
enables the target.

### Access

A new built-in group, `idm_scim_provisioning_admins`, receives the ACP `idm_acp_scim_provisioning_target_manage`, which
can create, modify, search and delete provisioning targets. `system_admins` is a member by default and manages the
group. The group is a member of `idm_high_privilege`, because a target decides which identities leave the system.
`idm_admins` (people and group administration) cannot manage targets.

### API and CLI

- `GET`/`POST /v1/scim_target`, `GET`/`DELETE /v1/scim_target/{id}`
- `GET`/`PUT`/`POST`/`DELETE /v1/scim_target/{id}/_attr/{attr}`
- `PUT`/`DELETE /v1/scim_target/{id}/_bearer_token`

`kubidm system scim-target list|get|status|create|delete|set-url|set-bearer-token|remove-bearer-token|add-scope-group|
remove-scope-group|add-group|remove-group|push-scope-groups|enable|disable|dry-run|deprovision-mode|
set-reconcile-interval|reconcile`.
`set-bearer-token` reads the token from a prompt or from stdin, never from the command line.

## Mapping

Users (`urn:ietf:params:scim:schemas:core:2.0:User`). Only persons are pushed; service accounts are out of scope.

| SCIM          | Kubidm                                                                 |
| ------------- | ---------------------------------------------------------------------- |
| `externalId`  | entry UUID                                                             |
| `userName`    | `name`                                                                 |
| `displayName` | `displayname`                                                          |
| `emails`      | `mail`, the first value is `primary`, all of type `work`               |
| `active`      | false when `account_expire` has passed or `account_valid_from` has not |

Groups (`urn:ietf:params:scim:schemas:core:2.0:Group`):

| SCIM          | Kubidm                                                                               |
| ------------- | ------------------------------------------------------------------------------------ |
| `externalId`  | entry UUID                                                                           |
| `displayName` | `name`                                                                               |
| `members`     | direct members that are pushed: users in scope and pushed groups, as their SCIM `id` |

Nested groups are pushed as group members of their parent, not flattened, so a target that understands nesting (OpenFGA
does) can keep the structure. A group that is a member of a pushed group is pushed too, transitively, so that the
membership seen by the target is the membership in Kubidm. A user in a pushed group that is not in scope is left out of
its members.

The SCIM `id` is assigned by the target. Kubidm stores it per target, keyed by entry UUID, in the engine state (below).
When the state is lost, the next full reconcile lists the target's resources and adopts those whose `externalId` is the
UUID of a resource that should exist. A `409 Conflict` on create is resolved the same way, with a
`filter=externalId eq "<uuid>"` search. Resources on the target with an unknown or no `externalId` are never touched:
the engine only changes what it pushed, or what carries the UUID of something it should push.

## Change detection

Not every relevant change is a write. A user can enter or leave the scope, or become inactive, because:

1. an attribute or a membership was written (including on another replica);
2. a dynamic group's filter now matches or no longer matches, after a write to the user;
3. a time-bounded membership started or expired;
4. the account's `account_valid_from` or `account_expire` passed;
5. the user was removed from a scope group, or a nested group was removed from it, or the scope groups of the target
   changed.

The engine handles them with three triggers, and every trigger runs the same computation:

- **The RUV.** The replication update vector is a durable cursor: it advances on every replicated change on any node.
  The engine stores the RUV it last computed against, and recomputes when it moves. This covers 1, 2 and 5.
- **Time boundaries.** `memberof` and `dynmember` are not replicated, so the expiry of a time-bounded membership does
  not move the RUV. While computing, the engine records the earliest future instant at which the result can change: the
  next `valid_from` or `valid_until` of a time-bounded membership in scope, and the next `account_valid_from` or
  `account_expire` of a user in scope. It recomputes when that instant passes. This covers 3 and 4 without waiting for
  the periodic memberof refresh. A dynamic group whose rule refers to `memberof` follows the grants of any group, and
  its `dynmember` changes only when the memberof refresh runs. With such a group in reach the engine considers the
  boundaries of every grant, and computes again every second while a refresh is due.
- **Periodic full reconcile.** Every `scim_target_reconcile_interval`, the engine lists the target's resources and
  compares them with the desired state, so changes made on the target side, failed or lost requests and engine bugs are
  corrected. Setting `scim_target_reconcile_request` to a new value (`kubidm system scim-target reconcile`) asks for one
  now. It is a replicated attribute, so the request reaches the provisioning node from any node.

### Computation

On a read transaction, at an injected `now`:

- users in scope: persons that are members of a scope group, through `member`, `dynmember` and time-bounded memberships
  that are valid at `now` and not suppressed on high-privilege groups (the same rule as `memberof`), transitively
  through nested groups;
- pushed groups: the configured groups, plus the scope groups when `scim_target_push_scope_groups` is set, plus,
  transitively, the groups that are members of a pushed group;
- the desired SCIM resources, mapped as above.

The result is diffed against the engine's snapshot of what the target holds:

- user or group missing on the target: `POST`;
- attributes differ: `PUT` for users, `PATCH` for group attributes;
- membership differs: `PATCH` with `add` and `remove` operations on `members`, so large groups are not rewritten;
- user no longer in scope or no longer exists: `PATCH active=false`, or `DELETE` when `scim_target_deprovision_delete`
  is set. A user that was deactivated and comes back in scope is reactivated;
- group no longer pushed or deleted: `DELETE`.

Operations run in this order: users are created or updated, groups are created or renamed, memberships are patched,
groups that are no longer pushed are deleted, and users are deactivated or deleted last. Every member has a SCIM `id` by
the time memberships are patched, whatever the nesting.

## Engine

- **Off the request path.** The engine is a background task of `kubidmd`. It uses its own read transactions, never holds
  a write transaction while waiting on the network, and uses `reqwest` asynchronously, so it never blocks the Tokio
  runtime or client requests.
- **One node pushes.** In a replicated topology every node would otherwise push the same changes. A new server setting,
  `scim_provisioning_node` (`KUBIDM_SCIM_PROVISIONING_NODE`), is `false` by default, and exactly one node should set it
  to `true`. Other nodes keep the targets replicated but send nothing. Failover is manual; there is no leader election.
- **State.** The SCIM ids and the snapshot per target are kept in a file next to the database
  (`<db_path>.scim-provisioning.json`), not in replicated entries: they are local to the pushing node, change on every
  run, and must not create replication traffic. Losing the file costs one full reconcile.
- **Runs.** The engine wakes every second, checks the RUV, the time boundaries and the reconcile schedule of each
  enabled target, and computes the desired state only for the targets that are due, on a blocking thread. A run sends
  its operations one at a time and stops at the first failure; what is left is reported as pending.
- **Retries.** A failed run is retried with exponential backoff (1 s doubling up to 5 min, plus up to 50 % jitter).
  `Retry-After` (in seconds, up to an hour) is honoured when it asks for a longer wait. A requested reconcile cuts the
  wait short, once per request. A `409 Conflict` on create triggers adoption by `externalId`; a `404` on update forgets
  the resource, and the next run creates it again. `DELETE` of a resource that is already gone succeeds.
- **Status.** After a run the engine writes `scim_target_last_success`, `scim_target_last_error` and
  `scim_target_pending` to the target entry with an internal modify: when the error or the pending count changed, when
  the run sent something, when it is the first since the target was switched, or when the recorded success is more than
  a minute old. If the target was switched during the run, its result is not written: it is about the time before. The
  write is itself a change that moves the RUV; the run it causes finds nothing to send and writes nothing, so it
  settles. `kubidm system scim-target status` shows the values.
- **Metrics.** When the metrics endpoint is enabled (`online_backup.metrics_endpoint`, see
  [Backup and Restore](../../backup_and_restore.md)), `/metrics` on the provisioning node gains
  `kubidm_scim_target_operations_total{target,operation,result}` (`result` is `success`, `error` or `dry_run`),
  `kubidm_scim_target_pending{target}`, `kubidm_scim_target_last_success_timestamp_seconds{target}` and
  `kubidm_scim_target_up{target}` (1 when the last run succeeded).
- **Audit.** Each pass that changes a target, or fails, emits a `scim.provisioning_completed` audit event: the target
  entry, the outcome, the error as `reason`, and in `details.extra` the operations applied (`applied`, and
  `applied.<operation>` by kind), those `pending` and whether it was a `full_reconcile`. Passes with nothing to do and
  dry runs emit nothing. Each operation is also logged with `tracing` (target, operation, resource UUID). Kubidm does
  not log request bodies or the token it sends; for a token that a target repeats, see Errors.
- **Errors.** The error of a run is stored, logged and audited, so the only text of a response it carries is the SCIM
  error `detail`, cut to 256 characters on one line. The `detail` of a `401` is always dropped: a target would repeat a
  refused credential there. Any other `detail` that holds the bearer token, or 8 characters of it in a row (ignoring
  case and backslashes), is withheld as a whole. Transport errors leave out the URL, and an unreadable response is
  reported by line and column only. This has limits:
  - A target that repeats the token in another form in an error other than `401`, such as base64, reversed or split by
    separators, is not recognized.
  - Someone who can choose text the target repeats (a user name), reads the errors and already knows 7 characters of the
    token in a row can guess the rest, one character per failed run, from what is withheld. A target administrator gains
    nothing by it.
  - A token made of ordinary words can have a harmless `detail` withheld. The HTTP status is always kept.
- **Transport.** Plain `http` URLs are refused except for loopback hosts, as for OAuth2 client requests; redirects are
  not followed; no proxy is used for loopback; connections time out after 10 s and requests after 30 s. Lists are read
  100 resources a page, and a response larger than 64 MiB is refused.
- **Slow targets.** Targets are served one after the other, so the operations of a run stop after 10 minutes: none is
  started with less than a request timeout left, and one that was started is not cut short. The run is reported as
  failed, and the next one follows without backoff once the other targets had their turn. It goes on from the recorded
  snapshot, without listing the target again. The listing of a full reconcile is not part of the 10 minutes, as it would
  have to start over: it is bounded by the request timeout, 10 000 pages and 1 000 000 resources of each type. The other
  targets wait while a slow target is listed.
- **Switching a target during a run.** Before each page of a listing, and before each operation, the engine reads the
  target entry again, in a read transaction that ends before the request. The run stops if the target was switched off,
  to a trial, or off and on again, or was deleted. If the entry can't be read, the run fails. An operation that was
  started is finished, so that the snapshot has it. A stopped run is no failure: it changes neither the status nor the
  metrics of the target, and its audit event has a `reason`, if it changed something. A full reconcile that was stopped
  is still due, and the next run starts as soon as the target is on.
- **Removing a target.** Deleting a target entry, or disabling it, stops the pushes; it does not deprovision what was
  sent. The engine forgets the state of a deleted target.

## SCIM-to-OpenFGA adapter

`tools/scim_openfga` (`kubidm-scim-openfga`) is a small SCIM 2.0 service provider (axum) that turns pushes into OpenFGA
relationship tuples. It owns the `member` relation on `group:` objects:

- `user:<uuid> member group:<uuid>` for an active user member of a group;
- `group:<child>#member member group:<parent>` for a nested group;
- these managed tuples (`member` on `group:`, held by a `user:` or a `group:<id>#member`) are the only ones it writes or
  deletes; tuples written by applications, such as `user:<uuid> viewer document:<id>`, are never touched;
- on `active=false` or `DELETE` of a user, the user's `member` tuples on groups are deleted (read from OpenFGA with a
  `user`, `member`, `group:` filter), and its memberships are dropped;
- on `DELETE` of a group, the `member` tuples on the group and those held by its userset are deleted;
- `POST /full-sync` compares the managed tuples in OpenFGA with the adapter's state and writes the difference: missing
  tuples are written and managed tuples that should not exist, including those of inactive or unknown users and groups,
  are deleted. It reads the whole store and ignores every tuple that is not managed. The body is optional: a
  `{"Users": [...], "Groups": [...]}` list replaces the state first. Running it twice changes nothing.

The SCIM `id` is the `externalId` when it is a UUID, which Kubidm always sends, so ids are the Kubidm entry UUIDs. They
are also the `sub` claim of Kubidm OAuth2 tokens: an application checks a permission with `user:<sub>`.

Each SCIM write computes the tuples of the groups it affects before and after, writes the difference to OpenFGA, and
only then commits the new state, so a failed OpenFGA write (`503`) leaves both unchanged. Writes are sent 100 tuples at
a time; a batch that fails because a tuple already exists, or no longer exists, is retried one tuple at a time and those
errors are ignored. The state is in memory, and also in `SCIM_OPENFGA_STATE_FILE` when set; with a state file the
adapter runs a full sync on start.

Configuration is by environment: `SCIM_OPENFGA_LISTEN`, `SCIM_BEARER_TOKEN` or `SCIM_BEARER_TOKEN_FILE`,
`OPENFGA_API_URL`, `OPENFGA_STORE_ID`, `OPENFGA_AUTHORIZATION_MODEL_ID`, `OPENFGA_API_TOKEN` and
`SCIM_OPENFGA_STATE_FILE`. The bearer token is compared in constant time. The crate ships a sample model (`model.fga`,
`model.json`) and a Dockerfile; the image is not built in CI. Its integration test runs against a real OpenFGA container
in the `rust_build` job (`KUBIDM_TEST_OPENFGA_REQUIRED`), and a testkit test drives Kubidm, the adapter and OpenFGA end
to end. Both skip locally when OpenFGA is not reachable at `KUBIDM_TEST_OPENFGA_URL`.

## Storage and compatibility

Kubidm extension level 3 adds the schema, the built-in group, its membership of `idm_high_privilege` and the ACP. The
UUIDs are allocated in `scripts/kubidm-uuid-registry.json`. A Kanidm database gains the class and the entries on first
start; no upstream entry, schema or format changes. The engine state file is new and optional.

## Deferred

- OAuth2 client credentials for targets.
- Pushing service accounts, POSIX attributes, SSH keys or custom attributes; a configurable attribute mapping.
- Enterprise User extension attributes.
- Automatic failover of the provisioning node.
- SCIM bulk operations (`/Bulk`).
