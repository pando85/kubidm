# Structured audit events

Status: implemented. Part 1 is the event model, the sinks and the authentication, session and credential events. Part 2
is the rest of the catalogue.

## Goals

Kubidm reports security relevant actions as typed, versioned events that a SIEM can consume without parsing log lines.
Before this design the server defined two audit records, logged as `warn!` lines: an authentication denial (on a soft
lock) and an approval event, which nothing emitted. Neither carried an operation id, an actor session or a schema
version.

The stream must:

- describe each action with a stable event type, the actor, the target, the outcome, the client and the operation id
  that ties the event to the request logs;
- never carry a secret;
- never slow down or block the request path, even when a sink is down;
- be the base of a later [OpenID Shared Signals](https://openid.net/wg/sharedsignals/) (SSF) transmitter of CAEP and
  RISC events.

Out of scope for now: storing events in the database, querying them through the API and guaranteed delivery.

## Architecture

```text
request path                               dispatcher task                       sinks
------------                               ---------------                       -----
QueryServer write txn --(on commit)--+
IdmServer auth/session --------------+--> bounded queue (16384) --> serialize --> log     (tracing)
access denials ----------------------+    try_send, drop + count     once         json    (thread, bounded)
                                                                                   otlp    (SDK batch exporter)
                                                                                   webhook (task, bounded)
```

- The event model lives in `kubidmd_lib::audit` (`server/lib/src/audit`). The sinks and their configuration live in
  `kubidmd_core::audit` (`server/core/src/audit`).
- The `QueryServer` owns an `AuditSender`: a bounded Tokio channel with `try_send`. A full queue drops the event and
  counts it. Emitting never waits, so it is safe in the synchronous transaction code.
- Events caused by a write transaction (credential changes, sessions revoked by a write, entry changes) are buffered in
  the transaction and queued only once the backend commit succeeds. An aborted transaction emits nothing. Events that
  report a refusal (a failed authentication, an access denial) are queued at once, because the refusal is final whatever
  happens to the transaction.
- The HTTPS middleware that assigns the operation id (`kopid_middleware`) also sets a task-local request context: the
  operation id, the client address (after the trusted `X-Forwarded-For` or PROXY protocol handling) and the
  `User-Agent`, cut to 256 bytes. Every event emitted while the request runs on that task carries them. The LDAPS
  listener does the same for each LDAP operation (opid and client address), and the admin socket for each request.
- A dispatcher task replaces the old `auditd` task. It takes events off the queue, serializes each once and hands the
  JSON to every sink without waiting. Each sink has its own bounded buffer, so a slow sink drops its own events and does
  not slow the others.

### Diff based events

Credentials and sessions can change through many paths: the credential update session, the SCIM and v1 APIs, account
recovery, logout, session expiry and plugins. Instead of a call at each path, the write transaction compares each
modified entry before and after the change (`audit_modified` in `server/lib/src/audit/diff.rs`). It runs in
`modify_apply`, `batch_modify` and `internal_apply_writable`, and is skipped for replication, which applies changes made
and audited on another node.

- The comparison is by value identity (credential uuid, session id), never by the secret material. A `Purged` followed
  by a `Present` with the same value does not report a change.
- A password hash upgrade and the use of a backup code rewrite the credential without changing its id; they are not
  reported as changes.
- A session that ends is `session.expired` when its expiry is in the past, else `session.revoked`.
- The actor is the identity of the modify event. An internal modify on behalf of a user (the commit of a credential
  update session) sets the actor beforehand with `audit_act_for`.

Explicit events (authentication, OAuth2 tokens, approvals) are one `emit` call next to the existing function, so a
rebase on upstream Kanidm keeps conflicts small.

## Event schema

The JSON form is a contract. `schema_version` is 1. Adding an optional field or a new event type does not change the
version; renaming, removing or changing the meaning of a field does. Unset optional fields are omitted. The golden tests
in `server/lib/src/audit/tests.rs` pin the format.

```json
{
  "schema_version": 1,
  "event_id": "a7d8c1a0-55a2-4a4f-9a51-0f0f6d1e2c11",
  "event_type": "credential.changed",
  "time": "2025-12-19T10:00:00Z",
  "node_id": "9f0a3c2e-1b7d-4c1e-8f43-2a6c5d4e3b21",
  "opid": "4c6e2b8a-7d3f-4e1a-9b5c-0d2e8f7a6b54",
  "outcome": "success",
  "actor": {
    "kind": "person",
    "uuid": "…",
    "spn": "alice@example.com",
    "session_id": "…",
    "auth_method": "passkey",
    "auth_strength": "phishing_resistant",
    "scope": "read_write"
  },
  "target": { "kind": "person", "uuid": "…", "name": "bob@example.com" },
  "source": { "protocol": "https", "ip": "192.0.2.10", "user_agent": "curl/8.0" },
  "details": { "credential_type": "password", "change_type": "update" }
}
```

| Field            | Meaning                                                                                                    |
| ---------------- | ---------------------------------------------------------------------------------------------------------- |
| `schema_version` | The version of this format                                                                                 |
| `event_id`       | Unique per event. A receiver removes the duplicates of a retried delivery with it                          |
| `event_type`     | The stable name of the action, see the catalogue                                                           |
| `time`           | RFC 3339, UTC, the transaction time of the action                                                          |
| `node_id`        | The server uuid of the node that emitted the event                                                         |
| `opid`           | The operation id of the request, the `X-KUBIDM-OPID` response header and the id of the request's log lines |
| `outcome`        | `success`, `failure` (for example a wrong credential) or `denied` (refused by policy or access control)    |
| `reason`         | A fixed, non secret explanation of a failure or denial                                                     |
| `actor`          | Who acted: `kind`, `uuid`, `spn`, and for a session `session_id`, `auth_method`, `auth_strength`, `scope`  |
| `target`         | What the action applied to: `kind`, `uuid`, `name`                                                         |
| `source`         | The client: `protocol` (`https`, `ldap`, `admin_socket`, `replication`, `internal`), `ip`, `user_agent`    |
| `details`        | Event specific fields, all optional (below)                                                                |

`actor.kind`: `person`, `service_account`, `account` (an account whose class is not known at that point), `anonymous`,
`sync`, `internal` (the server itself) and `admin_socket`.

`target.kind`: `person`, `service_account`, `account`, `group`, `oauth2_client`, `application`,
`access_control_profile`, `entry` and `system`.

`details` fields: `auth_method`, `auth_strength`, `credential_type`, `change_type` (`create`, `update`, `revoke`,
`delete`), `credential_id`, `label`, `session_id`, `session_scope`, `expires_at`, `client_id`, `grant_type`, `scopes`,
`attributes` (names only, never values), `members_added`, `members_removed`, `action`, `policy` and `extra` (string map,
for fields not yet promoted to a typed field).

### Authentication methods and assurance

`auth_method` is one of `anonymous`, `password`, `generated_password`, `password_totp`, `password_backup_code`,
`password_security_key`, `passkey`, `attested_passkey`, `oauth2_trust`, `api_token`, `application_password` and
`unix_password`. `auth_strength` is derived from it, and maps to the NIST SP 800-63B authenticator assurance levels:

| `auth_strength`               | Methods                                                          | NIST AAL |
| ----------------------------- | ---------------------------------------------------------------- | -------- |
| `none`                        | `anonymous`                                                      | -        |
| `single_factor`               | `password`, `generated_password`, `api_token`, app/unix password | AAL1     |
| `multi_factor`                | `password_totp`, `password_backup_code`                          | AAL2     |
| `phishing_resistant`          | `passkey`, `password_security_key`                               | AAL2+    |
| `phishing_resistant_hardware` | `attested_passkey`                                               | AAL3     |

`oauth2_trust` (a login federated from an upstream provider) has no strength: the upstream provider decides it.

### Independence from the token format

Upstream Kanidm is moving its user, API and OAuth2 access tokens from ES256 JWTs to opaque AES-256-GCM tokens with RFC
7662 introspection, and deprecating RFC 9068 JWT access tokens. The events only use identifiers that survive that
change: the session uuid, the account uuid, the OAuth2 client name or uuid, granted scopes, grant type and expiry. They
never carry a token, a `jti`, a key id or a signing algorithm.

## Catalogue

| Event type                    | When                                                                                                                                                                                           | Part |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---- |
| `auth.succeeded`              | An authentication succeeded. `details.auth_method`, `auth_strength`, `session_id`                                                                                                              | 1    |
| `auth.failed`                 | An authentication failed or was denied: wrong credential, soft lock, expired or locked account                                                                                                 | 1    |
| `session.created`             | A login issued a session. `details.session_id`, `session_scope`, `expires_at`                                                                                                                  | 1    |
| `session.privilege_elevated`  | A reauthentication elevated a session to read-write                                                                                                                                            | 1    |
| `session.revoked`             | A user or OAuth2 session was ended by logout, an admin or a policy (an API token: `credential.changed`, `revoke`)                                                                              | 1    |
| `session.expired`             | A session was removed after its expiry                                                                                                                                                         | 1    |
| `credential.changed`          | Password, passkey, attested passkey, TOTP, backup codes, security key, application password, API token or unix password created, updated, revoked or deleted. Labels and ids only              | 1    |
| `account.enabled`             | An account became valid again: its expiry was removed or moved to the future, or its valid-from was moved to the past                                                                          | 2    |
| `account.disabled`            | An account was locked or expired by a write: its expiry moved to the past, or its valid-from to the future                                                                                     | 2    |
| `account.validity_changed`    | The valid-from or expiry of an account changed without changing whether it is valid now. `details.expires_at`                                                                                  | 2    |
| `entry.created`               | A person, service account, group, OAuth2 client or other entry was created. `target` is the entry                                                                                              | 2    |
| `entry.modified`              | An entry changed. `details.attributes` lists the names of the changed attributes, never their values                                                                                           | 2    |
| `entry.deleted`               | An entry selected by a delete was deleted (moved to the recycle bin)                                                                                                                           | 2    |
| `group.member_added`          | Members were added to a group. `target` is the group, `details.members_added` the member uuids                                                                                                 | 2    |
| `group.member_removed`        | Members were removed from a group. `details.members_removed` the member uuids                                                                                                                  | 2    |
| `oauth2.token_issued`         | An OAuth2 authorization code, client credentials, device code or token exchange grant issued tokens. `details.client_id`, `grant_type`, `scopes`, `session_id`, `expires_at`                   | 2    |
| `oauth2.token_refreshed`      | A refresh token grant issued new tokens                                                                                                                                                        | 2    |
| `oauth2.token_denied`         | The token endpoint refused a request. `reason` is the OAuth2 error code; the client is named only when it is known                                                                             | 2    |
| `oauth2.consent_granted`      | A user consented to the scopes of an OAuth2 client                                                                                                                                             | 2    |
| `ldap.bind`                   | A non anonymous LDAP bind succeeded or failed. `details.auth_method` is `password` for a simple bind and `api_token` for a token bind                                                          | 2    |
| `radius.auth`                 | The RADIUS module read the RADIUS credential of an account, or was refused it. The result of the RADIUS exchange itself is not known to the server                                             | 2    |
| `access.denied`               | Access control refused a create, modify or delete. `details.action`; `target` is the first refused entry                                                                                       | 2    |
| `policy.decision`             | A sign-in policy (`details.policy`) denied an authorisation or a token request (`details.grant_type`) of the client `target`. `reason` lists the unmet requirements, comma separated           | 2    |
| `approval.action`             | An approval policy or request changed. `details.action` (below), `details.policy`, `target` the request                                                                                        | 2    |
| `access_review.action`        | An access review changed. `details.action` (below), `details.policy` its name, `target` the review or its run                                                                                  | AR   |
| `delegation.granted`          | A delegated administration grant was created from a template. `target` is the access control profile, `details.policy` the template                                                            | 2    |
| `delegation.revoked`          | A delegated administration grant was removed                                                                                                                                                   | 2    |
| `grant.scheduled`             | A time-bounded group membership was granted with a start in the future. `target` is the group, `details.extra.member` the member, `details.expires_at` the end                                 | 2    |
| `grant.started`               | A time-bounded group membership became active: granted for now, or its start was reached                                                                                                       | 2    |
| `grant.expired`               | A time-bounded group membership reached its end                                                                                                                                                | 2    |
| `grant.revoked`               | A time-bounded group membership was revoked before its end                                                                                                                                     | 2    |
| `admin.recover_account`       | The admin socket reset the credentials of an account                                                                                                                                           | 2    |
| `admin.maintenance`           | An admin socket command that changes the server ran. `details.action` (below)                                                                                                                  | 2    |
| `backup.completed`            | An online backup run finished or failed. `details.extra.targets`                                                                                                                               | 2    |
| `restore.completed`           | A restore from a file, from S3 or to a point in time finished or failed. `details.extra.method`                                                                                                | 2    |
| `scim.provisioning_completed` | A pass of [outbound SCIM provisioning](outbound_scim.md) changed a target or failed. `target` is the target entry; `details.extra.applied`, `applied.<operation>`, `pending`, `full_reconcile` | SCIM |

Group membership and lifecycle events carry the stable uuids of the group and of the members, and the direction of the
change, so a consumer can apply them as deltas. Membership events are derived from the `member` attribute that was
written, not from the computed `memberof`.

`approval.action` actions: `policy_created`, `policy_deleted`, `policy_enabled`, `policy_disabled`, `request_created`,
`decision_submitted` (with `details.extra.state`), `request_consumed`, `request_cancelled`, `request_expired`,
`request_escalated`, `request_state_changed` and `member_unapproved` (the server knows of no approval for
`details.extra.member` in `details.extra.group`, the target, see
[Approvals](../../access_control/approvals.md#more-than-one-server); `member_name`, `group_name`, `members_changed_on`
(a server uuid), `knowledge`, `request` and `remedy` say more). `admin.maintenance` actions:
`renew_replication_certificate`, `refresh_replication_consumer`, `domain_raise`, `domain_remigrate`,
`maintenance_drain`, `maintenance_run`, `maintenance_resume`, `replication_sync_until`, `reload` and
`approval_policy_disable`.

`access_review.action` actions: `created` and `deleted` (the target is the review), and `run_started`, `decided` (with
`details.extra.keep` and `remove`, the member uuids), `applied` (with `details.extra.members`, the uuids removed),
`run_closed` (with a count for each outcome) and `run_cancelled` (with `details.extra.reason`). The members an access
review removes are also reported by `group.member_removed`, with the `internal` actor.

### Reporting rules

- Lifecycle events (`entry.*`, `group.*`, `account.*`) report the writes of a user, through any protocol. The server's
  own internal writes (migrations, plugins, periodic tasks) are not reported, except when they act for someone: the
  commit of a credential update session, the execution of an approved request (reported with the requester as the actor)
  and the admin socket commands (reported with the `admin_socket` actor). Approvals, delegation and time-bounded grants
  change entries internally and are reported by their own events.
- Credential and session events are reported for every write, internal or not, as in part 1.
- `entry.deleted` is reported for the entries the delete selected, not for the entries a plugin removes with them.
- A search never reports `access.denied`: access control filters what a search returns, it does not refuse it.
- The time-bounded grant transitions (`grant.started` when the start is reached, `grant.expired`) and the approval sweep
  (`request_expired`, `request_escalated`, `request_state_changed`) are reported by the periodic task of each node, with
  the `internal` actor. In a cluster, several nodes can report the same transition.
- Anonymous LDAP binds are not reported. Admin socket requests that only read are not reported.
- `restore.completed` is emitted by the restore command itself, through sinks started for that command, as the server is
  not running.

## Sinks

Configured in the `[audit]` section of `server.toml`, see the [user guide](../../audit_events.md):

- `log` (default on): each event as one line of JSON in the server log, at `info` for a success and `warn` otherwise. It
  keeps the behaviour of the old `warn!` lines.
- `json`: JSON lines on stdout or in a file, written on a dedicated thread. The file is created with mode 0600 and
  rotated by size, keeping `max_files` rotated files.
- `otlp`: OpenTelemetry log records through the OTLP gRPC exporter of the tracing pipeline, with the same
  `OTEL_EXPORTER_OTLP_HEADERS` and resource. The record's event name is the `event_type` and its body the JSON.
- `webhook`: batches POSTed to a URL as NDJSON, a JSON array, Splunk HEC events, a Loki push request or an Elasticsearch
  bulk request. Batches are sent when full or after `flush_interval_ms`. A failed batch is retried with exponential
  backoff (500 ms to 10 s) up to `max_retries` times for network errors, 408, 429 and 5xx, then given up. The
  `Authorization` header is read from a file, never from `server.toml`.

The `/metrics` endpoint (when `online_backup.metrics_endpoint` is enabled) reports per sink:
`kubidm_audit_events_emitted_total`, `kubidm_audit_events_dropped_total` and `kubidm_audit_events_failed_total`. The
`queue` sink is the central queue: its `emitted` counts the events accepted from the request path.

## Delivery guarantees

Delivery is best effort and at most once per sink, except a webhook batch retried after a lost response, which can
arrive twice (deduplicate on `event_id`). Events are lost when:

- the central queue or a sink's buffer is full: counted in `dropped`;
- a webhook batch still fails after its retries, or a file write fails: counted in `failed`;
- the process stops abruptly. On a clean shutdown the dispatcher drains the queue and gives the sinks 10 seconds to
  deliver what they hold.

The request path never waits on a sink. That is a deliberate choice: an identity provider that stops authenticating
because a SIEM is slow is a worse failure than a gap in the audit stream, and the gap is visible in the metrics.

## PII and secrets

- Events never contain a password, password hash, TOTP seed, backup code, passkey or security key material, session or
  API token, OAuth2 token or authorization code, or any token identifier tied to a token format. Credentials are
  reported by type, id and label. The testkit end-to-end test asserts that neither the passwords nor the bearer tokens
  of the test reach a sink.
- `reason` is a fixed message chosen by the server, never user input.
- `entry.modified` lists attribute names, not values.
- Events do contain personal data: spn, account uuid, client IP and user agent. Operators must treat the sinks as
  personal data stores (retention, access control). The webhook URL is redacted in logs and in the configuration
  display, because it can carry a credential in its query.

## Replication and clusters

Audit events are node local. They are not stored in the database and not replicated: each node emits the events of the
requests it serves and of the writes it commits. Changes applied by replication are not audited again on the receiving
node, so a change appears once, on the node where it was made, with that node's `node_id`.

To collect a cluster, configure the same sink on every node (for example the same webhook or OTLP collector) and
deduplicate on `event_id`. Session expiry runs on every node, so `session.expired` can be reported by several nodes for
the same session.

## Sync consumers

Events are not a sync channel: delivery is best effort and drops are counted, not retried. Consumers that keep an
external authorization model up to date (OpenFGA tuples, OPA data) use outbound SCIM, and may use the events only to
lower the latency between two reconciliations.

## Mapping to OpenID Shared Signals

The model is meant to feed a later SSF transmitter. The mapping:

| SSF event                                 | Source events                                                         | Note                                                   |
| ----------------------------------------- | --------------------------------------------------------------------- | ------------------------------------------------------ |
| CAEP `session-revoked`                    | `session.revoked`                                                     | Depends on the upstream token rework, see below        |
| CAEP `credential-change`                  | `credential.changed`                                                  | `credential_type` and `change_type` map to CAEP fields |
| CAEP `assurance-level-change`             | `session.privilege_elevated`, `auth.succeeded` with a higher strength | From `auth_strength` (NIST AAL)                        |
| CAEP `token-claims-change`                | `group.member_added`, `group.member_removed`, `entry.modified`        | For claims derived from groups and attributes          |
| RISC `account-disabled`                   | `account.disabled`                                                    |                                                        |
| RISC `account-enabled`                    | `account.enabled`                                                     |                                                        |
| RISC `account-credential-change-required` | `admin.recover_account`                                               |                                                        |
| RISC `credential-compromise`              | `credential.changed` with `change_type = revoke` by an administrator  | Needs an explicit compromise flag (future)             |
| RISC `account-purged`                     | `entry.deleted` of an account                                         |                                                        |

CAEP `session-revoked` depends on the upstream token rework: with opaque tokens and RFC 7662 introspection, a receiver
can map the session uuid of the event to the tokens it holds. With JWT access tokens a receiver only knows the `sid`
claim, so the transmitter will wait for the opaque token format before it emits session revocations.

## Testing

- `server/lib/src/audit/tests.rs`: golden JSON, the event type names and the queue overflow counters.
- `server/lib/src/audit/diff.rs`: the derivation of credential and session events from entry changes.
- `server/lib/src/idm/server.rs`: authentication, session and credential events from the IDM server, entry lifecycle,
  membership and access denial events.
- `server/core/src/audit`: the webhook formats, retries, the file rotation, the configuration and the overflow of every
  buffer without blocking.
- `server/testkit/tests/testkit/audit_events_test.rs`: end-to-end over HTTP, with a webhook receiver and a JSON file
  sink: login failure and success, logout, password change, group membership change, an OAuth2 token issued and refused,
  and an access control denial, including the absence of secrets.
