# Audit Events

Kubidm reports security relevant actions as structured audit events: authentications, sessions, credential changes,
account, group and entry changes, OAuth2 tokens, LDAP binds, access denials, approvals, delegation, time-bounded grants
and administrative actions. Each event is a JSON document with a stable event type, the actor, the target, the outcome,
the client address and the operation id of the request.

Events can be sent to the server log, to a JSON lines file or stdout, to an OpenTelemetry collector and to an HTTP
endpoint (a SIEM or log pipeline). The [design](developers/designs/audit_events.md) explains how the events are produced
and how they map to OpenID Shared Signals.

> [!NOTE]
>
> Delivery is best effort. Kubidm never slows down or refuses a login because a sink is slow or down: when a buffer is
> full, events are dropped and counted in the metrics. Monitor `kubidm_audit_events_dropped_total` and
> `kubidm_audit_events_failed_total`.

## Configuration

Add an `[audit]` section to `server.toml`. Without it, events are written to the server log only.

```toml
[audit]
# One line of JSON per event in the server log: info for a success, warn otherwise.
log = true

[audit.json]
# JSON lines appended to a file; unset or "-" writes to stdout.
path = "/data/audit/audit.jsonl"
# Rotate to audit.jsonl.1, .2, ... beyond this size, keeping max_files rotated files.
max_file_size_bytes = 104857600
max_files = 5
queue_capacity = 10000

[audit.otlp]
# OpenTelemetry log records over OTLP gRPC. Defaults to otel_grpc_endpoint.
enabled = true
endpoint = "http://otel-collector:4317"

[audit.webhook]
url = "https://siem.example.com/ingest"
# ndjson (default), json_array, splunk_hec, loki or elastic_bulk.
format = "ndjson"
# A file whose content is the Authorization header value, eg "Bearer <token>".
authorization_file = "/data/audit-webhook-token"
# Extra headers. Do not put secrets here: use authorization_file.
headers = { "X-Scope-OrgID" = "kubidm" }
batch_size = 100
flush_interval_ms = 1000
queue_capacity = 10000
max_retries = 3
timeout_ms = 10000
```

| Setting                      | Default              | Meaning                                                         |
| ---------------------------- | -------------------- | --------------------------------------------------------------- |
| `log`                        | `true`               | Write each event to the server log                              |
| `json.path`                  | stdout               | The file to append the events to, or `-` for stdout             |
| `json.max_file_size_bytes`   | 100 MiB              | Rotate the file once it would grow beyond this size             |
| `json.max_files`             | 5                    | Rotated files kept next to the file                             |
| `json.queue_capacity`        | 10000                | Events waiting to be written; more are dropped                  |
| `otlp.enabled`               | `true`               | Export the events as OpenTelemetry log records                  |
| `otlp.endpoint`              | `otel_grpc_endpoint` | The OTLP gRPC endpoint                                          |
| `webhook.url`                | (required)           | Where batches are POSTed                                        |
| `webhook.format`             | `ndjson`             | The request body format, see below                              |
| `webhook.authorization_file` | none                 | A file holding the `Authorization` header value                 |
| `webhook.headers`            | none                 | Extra request headers                                           |
| `webhook.batch_size`         | 100                  | The most events in one request                                  |
| `webhook.flush_interval_ms`  | 1000                 | How long a batch waits to fill before it is sent                |
| `webhook.queue_capacity`     | 10000                | Events waiting to be sent; more are dropped                     |
| `webhook.max_retries`        | 3                    | Retries of a batch after a network error, a 408, a 429 or a 5xx |
| `webhook.timeout_ms`         | 10000                | The timeout of one request                                      |

The JSON file is created readable by the server user only (mode 0600). The OTLP exporter uses the same
`OTEL_EXPORTER_OTLP_HEADERS` and `OTEL_SERVICE_NAME` as the [trace exporter](monitoring_the_platform.md).

### Environment variables

These variables override the `[audit]` section. The `KANIDM_` names work too.

| Variable                                  | Example                                    |
| ----------------------------------------- | ------------------------------------------ |
| `KUBIDM_AUDIT_LOG`                        | `false`                                    |
| `KUBIDM_AUDIT_JSON_PATH`                  | `/data/audit/audit.jsonl`, or `-` (stdout) |
| `KUBIDM_AUDIT_OTLP`                       | `true` (uses `KUBIDM_OTEL_GRPC_ENDPOINT`)  |
| `KUBIDM_AUDIT_WEBHOOK_URL`                | `https://siem.example.com/ingest`          |
| `KUBIDM_AUDIT_WEBHOOK_FORMAT`             | `splunk_hec`                               |
| `KUBIDM_AUDIT_WEBHOOK_AUTHORIZATION_FILE` | `/data/audit-webhook-token`                |

## Log volume

With `log = true` every audit event is one more line in the server log, next to the lines the server writes for each
request. A busy server writes a lot: a load test with 10 000 persons wrote a 1.7 GB server log.

The server writes its log to standard output and does not rotate it. Set the limit where the log is collected:

| Installation | Who keeps the log  | How to limit it                                                                                                                                 |
| ------------ | ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| Packages     | journald           | `SystemMaxUse=` in `/etc/systemd/journald.conf`                                                                                                 |
| Docker       | the logging driver | The default `json-file` driver never rotates: create the container with `--log-opt max-size=100m --log-opt max-file=5`                          |
| Kubernetes   | the kubelet        | `containerLogMaxSize` and `containerLogMaxFiles` of the kubelet. Old lines are soon gone, so ship the logs to a log store if you must keep them |

### A Dedicated Sink for Audit Events

To keep audit events apart from the server log, send them to their own sink and turn `log` off:

```toml
[audit]
log = false

[audit.json]
# The data directory of a container. With the Debian package use /var/lib/private/kubidmd/audit.jsonl.
path = "/data/audit.jsonl"
max_file_size_bytes = 104857600
max_files = 5
```

The server rotates this file itself. It takes up to `max_file_size_bytes` times `max_files + 1` on disk, here 600 MiB.
The directory of the file must exist. A [log shipper](#log-shippers) can follow the file, or use `[audit.webhook]` or
`[audit.otlp]` to send the events straight to another system. The settings are read at startup, so restart the server.

Never turn `log` off without another sink: the events are then kept nowhere. Without the copy in the server log, you
also can't [recover events a sink has lost](runbooks/audit_sink_down.md#fix) from it, so watch the [metrics](#metrics).

## Event schema

```json
{
  "schema_version": 1,
  "event_id": "a7d8c1a0-55a2-4a4f-9a51-0f0f6d1e2c11",
  "event_type": "auth.failed",
  "time": "2025-12-19T10:00:00Z",
  "node_id": "9f0a3c2e-1b7d-4c1e-8f43-2a6c5d4e3b21",
  "opid": "4c6e2b8a-7d3f-4e1a-9b5c-0d2e8f7a6b54",
  "outcome": "failure",
  "reason": "Account is temporarily locked",
  "actor": { "kind": "person", "uuid": "…", "spn": "alice@example.com" },
  "target": { "kind": "person", "uuid": "…", "name": "alice@example.com" },
  "source": { "protocol": "https", "ip": "192.0.2.10", "user_agent": "Mozilla/5.0 …" },
  "details": { "auth_method": "password" }
}
```

- `schema_version` changes only when a field is renamed, removed or changes meaning. New optional fields and new event
  types can appear at any time: ignore what you do not know.
- `event_id` is unique. A webhook batch retried after a lost response can arrive twice: deduplicate on it.
- `opid` is the operation id of the request, also returned in the `X-KUBIDM-OPID` response header and present on the
  request's log lines and traces.
- `node_id` is the server uuid of the node that emitted the event. Events are not replicated: in a cluster, configure
  the sink on every node.
- `outcome` is `success`, `failure` or `denied`. `reason` explains a failure or a denial; it never contains user input.
- `actor` is who acted (`kind`, `uuid`, `spn`, and for a login session `session_id`, `auth_method`, `auth_strength`);
  `target` is what the action applied to (`kind`, `uuid`, `name`).
- `source.protocol` is `https`, `ldap`, `admin_socket`, `replication` or `internal`; `source.ip` is the client address
  after the trusted proxy headers.

Events never contain passwords, password hashes, TOTP seeds, backup codes, passkey material, session or API tokens, or
OAuth2 tokens. They do contain personal data (account names, client addresses, user agents): protect and retain the
sink's data accordingly.

### Event types

| Event type                    | Meaning                                                                                                                                   |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `auth.succeeded`              | An authentication succeeded. `details.auth_method`, `auth_strength`, `session_id`                                                         |
| `auth.failed`                 | An authentication failed or was denied (wrong credential, soft lock, expired account)                                                     |
| `session.created`             | A login issued a session. `details.session_id`, `session_scope`, `expires_at`                                                             |
| `session.privilege_elevated`  | A reauthentication elevated a session                                                                                                     |
| `session.revoked`             | A user or OAuth2 session was ended (logout, administrator)                                                                                |
| `session.expired`             | A session was removed after its expiry                                                                                                    |
| `credential.changed`          | A credential was created, updated, revoked or deleted. `details.credential_type`, `change_type`, `credential_id`, `label`                 |
| `account.enabled`             | An account became valid again (expiry removed or moved to the future, valid-from reached)                                                 |
| `account.disabled`            | An account was locked or expired                                                                                                          |
| `account.validity_changed`    | The valid-from or expiry of an account changed                                                                                            |
| `entry.created`               | An entry (person, service account, group, OAuth2 client, ...) was created                                                                 |
| `entry.modified`              | An entry changed. `details.attributes` lists the changed attribute names, never their values                                              |
| `entry.deleted`               | An entry was deleted                                                                                                                      |
| `group.member_added`          | Members were added to a group. `target` is the group, `details.members_added` the member uuids                                            |
| `group.member_removed`        | Members were removed from a group. `details.members_removed` the member uuids                                                             |
| `oauth2.token_issued`         | The token endpoint issued tokens. `details.client_id`, `grant_type`, `scopes`, `session_id`, `expires_at`                                 |
| `oauth2.token_refreshed`      | A refresh token grant issued new tokens                                                                                                   |
| `oauth2.token_denied`         | The token endpoint refused a request. `reason` is the OAuth2 error code                                                                   |
| `oauth2.consent_granted`      | A user consented to the scopes of an OAuth2 client                                                                                        |
| `ldap.bind`                   | A non anonymous LDAP bind succeeded or failed                                                                                             |
| `radius.auth`                 | The RADIUS module read the RADIUS credential of an account, or was refused it                                                             |
| `access.denied`               | Access control refused a create, modify or delete. `details.action`                                                                       |
| `policy.decision`             | A sign-in policy denied a sign-in or a token request. `details.policy`, `reason` = the unmet requirements                                 |
| `approval.action`             | An approval policy or request changed, or a member without an approval was found. `details.action`, `details.policy`                      |
| `access_review.action`        | An [access review](access_control/access_reviews.md) was defined, decided on or closed. `details.action`, `policy` (its name)             |
| `delegation.granted`          | A delegated administration grant was created                                                                                              |
| `delegation.revoked`          | A delegated administration grant was removed                                                                                              |
| `grant.scheduled`             | A time-bounded group membership was granted from a future time                                                                            |
| `grant.started`               | A time-bounded group membership became active                                                                                             |
| `grant.expired`               | A time-bounded group membership ended                                                                                                     |
| `grant.revoked`               | A time-bounded group membership was revoked before its end                                                                                |
| `admin.recover_account`       | The admin socket reset the credentials of an account                                                                                      |
| `admin.maintenance`           | An admin socket command that changes the server ran. `details.action`                                                                     |
| `backup.completed`            | An online backup finished or failed                                                                                                       |
| `restore.completed`           | A restore finished or failed. `details.extra.method` is `file`, `s3` or `pitr`                                                            |
| `scim.provisioning_completed` | An [outbound SCIM provisioning](integrations/scim_provisioning.md) pass changed a target or failed. `details.extra` counts the operations |

`credential_type` is one of `password`, `passkey`, `attested_passkey`, `totp`, `backup_codes`, `security_key`,
`application_password`, `api_token` and `unix_password`. `auth_strength` is `none`, `single_factor`, `multi_factor`,
`phishing_resistant` or `phishing_resistant_hardware`.

If somebody comes back from an identity provider with a
[sign-in button](integrations/oauth2_federation.md#sign-in-buttons) and no single account is linked, nobody is known.
Then `auth.failed` has no `actor`, `target` is the provider, and `details.extra.subject` is the subject at the provider.
The server never creates or links an account for it.

Entry, group and account events report the changes made by users and administrators, not the server's own internal
writes. The [design](developers/designs/audit_events.md#catalogue) lists the `details.action` values and the reporting
rules.

The events are not a sync channel: delivery is best effort. To keep an external system (for example OpenFGA) in sync
with groups and accounts, use outbound SCIM.

## Metrics

When the [metrics endpoint](backup_and_restore.md) is enabled (`online_backup.metrics_endpoint = true`), `/metrics`
reports:

| Metric                              | Labels                                             | Meaning                                  |
| ----------------------------------- | -------------------------------------------------- | ---------------------------------------- |
| `kubidm_audit_events_emitted_total` | `sink` = `queue`, `log`, `json`, `otlp`, `webhook` | Events queued, or delivered by the sink  |
| `kubidm_audit_events_dropped_total` | `sink`                                             | Events dropped because a buffer was full |
| `kubidm_audit_events_failed_total`  | `sink`                                             | Events the sink failed to deliver        |

For `otlp`, `emitted` counts the events handed to the OpenTelemetry exporter, which batches and sends them itself.

An alert on drops:

```yaml
- alert: KubidmAuditEventsLost
  expr: increase(kubidm_audit_events_dropped_total[10m]) > 0 or increase(kubidm_audit_events_failed_total[10m]) > 0
  labels:
    severity: warning
```

## SIEM examples

### Grafana Loki

The `loki` format sends a push request with one stream per event type and outcome, labelled `service_name="kubidm"`,
`source="audit"`, `event_type` and `outcome`.

```toml
[audit.webhook]
url = "http://loki:3100/loki/api/v1/push"
format = "loki"
# Multi-tenant Loki only.
headers = { "X-Scope-OrgID" = "security" }
```

```logql
{service_name="kubidm", event_type="auth.failed"} | json | line_format "{{.actor_spn}} from {{.source_ip}}: {{.reason}}"
```

### Elasticsearch / OpenSearch

The `elastic_bulk` format sends a bulk request of `create` actions and adds `@timestamp` to each document, so it works
with an index or a data stream named in the URL.

```toml
[audit.webhook]
url = "https://elasticsearch:9200/logs-kubidm.audit-default/_bulk"
format = "elastic_bulk"
# The file contains: ApiKey <base64 api key>
authorization_file = "/data/elastic-api-key"
```

Item errors in the bulk response count the whole batch as failed. A bulk response larger than 8 MiB is not checked,
which is logged: add `?filter_path=errors` to the URL to keep it small.

### Splunk HTTP Event Collector

The `splunk_hec` format wraps each event in a HEC envelope with `time`, `host` (the node id), `source = "kubidm"` and
`sourcetype = "kubidm:audit"`.

```toml
[audit.webhook]
url = "https://splunk:8088/services/collector/event"
format = "splunk_hec"
# The file contains: Splunk <HEC token>
authorization_file = "/data/splunk-hec-token"
```

```spl
sourcetype="kubidm:audit" event_type="auth.failed" | stats count by actor.spn, source.ip
```

### Log shippers

Vector, Fluent Bit or the OpenTelemetry Collector can tail the JSON file (`[audit.json]`) or receive the OTLP records
(`[audit.otlp]`). The file sink keeps working while the network is down, until the disk is full, which makes it the most
robust choice for a local shipper.
