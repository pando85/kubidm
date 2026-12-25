# Audit Sink Down: Events Dropped or Failed

An audit sink (JSON file, OTLP or webhook) cannot keep up or cannot deliver, so audit events are being lost.

## Symptoms

- The `KubidmAuditEventsLost` alert fires: `kubidm_audit_events_dropped_total` or `kubidm_audit_events_failed_total`
  increases.
- The SIEM, log store or audit file stops receiving events while the server is in use.
- At shutdown the log says `Some audit events were not delivered before the server stopped`.

Audit delivery never blocks or fails a request: a sink that is down loses events, it does not slow logins down.

## Check

```bash
curl -sk -H "Authorization: Bearer $(cat /etc/kubidmd/metrics-token)" https://idm.example.com:8443/metrics \
    | grep '^kubidm_audit_events_'
```

The `sink` label says where events are lost:

| `sink`    | `dropped` grows when                                        | `failed` grows when                                       |
| --------- | ----------------------------------------------------------- | --------------------------------------------------------- |
| `queue`   | The central queue (16384 events) is full: server overloaded |                                                           |
| `json`    | `json.queue_capacity` is full: the disk is slow             | A write fails (disk full, permissions)                    |
| `webhook` | `webhook.queue_capacity` is full: the endpoint is slow/down | A batch was given up after `max_retries`, or was refused  |
| `otlp`    |                                                             | Not counted: the OpenTelemetry exporter retries by itself |
| `log`     |                                                             | An event could not be serialized (counted on every sink)  |

Then read the server log (`journalctl -u kubidmd`):

- Webhook:
  - `The audit webhook refused a batch` (with `status` and `attempt`).
  - `Failed to send a batch to the audit webhook` (network or TLS error).
  - `Gave up delivering a batch of audit events to the webhook`.
  - `The audit webhook bulk request had item errors` (`elastic_bulk` format).
- JSON file: `Failed to write an audit event: ...` or `Failed to flush the audit events: ...` on standard error.
- OTLP: errors of the OpenTelemetry exporter; check the collector at `otlp.endpoint`.

## Fix

1. **Webhook endpoint down or slow** (`status` 5xx, 408, 429, or a network error): these are retried `max_retries` times
   with backoff, then the batch is given up. Restore the endpoint; delivery resumes on its own with the next batch.
2. **Webhook refuses the batch** (any other 4xx, not retried): 401 or 403 means the credential in `authorization_file`
   is wrong or expired; 400 or 413 means a wrong `format` or a too large `batch_size`. Fix the file or `server.toml`,
   then **restart** the server: the `[audit]` section and the `authorization_file` are only read at startup, a reload
   does not apply them.
3. **JSON file**: free disk space or fix the permissions of the directory of `json.path`. Writing resumes with the next
   event.
4. **Sustained `dropped` with a healthy sink**: the sink is slower than the event rate. Raise `queue_capacity` (and for
   the webhook `batch_size`, lower `flush_interval_ms`), then restart.
5. **Backfill the gap.** Lost events are not replayed. With `log = true` (the default) every event is also in the server
   log under the target `kubidm::audit`: ship that part of the log for the incident window to the SIEM.

## Verify recovery

- `kubidm_audit_events_emitted_total{sink="<sink>"}` increases again, and `dropped` and `failed` stay flat over 10
  minutes.
- The SIEM or the audit file receives new events, for example the `auth.succeeded` event of a fresh login.

## See also

- [Audit events](../audit_events.md)
- [Health endpoints and metrics](health_and_metrics.md)
- [Monitoring the platform](../monitoring_the_platform.md)
