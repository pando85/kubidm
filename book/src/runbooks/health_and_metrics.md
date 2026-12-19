# Health Endpoints and Metrics

What to probe, what to scrape and what to alert on. The other runbooks start from the alerts below.

## Symptoms

- A load balancer or Kubernetes marks a node unhealthy or not ready.
- A Prometheus alert from the rules below fires.
- `/metrics` answers 404 or 401 and the scrape target is down.

## Check

The HTTPS listener (`bindaddress`, 8443 by default) serves these endpoints. Only `/metrics` can require a token:

| Endpoint       | Answers                                                             | Use for                                 |
| -------------- | ------------------------------------------------------------------- | --------------------------------------- |
| `/healthz`     | `{"alive":true}`, always 200 while the process answers              | Liveness and startup probes             |
| `/readyz`      | 200 when the node may serve, 503 otherwise, with the reason as JSON | Readiness probe, load balancer health   |
| `/maintenance` | 200 with the maintenance `state` (`serving`, `fenced`, ...)         | Diagnostics, never as a probe           |
| `/status`      | `true`, legacy                                                      | Old monitors only                       |
| `/metrics`     | Prometheus text, only with `online_backup.metrics_endpoint = true`  | Backup, audit and outbound SCIM metrics |

There is no `/livez`: use `/healthz`. The fields of `/readyz` (`serving_ready`, `replication_state`, `database_health`,
`server_phase`, `peers`, `message`) are explained in [Kubernetes probes](../integrations/kubernetes_probes.md).

```bash
curl -sk https://idm.example.com:8443/healthz
curl -sk -w '\n%{http_code}\n' https://idm.example.com:8443/readyz
curl -sk https://idm.example.com:8443/maintenance
curl -sk -H "Authorization: Bearer $(cat /etc/kubidm/metrics-token)" https://idm.example.com:8443/metrics
# On the node: exit 0 when /healthz answers with a 2xx status, 1 otherwise (liveness only).
kubidmd scripting healthcheck -c /etc/kubidm/server.toml
```

Replication, maintenance and database health have **no Prometheus metric**: they are only in `/readyz`. Probe it with
the blackbox exporter.

The metric families, all served by `/metrics`:

| Metric                                                      | Labels                          | Runbook                                                   |
| ----------------------------------------------------------- | ------------------------------- | --------------------------------------------------------- |
| `kubidm_backup_last_success_timestamp_seconds`              | `destination`, `region`         | [Backup metrics](../backup_and_restore.md#backup-metrics) |
| `kubidm_backup_failures_total`                              | `destination`, `region`         | [Backup metrics](../backup_and_restore.md#backup-metrics) |
| `kubidm_backup_verification_last_success_timestamp_seconds` | `destination`                   | [Backup metrics](../backup_and_restore.md#backup-metrics) |
| `kubidm_backup_verification_failures_total`                 | `destination`                   | [Backup metrics](../backup_and_restore.md#backup-metrics) |
| `kubidm_backup_verification_errors_total`                   | `destination`                   | [Backup metrics](../backup_and_restore.md#backup-metrics) |
| `kubidm_backup_pitr_sync_last_success_timestamp_seconds`    |                                 | [Backup metrics](../backup_and_restore.md#backup-metrics) |
| `kubidm_backup_pitr_sync_failures_total`                    |                                 | [Backup metrics](../backup_and_restore.md#backup-metrics) |
| `kubidm_audit_events_emitted_total`                         | `sink`                          | [Audit sink down](audit_sink_down.md)                     |
| `kubidm_audit_events_dropped_total`                         | `sink`                          | [Audit sink down](audit_sink_down.md)                     |
| `kubidm_audit_events_failed_total`                          | `sink`                          | [Audit sink down](audit_sink_down.md)                     |
| `kubidm_scim_target_up`                                     | `target`                        | [SCIM target failing](scim_target_failing.md)             |
| `kubidm_scim_target_pending`                                | `target`                        | [SCIM target failing](scim_target_failing.md)             |
| `kubidm_scim_target_last_success_timestamp_seconds`         | `target`                        | [SCIM target failing](scim_target_failing.md)             |
| `kubidm_scim_target_operations_total`                       | `target`, `operation`, `result` | [SCIM target failing](scim_target_failing.md)             |

The counters restart at 0 with the process: alert on them with `increase()`. The `kubidm_scim_target_*` series only
exist on the node with `scim_provisioning_node = true`.

## Fix

1. Enable the metrics endpoint with a token, then restart the server (the token file is read at start, and a missing or
   empty file fails the start):

   ```toml
   [online_backup]
   metrics_endpoint = true
   metrics_token_file = "/etc/kubidm/metrics-token"
   ```

2. Scrape `/metrics` with the token (the scrape configuration is in
   [Backup metrics](../backup_and_restore.md#backup-metrics)), and probe `/readyz` with the blackbox exporter. The rules
   below expect the job `kubidm-readyz` to use `kubidm_ready` and the job `kubidm-replication` to use
   `kubidm_replication_clean`:

   ```yaml
   # blackbox.yml
   modules:
     kubidm_ready:
       prober: http
       http:
         valid_status_codes: [200]
         tls_config:
           ca_file: /etc/prometheus/kubidm-ca.pem
     kubidm_replication_clean:
       prober: http
       http:
         valid_status_codes: [200]
         fail_if_body_matches_regexp: ['"replication_state":"degraded"', '"foreign":[1-9]']
         tls_config:
           ca_file: /etc/prometheus/kubidm-ca.pem
   ```

3. Load alert rules. Tune the `for:` durations and thresholds to the backup schedule and to your paging policy:

   ```yaml
   groups:
     - name: kubidm
       rules:
         - alert: KubidmNotReady
           expr: probe_success{job="kubidm-readyz"} == 0
           for: 15m
         - alert: KubidmReplicationDegraded
           expr: probe_success{job="kubidm-replication"} == 0 and on(instance) probe_success{job="kubidm-readyz"} == 1
           for: 10m
         - alert: KubidmBackupStale
           expr: time() - kubidm_backup_last_success_timestamp_seconds > 26 * 3600
           for: 15m
         - alert: KubidmBackupFailing
           expr: increase(kubidm_backup_failures_total[1d]) > 0
         - alert: KubidmBackupVerificationFailing
           expr: increase(kubidm_backup_verification_failures_total[8d]) > 0
         - alert: KubidmWalArchiveStale
           expr: time() - kubidm_backup_pitr_sync_last_success_timestamp_seconds > 3 * 300
           for: 15m
         - alert: KubidmAuditEventsLost
           expr: >-
             increase(kubidm_audit_events_dropped_total[10m]) > 0
             or increase(kubidm_audit_events_failed_total[10m]) > 0
         - alert: KubidmScimTargetDown
           expr: kubidm_scim_target_up == 0
           for: 15m
         - alert: KubidmScimTargetStale
           expr: kubidm_scim_target_pending > 0 and time() - kubidm_scim_target_last_success_timestamp_seconds > 3600
           for: 15m
   ```

4. When an alert fires, follow the runbook of the table above. For `KubidmNotReady`, read the `message` of `/readyz`:
   replication states go to [Replication](replication.md), maintenance states to [Maintenance](maintenance.md).

## Verify recovery

- `curl -sk -w '\n%{http_code}\n' https://idm.example.com:8443/readyz` prints `"serving_ready":"ready"` and `200`.
- Prometheus shows the `kubidm` target up and every rule above inactive.

## See also

- [Kubernetes probes](../integrations/kubernetes_probes.md)
- [Backup metrics](../backup_and_restore.md#backup-metrics)
- [Audit events](../audit_events.md#metrics)
- [Outbound SCIM provisioning](../integrations/scim_provisioning.md#status)
- [Monitoring the platform](../monitoring_the_platform.md)
