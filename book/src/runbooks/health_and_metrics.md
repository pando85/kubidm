# Health Endpoints and Metrics

What to probe, what to scrape and what to alert on. The other runbooks start from the alerts below.

## Symptoms

- A load balancer or Kubernetes marks a node unhealthy or not ready.
- A Prometheus alert from the rules below fires.
- `/metrics` answers 404 or 401 and the scrape target is down.

## Check

The HTTPS listener (`bindaddress`, 8443 by default) serves these endpoints. Only `/metrics` can require a token:

| Endpoint       | Answers                                                             | Use for                                    |
| -------------- | ------------------------------------------------------------------- | ------------------------------------------ |
| `/healthz`     | `{"alive":true}`, always 200 while the process answers              | Liveness and startup probes                |
| `/readyz`      | 200 when the node may serve, 503 otherwise, with the reason as JSON | Readiness probe, load balancer health      |
| `/maintenance` | 200 with the maintenance `state` (`serving`, `fenced`, ...)         | Diagnostics, never as a probe              |
| `/status`      | `true`, legacy                                                      | Old monitors only                          |
| `/metrics`     | Prometheus text, only with `online_backup.metrics_endpoint = true`  | Backup, audit, SCIM and node state metrics |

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

Database health has **no Prometheus metric**: it is only in `/readyz`, as is the overall answer whether a node may
serve. Probe it with the blackbox exporter.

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
| `kubidm_replication_state`                                  | `state`                         | [Replication](replication.md)                             |
| `kubidm_replication_peers`                                  |                                 | [Replication](replication.md)                             |
| `kubidm_replication_peers_stale`                            |                                 | [Replication](replication.md)                             |
| `kubidm_replication_peers_foreign`                          |                                 | [Replication](replication.md)                             |
| `kubidm_maintenance_state`                                  | `state`                         | [Maintenance](maintenance.md)                             |
| `kubidm_time_bounded_check_last_success_timestamp_seconds`  |                                 | [Node state metrics](#node-state-metrics)                 |
| `kubidm_protecting_groups_missing`                          |                                 | [Node state metrics](#node-state-metrics)                 |
| `kubidm_protecting_groups_restored_total`                   |                                 | [Node state metrics](#node-state-metrics)                 |

The counters restart at 0 with the process: alert on them with `increase()`, if not said otherwise. The
`kubidm_scim_target_*` series only exist on the node with `scim_provisioning_node = true`.

### Node state metrics

Every node reports its own state, so scrape each node, not a load balancer in front of them. All are gauges, except
`kubidm_protecting_groups_restored_total`, and none names a peer.

- `kubidm_replication_state` has one series per `state`: 1 for the current one, 0 for the others. The states are those
  of `replication_state` in `/readyz`: `healthy`, `catching_up`, `degraded`, `refresh_required`, `refreshing` and
  `failed`, see [Replication](replication.md). A node without replication is `healthy`.
- `kubidm_replication_peers` counts the supplier peers, the nodes this node pulls from. It is 0 without replication, and
  on a node that others only pull from.
- `kubidm_replication_peers_stale` counts the supplier peers with no successful sync within the stale window (4 ×
  `task_poll_interval`, 1 minute by default), the foreign ones included.
- `kubidm_replication_peers_foreign` counts the supplier peers that answered from another domain. They never recover on
  their own.
- The three peer counts are missing when the node can't read its replication state, which it then reports as `failed`.
- `kubidm_maintenance_state` has one series per `state`, as `/maintenance` names them: `serving`, `draining`, `fenced`,
  `maintenance`, `recovering` and `failed`. It is independent of the replication state.
- `kubidm_time_bounded_check_last_success_timestamp_seconds` is the Unix time at which the node last succeeded in
  applying the temporary memberships that had started or ended. It checks every second, so the value follows the clock.
  It is 0 before the first success. It stops when the check or the change fails, and then an expired temporary
  membership may still count, or a new one not yet. Search the server log for `time bounded membership` to see why. In
  maintenance the node refuses writes, so it stops at the first membership that starts or ends: the alert below only
  fires on a serving node.
- `kubidm_protecting_groups_missing` is how many of the groups `idm_high_privilege`, `idm_all_persons` and
  `idm_all_accounts` are missing. It must be 0: without one of them, people can do more than before. The node checks
  every minute and restores a group from the recycle bin, after it has replicated from its suppliers. So a value that
  stays needs an operator. The log has an error with the word `SECURITY` that names the group. See
  [the groups that protect others](../developers/designs/missing_builtin_entries.md#groups-that-protect-others). The
  metric is left out until the first check succeeded, and a failed check keeps the last value.
- `kubidm_protecting_groups_restored_total` is a counter: how often this process restored one of these groups. After a
  restore, `kubidm_protecting_groups_missing` is 0 again, but check the changes that were made while the group was
  missing. A restore at the start is counted before the first scrape, where `increase()` doesn't see it, so the alert
  below compares the value itself. It fires until the node restarts.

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
   below expect the job `kubidm-readyz` to use `kubidm_ready`:

   ```yaml
   # blackbox.yml
   modules:
     kubidm_ready:
       prober: http
       http:
         valid_status_codes: [200]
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
           expr: kubidm_replication_state{state="degraded"} == 1
           for: 10m
         - alert: KubidmTimeBoundedCheckStale
           expr: >-
             time() - kubidm_time_bounded_check_last_success_timestamp_seconds > 60
             and on(instance) kubidm_maintenance_state{state="serving"} == 1
           for: 5m
         - alert: KubidmProtectingGroupMissing
           expr: kubidm_protecting_groups_missing > 0
           for: 5m
         - alert: KubidmProtectingGroupRestored
           expr: kubidm_protecting_groups_restored_total > 0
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
   replication states go to [Replication](replication.md), maintenance states to [Maintenance](maintenance.md). For
   `KubidmTimeBoundedCheckStale`, search the server log for `time bounded membership`: a
   `DatabaseLockAcquisitionTimeout` points to an overloaded node, a failed commit to its disk.

## Verify recovery

- `curl -sk -w '\n%{http_code}\n' https://idm.example.com:8443/readyz` prints `"serving_ready":"ready"` and `200`.
- Prometheus shows the `kubidm` target up and every rule above inactive.

## See also

- [Kubernetes probes](../integrations/kubernetes_probes.md)
- [Backup metrics](../backup_and_restore.md#backup-metrics)
- [Audit events](../audit_events.md#metrics)
- [Outbound SCIM provisioning](../integrations/scim_provisioning.md#status)
- [Monitoring the platform](../monitoring_the_platform.md)
