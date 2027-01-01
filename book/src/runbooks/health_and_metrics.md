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
curl -sk -H "Authorization: Bearer $(cat /etc/kubidmd/metrics-token)" https://idm.example.com:8443/metrics
# On the node: exit 0 when /healthz answers with a 2xx status, 1 otherwise (liveness only).
kubidmd scripting healthcheck -c /etc/kubidmd/server.toml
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
| `kubidm_replication_peers_refusing`                         |                                 | [Replication](replication.md#every-supplier-refuses)      |
| `kubidm_replication_peers_outdated`                         |                                 | [Replication](replication.md)                             |
| `kubidm_maintenance_state`                                  | `state`                         | [Maintenance](maintenance.md)                             |
| `kubidm_time_bounded_check_last_success_timestamp_seconds`  |                                 | [Node state metrics](#node-state-metrics)                 |
| `kubidm_protecting_groups_missing`                          |                                 | [Node state metrics](#node-state-metrics)                 |
| `kubidm_protecting_groups_last_restore_timestamp_seconds`   |                                 | [Node state metrics](#node-state-metrics)                 |
| `kubidm_builtin_groups_in_conflict`                         |                                 | [Node state metrics](#node-state-metrics)                 |

The counters restart at 0 with the process: alert on them with `increase()`. The `kubidm_scim_target_*` series only
exist on the node with `scim_provisioning_node = true`.

### Node state metrics

Every node reports its own state, so scrape each node, not a load balancer in front of them. All are gauges, and none
names a peer.

- `kubidm_replication_state` has one series per `state`: 1 for the current one, 0 for the others. The states are those
  of `replication_state` in `/readyz`: `healthy`, `catching_up`, `degraded`, `refresh_required`, `refreshing` and
  `failed`, see [Replication](replication.md). A node without replication is `healthy`.
- `kubidm_replication_peers` counts the supplier peers, the nodes this node pulls from. It is 0 without replication, and
  on a node that others only pull from.
- `kubidm_replication_peers_stale` counts the supplier peers with no successful sync within the stale window (4 ×
  `task_poll_interval`, 1 minute by default), those that are foreign, outdated or refuse to send their changes included.
- `kubidm_replication_peers_foreign` counts the supplier peers that answered from another domain. They never recover on
  their own.
- `kubidm_replication_peers_refusing` counts the supplier peers that refuse to send their changes, because one of the
  two servers missed changes for too long. They never recover on their own. If it equals `kubidm_replication_peers`, the
  node is probably out of date and still signs people in, see
  [Every supplier refuses](replication.md#every-supplier-refuses). A peer that only can't be reached is not counted.
- `kubidm_replication_peers_outdated` counts the supplier peers whose changes this node refuses, because they missed
  changes of another server for too long. Most likely the peer must be refreshed, and not this node, see
  [The supplier has missed changes](replication.md#the-supplier-has-missed-changes). The node stays ready. A restart of
  this node can set the count back to 0 although nothing was repaired.
- The five peer counts are missing when the node can't read its replication state, which it then reports as `failed`.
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
  stays needs an operator, within 7 days: then the group leaves the recycle bin. The log has an error with the word
  `SECURITY` that names the group. See
  [the groups that protect others](../developers/designs/missing_builtin_entries.md#groups-that-protect-others). The
  metric is left out until the first check succeeded, and a failed check keeps the last value.
- `kubidm_protecting_groups_last_restore_timestamp_seconds` is when this process last restored one of these groups, 0 if
  it never did. After a restore, `kubidm_protecting_groups_missing` is 0 again, but check the changes that were made
  while the group was missing. The alert below ends by itself after a day.
- `kubidm_builtin_groups_in_conflict` is how many built-in groups are in the recycle bin because two servers made
  changes that conflict. The people in them lack their rights. Revive them within 7 days, see
  [Changes that don't fit together](replication.md#changes-that-dont-fit-together). Each start logs their names.

### State of a server for its operators

**Admin > This server** in the web interface shows what is wrong with a server, what to do about it, and the state of
its maintenance, database, replication, backups, audit events and SCIM targets. It changes nothing.

- It is what the server that answers knows about itself, and its UUID is on the page. With more than one server, open
  the page on each. Behind a load balancer, the next page can come from another one.
- What the server can't tell is shown as not known, and the top of the page counts it. This never means that all is
  well.
- It needs a member of `domain_admins`, as below. The SCIM targets also need the right to read them, which
  `idm_scim_provisioning_admins` have. Without it, the page says that you can't see any.
- Whoever may do that also sees the last error of a target, which can have its address.

For programs, three endpoints tell more about one server than the public ones, to members of `domain_admins` only.
`system_admins` are members of it by default, `idm_admins` are not. Everyone else gets 403.

| Endpoint                            | Answers                                                                                        |
| ----------------------------------- | ---------------------------------------------------------------------------------------------- |
| `GET /v1/server_status/backup`      | Last backup and verification for each place, WAL archive, next run                             |
| `GET /v1/server_status/audit`       | For each audit sink, the events delivered and lost since the server started                    |
| `GET /v1/server_status/replication` | The replication state, and when this server last had all changes of each partner it pulls from |

- Each answer is only about the server that gives it, and has its `server_uuid`. Behind a load balancer, the next answer
  can come from another one.
- They read what the server has in memory. They don't ask S3, an audit sink or a partner.
- A `state` says when something is not known: `none_known` for a backup, `no_events_yet` for an audit sink. An audit
  sink of the kind `log` or `otlp` is at best `handed_over`, as nothing tells the server whether the events arrived.
- A backup is `overdue` if the next one should have ended an hour ago, also if there never was one, and the WAL archive
  after three missed intervals, at least 10 minutes.
- A replication partner can be `behind`: it answers, but doesn't hand over its changes. One of the two servers missed
  changes for too long. `/readyz` and `/metrics` count such a partner as stale after 4 × `task_poll_interval`.
- They don't have addresses or paths. The partners have numbers instead, and the log of the server says when it starts
  which is which: `Replication partner 1 of the status of this server is ...`. The numbers stay the same as long as the
  replication configuration does: they follow the alphabetical order of the addresses that the server pulls from. The
  line has the level `info`.
- A backup is `unknown` if its time is in the future, because a clock was wrong. It is also `unknown`, with
  `maybe_of_another_server`, if the server found it when it started and knows of none that it made itself. To avoid
  that, give each server its own directory, or its own `path_prefix` in S3.

A read-only API token of a service account in `domain_admins` is enough, but keep in mind what else that group may do.
For monitoring, prefer `/metrics`.

## Fix

1. Enable the metrics endpoint with a token, then restart the server (the token file is read at start, and a missing or
   empty file fails the start):

   ```toml
   [online_backup]
   metrics_endpoint = true
   metrics_token_file = "/etc/kubidmd/metrics-token"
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
         - alert: KubidmAllSuppliersRefuse
           expr: >-
             kubidm_replication_peers_refusing > 0
             and kubidm_replication_peers_refusing == kubidm_replication_peers
         - alert: KubidmSupplierOutdated
           expr: kubidm_replication_peers_outdated > 0
           for: 5m
         - alert: KubidmTimeBoundedCheckStale
           expr: >-
             time() - kubidm_time_bounded_check_last_success_timestamp_seconds > 60
             and on(instance) kubidm_maintenance_state{state="serving"} == 1
           for: 5m
         - alert: KubidmProtectingGroupMissing
           expr: kubidm_protecting_groups_missing > 0
           for: 5m
         - alert: KubidmProtectingGroupRestored
           expr: time() - kubidm_protecting_groups_last_restore_timestamp_seconds < 24 * 3600
         - alert: KubidmBuiltinGroupInConflict
           expr: kubidm_builtin_groups_in_conflict > 0
           for: 5m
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

4. When an alert fires, follow the runbook of the table above. `KubidmAllSuppliersRefuse` means that a server signs
   people in with old data, also people who were deleted elsewhere, and `/readyz` still answers 200: act on it at once,
   see [Every supplier refuses](replication.md#every-supplier-refuses). `KubidmSupplierOutdated` is about another
   server: a supplier of this node can still have accounts and sessions that were deleted, see
   [The supplier has missed changes](replication.md#the-supplier-has-missed-changes). For `KubidmNotReady`, read the
   `message` of `/readyz`: replication states go to [Replication](replication.md), maintenance states to
   [Maintenance](maintenance.md). For `KubidmTimeBoundedCheckStale`, search the server log for
   `time bounded membership`: a `DatabaseLockAcquisitionTimeout` points to an overloaded node, a failed commit to its
   disk.

## Verify recovery

- `curl -sk -w '\n%{http_code}\n' https://idm.example.com:8443/readyz` prints `"serving_ready":"ready"` and `200`.
- Prometheus shows the `kubidm` target up and every rule above inactive.

## See also

- [Kubernetes probes](../integrations/kubernetes_probes.md)
- [Backup metrics](../backup_and_restore.md#backup-metrics)
- [Audit events](../audit_events.md#metrics)
- [Outbound SCIM provisioning](../integrations/scim_provisioning.md#status)
- [Monitoring the platform](../monitoring_the_platform.md)
