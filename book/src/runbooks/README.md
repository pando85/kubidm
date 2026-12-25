# Runbooks

Step-by-step procedures for the incidents and routine operations of a Kubidm deployment. Each runbook lists the
symptoms, what to check (endpoints, metrics, logs), the commands that fix it, and how to verify the recovery. Commands
use the paths of the Debian package, such as `/etc/kubidmd/server.toml`, and `https://idm.example.com:8443`; replace
them with [your paths](../server_configuration.md#where-the-files-are) and origin, and run `kubidmd` commands as the
server user (in a container, through `docker exec` or `kubectl exec`).

Start with [Health endpoints and metrics](health_and_metrics.md): it lists what to monitor and which alert leads to
which runbook.

| Runbook                                                   | Use it when                                                       |
| --------------------------------------------------------- | ----------------------------------------------------------------- |
| [Health endpoints and metrics](health_and_metrics.md)     | Setting up monitoring and alerts                                  |
| [Backup failing](backup_failing.md)                       | Backups, their verification or the WAL archive stopped succeeding |
| [Restore and point-in-time recovery](restore_and_pitr.md) | Bringing the database back to an earlier state on the same host   |
| [Disaster recovery](disaster_recovery.md)                 | The host and its database are lost                                |
| [Backup encryption key rotation](backup_key_rotation.md)  | Replacing the backup secret, or restoring with the previous one   |
| [Replication](replication.md)                             | A replica is stale, `refresh_required`, or must be refreshed      |
| [Maintenance](maintenance.md)                             | Draining, fencing and resuming a node                             |
| [TLS rotation](tls_rotation.md)                           | Server certificates, client CA or replication certificates expire |
| [Audit sink down](audit_sink_down.md)                     | Audit events are dropped or can not be delivered                  |
| [SCIM target failing](scim_target_failing.md)             | Outbound SCIM provisioning is stuck                               |
| [Migrating from Kanidm](migrating_to_kubidm.md)           | Moving a Kanidm 1.12 deployment to Kubidm                         |
| [Upgrade Kubidm](upgrade_kubidm.md)                       | Moving between Kubidm versions                                    |
