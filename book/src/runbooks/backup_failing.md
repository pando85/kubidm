# Backup Failing

Scheduled online backups, their verification or the WAL archive stopped succeeding.

## Symptoms

- `KubidmBackupFailing` or `KubidmBackupStale` fires: `kubidm_backup_failures_total` increased, or
  `kubidm_backup_last_success_timestamp_seconds` of a `destination` is older than the schedule allows.
- `KubidmBackupVerificationFailing` or `KubidmBackupVerificationCanNotRun` fires: the newest backup failed its scheduled
  full verification, or the verification could not run.
- `KubidmWalArchiveStale` fires, or `kubidm_backup_pitr_sync_failures_total` increases: WAL segments are not archived.
- The server log has `Online backup <path> failed | reasons: [...]` followed by `An online backup error occurred.`, and
  a `backup.completed` audit event with `"outcome":"failure"`.
- A `.invalid` or `.partial` file in the backup directory, or `WAL ARCHIVE HOLE` in the server log.

## Check

1. Read the metrics. Every destination is reported from the start, with `0` meaning "never":

   ```bash
   curl -sk -H "Authorization: Bearer $(cat /etc/kubidmd/metrics-token)" https://idm.example.com:8443/metrics \
       | grep '^kubidm_backup'
   ```

   `destination` is `local`, `s3` or `s3_region` (with `region`). Only the destinations whose failure series moved are
   broken.

2. Read the reason in the server log. The `reasons` list says what failed, for example
   `unable to create /var/lib/private/kubidmd/backups/.backup-<time>.json.gz.enc.partial: Permission denied`:

   ```bash
   journalctl -u kubidmd --since -1d | grep -E 'Online backup|online backup error|WAL ARCHIVE|Backup Verification'
   ```

3. List what the backup locations hold, and what point-in-time recovery can reach. Both commands can run next to the
   running server:

   ```bash
   kubidmd database list-backups -c /etc/kubidmd/server.toml
   kubidmd database pitr-list -c /etc/kubidmd/server.toml
   ```

   `pitr-list` exits non-zero when nothing is recoverable. Look at its `Gaps` and at the end of the
   `Recoverable window`.

| Cause in the log or metrics                                            | Fix    |
| ---------------------------------------------------------------------- | ------ |
| `Permission denied`, `No space left on device` on `online_backup.path` | Step 1 |
| S3 error (credentials, bucket, endpoint) for `s3` or `s3_region`       | Step 2 |
| Encryption key can not be obtained (passphrase file, key endpoint)     | Step 3 |
| Semantic validation error naming an entry                              | Step 4 |
| Verification `failed`                                                  | Step 4 |
| Verification `could not run` (scratch space too small)                 | Step 5 |
| `WAL ARCHIVE HOLE`, or a gap in `pitr-list`                            | Step 6 |

## Fix

1. **Local directory.** Give the server user write access to `online_backup.path` and free space for at least one more
   backup. A local backup is written to a hidden `.<name>.partial` file first; a leftover `.partial` is never counted
   and is removed by retention after the next good backup.
2. **S3.** Fix the credentials, bucket, endpoint or network. `kubidmd database list-backups` lists the bucket with the
   same configuration and shows the S3 error directly.
3. **Encryption key.** Make the `passphrase_file`, `KUBIDM_BACKUP_PASSPHRASE`, key file or key endpoint available to the
   server again. `kubidmd configtest -c /etc/kubidmd/server.toml` checks that the key source is usable; it needs the
   server stopped, since it refuses to run while the server holds the database lock. While the key can not be obtained,
   nothing is archived in plaintext: closed WAL segments wait in the WAL directory until it can.
4. **The backup itself is rejected.** An artifact that failed its post-write check is renamed `<name>.invalid` and kept
   for inspection. Run the full verification on the newest good backup and on the rejected one to see the reasons:

   ```bash
   kubidmd database verify-backup -c /etc/kubidmd/server.toml /var/lib/private/kubidmd/backups/<name>
   ```

   A semantic validation error names the entry that can not be loaded: the database needs repair, see
   [Database maintenance](../database_maintenance.md). Do not delete older backups while this lasts.
5. **Verification could not run.** It needs free space for the artifact plus about twice the database next to the
   database, or in `verify_temp_path`. Free space or point `verify_temp_path` at a larger private volume.
6. **WAL archive.** Once the cause is fixed, take a backup right away: a gap or `WAL ARCHIVE HOLE` is only bridged by a
   base backup taken after it. With local base backups, a manual backup into `online_backup.path` under an online backup
   name is a base, and it can run while the server is running:

   ```bash
   kubidmd database backup -c /etc/kubidmd/server.toml \
       "/var/lib/private/kubidmd/backups/backup-$(date -u +%Y-%m-%dT%H:%M:%SZ).json.gz.enc"
   ```

   Use `.json.gz` without encryption, `.json` with `compression = "NoCompression"`. The command exits non-zero when it
   did not write a verified backup, and prints `Point-in-time recovery base: yes` when the archive will use it. With S3
   base backups a manual backup is never a base: restart the server with a `schedule` that runs soon, or wait for the
   next scheduled backup.

## Verify recovery

- `kubidm_backup_last_success_timestamp_seconds` of every destination moved to the time of the new backup, and
  `kubidm_backup_failures_total` stays flat.
- The log has `Online backup verified` and, with WAL archiving, `Base backup indexed for point-in-time recovery`.
- `kubidmd database verify-backup -c /etc/kubidmd/server.toml <newest backup>` prints
  `Backup restore verification: PASS`.
- With WAL archiving, `kubidmd database pitr-list` shows the new base and a `Recoverable window` that ends a few
  `segment_interval_seconds` ago.

## See also

- [Backup metrics](../backup_and_restore.md#backup-metrics)
- [Backup integrity guarantees](../backup_and_restore.md#backup-integrity-guarantees)
- [What can be lost](../backup_and_restore.md#what-can-be-lost)
- [Health endpoints and metrics](health_and_metrics.md)
