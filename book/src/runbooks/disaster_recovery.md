# Disaster Recovery from Total Loss

Rebuilding the server on a new host when the old host, its database and its local disks are gone.

## Symptoms

- The host, its volume or its data directory is lost or can not be trusted any more (hardware loss, ransomware,
  accidental deletion of the volume).
- Every node of a replicated deployment is lost. With one surviving node, refresh the others from it instead, see
  [Replication](replication.md).

## Check

What the rebuild needs, none of it from the old host:

| Item                                        | Where it must come from                                                                            |
| ------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `kubidmd` of the same `MAJOR.MINOR` series  | The image or package of the version that wrote the backups (`pitr-list` shows it)                  |
| `server.toml`                               | Configuration management or a copy outside the host                                                |
| The backup encryption secret                | The password manager or secret store holding `passphrase_file` or the key file                     |
| TLS certificate and key for the same origin | The certificate store, or a newly issued certificate for the same name                             |
| Base backups                                | `[online_backup.s3]`, a replication region, or an off-host copy of `online_backup.path`            |
| WAL archive (for point-in-time recovery)    | `[online_backup.wal_archive.s3]` or `[online_backup.s3]`, or an off-host copy of the WAL directory |

A WAL archive without S3 lives in the WAL directory next to the database and is lost with the host: only the base
backups that were copied off the host are left, and changes after the newest of them are lost. If the backup encryption
key was changed, bring its [previous keys](../backup_and_restore.md#previous-keys) too. Keep `domain` and `origin`
unchanged, or passkeys and OAuth2 clients stop working.

## Fix

1. Install the same `kubidmd` version series, and put `server.toml`, the secret and the TLS files in place with the
   permissions of the old host. Create the directories of `db_path`, `online_backup.path` and `wal_archive.local_path`,
   readable only by the server user.
2. Local copies only: put the copied backups into `online_backup.path` and the copied WAL directory at
   `wal_archive.local_path` (or next to `db_path` as `wal` by default). A copied `.archiver.lock` file does no harm.
3. Check the configuration and what is recoverable. With S3, these read the bucket directly:

   ```bash
   kubidmd configtest -c /etc/kubidmd/server.toml
   kubidmd database list-backups -c /etc/kubidmd/server.toml
   kubidmd database pitr-list -c /etc/kubidmd/server.toml
   kubidmd database recover -c /etc/kubidmd/server.toml --latest --dry-run
   ```

   The dry run proves that the secret opens every WAL segment it needs. When the primary bucket is gone too, add
   `--region <name>` to read a replication region's copy. When it refuses a plain backup or segment written before
   encryption was enabled, or a manifest that is [not sealed](../backup_and_restore.md#the-sealed-manifest) with the
   configured key, add `--allow-unencrypted` to the dry run and to step 4, if you trust the archive. When it notes that
   the manifest has no checksum of the base backup, step 4 may need `--allow-previous-key-base`, see the same section.

4. Rebuild the database:

   ```bash
   # With a WAL archive: the newest recoverable state
   kubidmd database recover -c /etc/kubidmd/server.toml --latest
   # Without one: the newest backup (S3 or local)
   kubidmd database restore-s3 -c /etc/kubidmd/server.toml --key backup-<time>.json.gz.enc
   kubidmd database restore -c /etc/kubidmd/server.toml /var/lib/private/kubidmd/backups/backup-<time>.json.gz.enc
   ```

   Exit code 0 is a success, 4 a success whose archive update is left to the server (do not run it again), and 3 a
   success that needs a backup at once (step 6). See [Restore and point-in-time recovery](restore_and_pitr.md#fix) for
   every exit code.

5. Start the server, then point DNS or the load balancer at the new host once `/readyz` answers 200:

   ```bash
   systemctl start kubidmd
   curl -sk -w '\n%{http_code}\n' https://idm.example.com:8443/readyz
   ```

6. Take a backup right away, so that the new host has a base of its own:

   ```bash
   kubidmd database backup -c /etc/kubidmd/server.toml \
       "/var/lib/private/kubidmd/backups/backup-$(date -u +%Y-%m-%dT%H:%M:%SZ).json.gz.enc"
   ```

7. Replicated deployments: rebuild one node this way, then join the others and refresh them from it, see
   [Replication](replication.md).

## Verify recovery

- `/readyz` answers 200 with `"serving_ready":"ready"`, and `kubidmd domain show` prints the old `domain_uuid`.
- Accounts changed shortly before the loss show their last change, and an existing user signs in with their existing
  credential and client.
- `kubidm_backup_last_success_timestamp_seconds` moves at the next scheduled backup, and `pitr-list` shows the backup of
  step 6 as a base.

## See also

- [Restore and point-in-time recovery](restore_and_pitr.md)
- [Restoring an encrypted backup](../backup_and_restore.md#restoring-an-encrypted-backup)
- [Recovering from a region](../backup_and_restore.md#recovering-from-a-region)
- [How the features combine](../backup_and_restore.md#how-the-features-combine)
