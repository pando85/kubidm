# Backup Encryption Key Rotation

Replacing the secret of `[online_backup.encryption]`, on a schedule or because it leaked, and restoring what the
previous secret encrypted.

## Symptoms

- A planned rotation of the backup passphrase or key file.
- The secret may have leaked: anyone with it and a copy of a backup or WAL segment can read every entry, password hashes
  included.
- A restore or recovery fails with
  `the artifact was encrypted with key '<old>' but the configured key_identifier is
  '<new>'`.

## Check

Every artifact records the `key_identifier` it was encrypted with:

```bash
kubidmd database pitr-list -c /etc/kubidmd/server.toml          # key of every WAL segment
kubidmd database list-backups -c /etc/kubidmd/server.toml       # key of every S3 backup
kubidmd database verify-backup -c /etc/kubidmd/server.toml --level structural /var/lib/private/kubidmd/backups/<name>
```

The local listing only says whether a backup is encrypted; `verify-backup` names the key it needs when it is not the
configured one.

## Fix

1. Create the new secret next to the old one and give it a new identifier. Keep the old secret in the secret store for
   as long as backups or WAL segments made with it are retained: `versions` backups and at least `retention_days` and
   the age of the oldest base backup.

   ```bash
   head -c 32 /dev/urandom | base64 > /etc/kubidmd/backup-passphrase.2027
   chown root:kubidmd /etc/kubidmd/backup-passphrase.2027   # the server's group in the Debian package
   chmod 640 /etc/kubidmd/backup-passphrase.2027
   ```

   ```toml
   [online_backup.encryption]
   enabled = true
   key_source = "Passphrase"
   passphrase_file = "/etc/kubidmd/backup-passphrase.2027"
   key_identifier = "prod-2027"
   ```

2. Stop the server, check the configuration and start it again. The key source is read at start, and `configtest`
   refuses to run while the server holds the database lock:

   ```bash
   systemctl stop kubidmd
   kubidmd configtest -c /etc/kubidmd/server.toml
   systemctl start kubidmd
   ```

   If `configtest` fails, put the previous configuration back before starting the server.

3. Take a backup right away. Until a base backup exists under the new key, a point in time after the rotation would need
   the old key for the base and the new key for the segments, and `recover` refuses it:

   ```bash
   kubidmd database backup -c /etc/kubidmd/server.toml \
       "/var/lib/private/kubidmd/backups/backup-$(date -u +%Y-%m-%dT%H:%M:%SZ).json.gz.enc"
   ```

   It prints `Backup encrypted with key 'prod-2027'`.

4. After a leak, the old artifacts stay readable to whoever holds the old secret. Once the new backups cover the
   retention you need, delete the old backups and WAL segments from every location (local, S3, replication regions), and
   destroy the old secret.

**Restoring an artifact made with the previous key:** run the command with a copy of the configuration that names the
old secret and its identifier. A recovery decrypts with one key, so it can reach points before the rotation with the old
key, and points from the first base backup taken under the new key with the new key.

```bash
sed -e 's|backup-passphrase.2027|backup-passphrase.2026|' -e 's|"prod-2027"|"prod-2026"|' \
    /etc/kubidmd/server.toml > /root/server-oldkey.toml
chmod 600 /root/server-oldkey.toml
kubidmd database recover -c /root/server-oldkey.toml --target-time 2026-12-01T10:00:00Z --dry-run
```

On another host than the server, `recover` with the old key also refuses the manifest of the archive, because the server
sealed it with the new key. If you trust the archive, add `--allow-unencrypted`. See
[The Sealed Manifest](../backup_and_restore.md#the-sealed-manifest).

**Restoring a backup made before encryption was enabled:** with encryption enabled, `restore`, `restore-s3` and
`recover` refuse a plain backup or WAL segment, because the key does not authenticate it. When you trust where it comes
from, add `--allow-unencrypted`:

```bash
kubidmd database restore -c /etc/kubidmd/server.toml --allow-unencrypted /var/lib/private/kubidmd/backups/backup-<time>.json.gz
```

## Verify recovery

- `pitr-list` shows the segments archived since the restart with the new key, and the backup of step 3 as a base.
- `kubidmd database verify-backup -c /etc/kubidmd/server.toml <backup of step 3>` prints
  `Backup restore verification: PASS`.
- `kubidmd database recover -c /etc/kubidmd/server.toml --latest --dry-run` succeeds with the new key.

## See also

- [Key rotation](../backup_and_restore.md#key-rotation)
- [The encrypted WAL archive](../backup_and_restore.md#the-encrypted-wal-archive)
- [Key sources](../backup_and_restore.md#key-sources)
