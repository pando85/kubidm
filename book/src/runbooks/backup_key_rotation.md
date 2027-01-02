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
- It fails with `no configured key opens it`, or with `needs more than one encryption key`.
- The server or `configtest` warns that `online_backup.encryption.previous_keys[0] can not be used`.

## Check

Every artifact records the `key_identifier` it was encrypted with:

```bash
kubidmd database pitr-list -c /etc/kubidmd/server.toml          # key of every WAL segment
kubidmd database list-backups -c /etc/kubidmd/server.toml       # key of every local and S3 backup
kubidmd database verify-backup -c /etc/kubidmd/server.toml --level structural /var/lib/private/kubidmd/backups/<name>
```

`verify-backup` proves that one of the configured keys opens the backup. Passphrases without a `key_identifier` are all
called `passphrase` in the listings.

## Fix

1. If you upgraded from 1.13.0-rc.7 or older and made no online backup since, make one before you change the key. Older
   versions didn't record the checksum of a base backup, and `recover` refuses such a base backup if only a previous key
   opens it, unless you add `--allow-previous-key-base`. The new backup only helps for targets after it: earlier ones
   still need the flag. With base backups in S3, wait for the scheduled online backup: a manual one is never a base
   there. See [The Sealed Manifest](../backup_and_restore.md#the-sealed-manifest).

2. Create the new secret next to the old one and give it a new identifier. Move the old key to the
   [previous keys](../backup_and_restore.md#previous-keys), with the `key_identifier` it had, or without one if it had
   none. They are only used to read old backups:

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

   [[online_backup.encryption.previous_keys]]
   key_source = "Passphrase"
   passphrase_file = "/etc/kubidmd/backup-passphrase.2026"
   key_identifier = "prod-2026"
   ```

   A passphrase from `KUBIDM_BACKUP_PASSPHRASE` has to move to a file: that variable is only read for the current key.

3. Stop the server, check the configuration and start it again. The key source is read at start, and `configtest`
   refuses to run while the server holds the database lock:

   ```bash
   systemctl stop kubidmd
   kubidmd configtest -c /etc/kubidmd/server.toml
   systemctl start kubidmd
   ```

   If `configtest` fails, put the previous configuration back before starting the server. A warning about a previous key
   doesn't stop the server, but correct it: you need that key to restore the old backups.

4. Take a backup right away. Until a base backup exists under the new key, a recovery to a time after the rotation needs
   both keys:

   ```bash
   kubidmd database backup -c /etc/kubidmd/server.toml \
       "/var/lib/private/kubidmd/backups/backup-$(date -u +%Y-%m-%dT%H:%M:%SZ).json.gz.enc"
   ```

   It prints `Backup encrypted with key 'prod-2027'`. With base backups in S3, a manual backup is never a base: there
   you need both keys until the next scheduled online backup.

5. Keep the old key in the configuration and in the secret store as long as backups or WAL segments made with it are
   kept: `versions` backups, and at least `retention_days` and the age of the oldest base backup. Once `list-backups`
   and `pitr-list` no longer show it in any location (also check with `--region`), remove it from `previous_keys`.
   Copies that you keep elsewhere need it too.

6. After a leak, the old artifacts stay readable to whoever holds the old secret. Once the new backups cover the
   retention you need, delete the old backups and WAL segments from every location (local, S3, replication regions), and
   destroy the old secret and remove it from `previous_keys`. Until then, somebody with the old secret who can write to
   the backup location can also make a backup that `restore` and `verify-backup` accept. `recover` refuses it, because
   the manifest lists another checksum. That only holds while the old key is not the current one: never swap the keys,
   as described below, for a key that leaked.

**Restoring an artifact made with a previous key:** put every key that it needs in `previous_keys` and run the command
as usual. A recovery works across any number of rotations:

```bash
kubidmd database recover -c /etc/kubidmd/server.toml --target-time 2026-12-01T10:00:00Z --dry-run
```

The dry run decrypts every WAL segment that it needs, and compares a local base backup with the checksum in the
manifest. It doesn't decrypt the base backup: check the one that it prints with `verify-backup`, or `verify-s3`.

If `recover` says that the base backup `is not the backup that the PITR manifest lists`, it was damaged or replaced. Use
the copy of a region with `--region`, or an earlier target. Check who can write to the backup location.

If `recover` says that the manifest `has no checksum` of the base backup, an older version made that base backup, and
only a previous key opens it. Somebody with that key could have replaced it. If you know that nobody did, add
`--allow-previous-key-base`. The dry run says beforehand if the checksum is missing.

If a key is missing, the error names it. If its secret is lost, you can only reach points that the other keys open:
before the rotation with the old key, and from the first base backup made with the new key on with the new key.

`recover` says that the manifest is not authenticated: on another host than the server, it has to be sealed with the
current key of the configuration. If the server changed its archive for the last time before the key was changed, use a
copy of the configuration with the old key as the current one, and the new key as a previous one.

**Never do this with a key that may have leaked**, unless you know that nobody changed the archive. `recover` then
accepts a manifest that somebody sealed with the leaked key, and restores what it lists. Otherwise:

1. Run `recover` with this copy. It seals the manifest with the old key.
2. Start the server on the same host, with the same WAL directory and the normal configuration. It recognises the
   manifest that the recovery wrote.
3. Take an online backup. The server then seals the manifest with the new key. Until then, other hosts still need the
   swapped keys.

See [The Sealed Manifest](../backup_and_restore.md#the-sealed-manifest).

**Going back to an older version:** versions without `previous_keys` ignore the setting without a warning. They go on
with their backups, and only restore what the current key opens.

**Restoring a backup made before encryption was enabled:** with encryption enabled, `restore`, `restore-s3` and
`recover` refuse a plain backup or WAL segment, because the key does not authenticate it. When you trust where it comes
from, add `--allow-unencrypted`:

```bash
kubidmd database restore -c /etc/kubidmd/server.toml --allow-unencrypted /var/lib/private/kubidmd/backups/backup-<time>.json.gz
```

## Verify recovery

- `pitr-list` shows the segments archived since the restart with the new key, and the backup of step 4 as a base (with
  base backups in S3, the next scheduled online backup).
- `kubidmd database verify-backup -c /etc/kubidmd/server.toml <backup of step 4>` prints
  `Backup restore verification: PASS`.
- `kubidmd database recover -c /etc/kubidmd/server.toml --latest --dry-run` succeeds with the new key.

## See also

- [Key rotation](../backup_and_restore.md#key-rotation)
- [The encrypted WAL archive](../backup_and_restore.md#the-encrypted-wal-archive)
- [Key sources](../backup_and_restore.md#key-sources)
