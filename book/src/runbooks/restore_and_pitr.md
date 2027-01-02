# Restore and Point-in-Time Recovery

Putting the database back to an earlier state on the same host: after a bad change, a damaged database, or a lost
database file with the backup directory and the WAL directory still in place. For a lost host, see
[Disaster recovery](disaster_recovery.md).

## Symptoms

- Data was deleted or changed by mistake and must be brought back.
- The server refuses to start because the database is damaged, or the database file is gone.
- `kubidmd database verify` reports errors that a reindex does not fix.

## Check

1. Decide the target first: the newest state (`--latest`), a moment before the mistake (`--target-time`), or the exact
   transaction (`--target-cid`). With WAL archiving, prefer `recover` over `restore`: `restore` puts back one backup and
   marks every change after it as abandoned, so a later recovery can not reach those changes any more.
2. See what can be reached. Both commands may run next to the server:

   ```bash
   kubidmd database list-backups -c /etc/kubidmd/server.toml
   kubidmd database pitr-list -c /etc/kubidmd/server.toml
   ```

   `pitr-list` prints the server uuid, the base backups with their watermarks, the WAL segments, the gaps, the abandoned
   history and the `Recoverable window`. A target inside a gap or before the first base is refused.

3. Dry-run the recovery. It reads, decrypts and checks every segment up to the target and prints the `Result`, the time
   of the last transaction it would replay, and the `Result CID`, the change identifier of that transaction. It changes
   nothing:

   ```bash
   kubidmd database recover -c /etc/kubidmd/server.toml --target-time 2026-01-15T10:30:00Z --dry-run
   ```

   ```text
   Result:       2026-01-15T10:29:58.123456789Z
   Result CID:   1768472998123456789-<server uuid> (for --target-cid)
   ```

   A CID is `<nanoseconds since the Unix epoch>-<server uuid>`. Pass the `Result CID` to `--target-cid` as printed to
   recover up to and including exactly that transaction. `pitr-list` prints the ends of the recoverable window as CIDs
   too, on its `As --target-cid` line.

## Fix

1. Stop the server: `restore` and `recover` refuse to run while a server holds the database lock (the `.klock` file next
   to the database) or the WAL directory, and exit 1 without changing anything.

   ```bash
   systemctl stop kubidmd
   ```

2. Copy the data directory aside: the database, the WAL directory and the local backup directory. A restore or recovery
   records the history after its target as abandoned in the archive, and this copy is the only way back if the wrong
   target was chosen.

   This page uses the directory of the Debian package, `/var/lib/private/kubidmd`. Yours is the directory of `db_path`:
   `/var/lib/private/kubidm` with the other systemd units. `/var/lib/kubidmd` is only a symbolic link to it, and a copy
   of the link holds no data. The database is `kanidm.db` instead of `kubidm.db` after a migration from Kanidm.

   ```bash
   mkdir /var/lib/private/kubidmd.before-restore &&
   cp -a /var/lib/private/kubidmd/. /var/lib/private/kubidmd.before-restore/ &&
   cmp /var/lib/private/kubidmd/kubidm.db /var/lib/private/kubidmd.before-restore/kubidm.db &&
   echo "The copy is complete"
   ```

   Go on only when it prints `The copy is complete`. If `mkdir` says that the directory exists, there is an older copy:
   take another name. If the database file is gone, `cmp` fails: check with `ls` that the copy holds the rest. Copy
   `online_backup.path` and the `local_path` of the WAL archive the same way when they are in other directories.

3. Recover to the target, or restore a single backup:

   ```bash
   # Point-in-time recovery (WAL archiving enabled)
   kubidmd database recover -c /etc/kubidmd/server.toml --target-time 2026-01-15T10:30:00Z
   kubidmd database recover -c /etc/kubidmd/server.toml --target-cid <nanoseconds>-<server uuid>
   kubidmd database recover -c /etc/kubidmd/server.toml --latest

   # One backup (no WAL archiving, or deliberately this state)
   kubidmd database verify-backup -c /etc/kubidmd/server.toml /var/lib/private/kubidmd/backups/<name>
   kubidmd database restore -c /etc/kubidmd/server.toml /var/lib/private/kubidmd/backups/<name>
   ```

   When the database file is missing, the log shows `SQLite Error ... no such table: id2entry` once while the new
   database is created: that is expected.

   When this version can't load the database, for example because a newer one wrote it, both commands put a new file in
   its place and keep the old one as `<database>.replaced-<time>`. They print that name.

   With backup encryption enabled, the commands refuse a plain (unencrypted) backup or WAL segment, such as one written
   before encryption was turned on, and exit 1 without changing anything. The error says
   `A plain backup is not authenticated by the encryption key` or
   `segment <name> is not encrypted although backup
   encryption is enabled`. When you trust where the artifact comes
   from, run the same command again with `--allow-unencrypted`. The same flag accepts an archive whose manifest is
   [not sealed](../backup_and_restore.md#the-sealed-manifest) with the configured key.

   `recover` also refuses a base backup that only a previous key opens, if the manifest `has no checksum` of it because
   an older version made it. Somebody with that key could have replaced it. If you know that nobody did, add
   `--allow-previous-key-base`.

   When the error says that a backup of the database is running, wait for it to end and run the command again.

4. Read the exit code before doing anything else:

   | Exit code | Meaning                                                                                                     | Next step                                                                                                |
   | --------- | ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------- |
   | 0         | Restored or recovered, abandoned history recorded                                                           | Step 5                                                                                                   |
   | 1         | Failed. Unless the error says the database WAS restored, nothing changed                                    | Read the error; it may ask for `--allow-unencrypted`, `--allow-previous-key-base`, a reindex or a target |
   | 2         | The command line could not be parsed (a missing target, a malformed CID); nothing changed                   | Fix the command                                                                                          |
   | 3         | Restored, but the abandoned history could not be recorded in the archive nor handed to the server           | Step 5, then take a backup at once (step 6)                                                              |
   | 4         | Restored; the archive could not be updated (S3 down), the server records the abandoned history at its start | Step 5. Do not restore again                                                                             |

5. In a replicated deployment, set the `[replication."repl://..."]` sections to `allow-pull` first if the restored
   content is more than 7 days old. This also goes for a copy or snapshot of the data volume. Otherwise the server can
   replace the restored content with the content of another server, see
   [Restoring Old Content](../backup_and_restore.md#restoring-old-content-in-a-replicated-deployment).

   Start the server and check its log for `WAL ARCHIVE HOLE`:

   ```bash
   systemctl start kubidmd
   journalctl -u kubidmd --since -5m | grep -E 'WAL ARCHIVE HOLE|ERROR'
   ```

6. Take a backup, so that the recovered state is a base for later recoveries (required after exit code 3 or a
   `WAL ARCHIVE HOLE`):

   ```bash
   kubidmd database backup -c /etc/kubidmd/server.toml \
       "/var/lib/private/kubidmd/backups/backup-$(date -u +%Y-%m-%dT%H:%M:%SZ).json.gz.enc"
   ```

When the result is wrong (the target was too early or too late), stop the server, put the copy of step 2 back, and
recover again. Recovering a second time without the copy can only reach the states the archive still considers live.

Move the whole current directory away first, and never copy the old files over the current ones. A `-wal` file of the
wrong database that stays there would be written into the old one:

```bash
systemctl stop kubidmd &&
mv -T /var/lib/private/kubidmd /var/lib/private/kubidmd.wrong-target &&
mkdir /var/lib/private/kubidmd &&
cp -a /var/lib/private/kubidmd.before-restore/. /var/lib/private/kubidmd/ &&
cmp /var/lib/private/kubidmd.before-restore/kubidm.db /var/lib/private/kubidmd/kubidm.db &&
echo "The copy is back"
```

Use the real directory here too, not the link. If `mv` fails, nothing has changed. `Directory not empty` means that
`kubidmd.wrong-target` exists from an earlier try: take another name. `Device or resource busy` means that the directory
is a mount point: move everything in it, hidden files too, to another place, and go on with the `cp` line.

## Verify recovery

- `/readyz` answers 200 with `"serving_ready":"ready"`.
- The objects affected by the incident are back. For example `kubidm person get <name>` or
  `kubidm group list-members <group>` show the expected state, and objects created after the target do not exist.
- `kubidmd database pitr-list` lists the recovery under `Abandoned history` and shows a `Recoverable window` that
  continues after the recovered point once new changes are archived.

## See also

- [Point-in-time recovery](../backup_and_restore.md#point-in-time-recovery)
- [Recovering](../backup_and_restore.md#recovering)
- [Cost of WAL archiving](../performance.md#cost-of-kubidm-features): the default `open_segment_journal = "Commit"` cost
  about 37 % of the write rate in the load test, `Interval` about 10 %. What each setting can lose is in
  [What Can Be Lost](../backup_and_restore.md#what-can-be-lost).
- [Disaster recovery](disaster_recovery.md)
- [Backup failing](backup_failing.md)
