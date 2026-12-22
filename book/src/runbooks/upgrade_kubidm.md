# Upgrade Kubidm

Moving a Kubidm server to a newer Kubidm release, and rolling back.

## Symptoms

- A planned upgrade to a new Kubidm release.
- The new version refuses to start, or starts and misbehaves.

## Check

```bash
kubidmd version
kubidmd domain show -c /etc/kubidm/server.toml            # note domain_uuid and domain_level
kubidmd domain upgrade-check -c /etc/kubidm/server.toml   # every item must be PASS
```

- Upgrade one `MAJOR.MINOR` series at a time (1.13 to 1.14, then 1.14 to 1.15), never skipping one. Read the release
  notes of every version you cross.
- A `FAIL` of `upgrade-check` lists the entries to fix first. A future upgrade with an open `FAIL` will fail.
- Downgrades are not possible: rolling back is restoring a backup with the old version.

## Fix

1. **Back up**, with the version that is running now, and keep the old binary or image:

   ```bash
   kubidmd database backup -c /etc/kubidm/server.toml /var/lib/kubidm/pre-upgrade.json.gz
   kubidmd database verify-backup -c /etc/kubidm/server.toml -l full /var/lib/kubidm/pre-upgrade.json.gz
   ```

2. **Replicated deployments**: upgrade every node in the same window. All nodes must run the same version. Don't use a
   new feature, such as storing [branding settings](../customising.md#branding-the-web-ui), until every node is
   upgraded: a node that doesn't know the new attributes stops receiving all replicated changes.
3. **Stop** the server (`systemctl stop kubidmd`), install the new binary, then check the configuration with it:

   ```bash
   kubidmd configtest -c /etc/kubidm/server.toml
   ```

4. **Start** it (`systemctl start kubidmd`). The startup migrations, including raising the domain level, run in one
   transaction: if they fail nothing is changed and the old version still starts on the database. Allow a long startup
   for a reindex (startup probe or systemd timeout). Never run `kubidmd domain raise` or `kubidmd domain remigrate`
   unless a project member asks you to.
5. **Check** that it serves: `/readyz` answers 200, and `kubidmd domain show` prints the same `domain_uuid` and a
   `domain_level` equal or higher than before. Then upgrade the next node.
6. **Take a new backup right after the upgrade.** A server only restores base backups written by its own version series:
   after the upgrade the earlier bases are listed by `kubidmd database pitr-list` as
   `(another version, not restorable by this one)`, so nothing after the upgrade is recoverable until a new base exists.
   With local base backups, write it into `online_backup.path` under an online backup name, which makes it a PITR base:

   ```bash
   kubidmd database backup -c /etc/kubidm/server.toml \
       "/var/lib/kubidm/backups/backup-$(date -u +%Y-%m-%dT%H:%M:%SZ).json.gz"
   ```

   With S3 base backups a manual backup is never a base: the first scheduled online backup after the upgrade is.

**Rollback** (the new version started but must be abandoned): stop the server, reinstall the old binary, and restore the
pre-upgrade backup with it. Changes made since the upgrade are lost.

```bash
systemctl stop kubidmd
kubidmd database restore -c /etc/kubidm/server.toml /var/lib/kubidm/pre-upgrade.json.gz   # old binary
systemctl start kubidmd
```

With replication, roll back every node: restore one, then refresh the others from it with
`kubidmd refresh-replication-consumer --i-want-to-refresh-this-servers-database --from <origin>` (see
[Replication](replication.md)).

## Verify recovery

- `kubidmd version` prints the expected version on every node.
- `/readyz` answers 200 with `"serving_ready":"ready"` and, with replication, `"replication_state":"healthy"`.
- With WAL archiving, `kubidmd database pitr-list -c /etc/kubidm/server.toml` shows a base of the new version and a
  recoverable window that starts after the upgrade.

## See also

- [Server updates](../server_updates.md)
- [Manual backups as recovery bases](../backup_and_restore.md#manual-backups-as-recovery-bases)
- [Migrating from Kanidm (runbook)](migrating_to_kubidm.md)
