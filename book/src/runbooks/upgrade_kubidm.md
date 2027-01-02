# Upgrade Kubidm

Moving a Kubidm server to a newer Kubidm release, and rolling back.

## Symptoms

- A planned upgrade to a new Kubidm release.
- The new version refuses to start, or starts and misbehaves.

## Check

```bash
kubidmd version
kubidmd domain show -c /etc/kubidmd/server.toml            # note domain_uuid and domain_level
kubidmd domain upgrade-check -c /etc/kubidmd/server.toml   # every item must be PASS
```

- Upgrade to the newest release: it is the only one that gets fixes. You can skip releases, but not a `MAJOR.MINOR`
  series (1.13 to 1.14, then 1.14 to 1.15). Read the release notes of every version you cross.
- A `FAIL` of `upgrade-check` lists the entries to fix first. A future upgrade with an open `FAIL` will fail.
- Downgrades are not possible: going back is restoring a backup with the old version, see [Roll back](#roll-back).
- An upgrade to a new `MAJOR.MINOR` adds the members that built-in groups ship with again. If you removed one on
  purpose, note it before and remove it again after: see
  [default members of built-in groups](../migrating-from-kanidm.md#remove-default-members-again).

## Fix

1. **Back up**, with the version that is running now, and keep the old binary or image:

   ```bash
   kubidmd database backup -c /etc/kubidmd/server.toml /var/lib/private/kubidmd/pre-upgrade.json.gz
   kubidmd database verify-backup -c /etc/kubidmd/server.toml -l full /var/lib/private/kubidmd/pre-upgrade.json.gz
   ```

   In a container, write the backup into the data volume. The image has no `/tmp`, so give `verify-backup` a place for
   its temporary database:

   ```bash
   docker exec <container name> kubidmd database backup /data/pre-upgrade.json.gz
   docker exec -e TMPDIR=/data <container name> kubidmd database verify-backup -l full /data/pre-upgrade.json.gz
   ```

   With the Helm chart, `kubectl exec <release>-0 -- kubidmd database backup /data/pre-upgrade.json.gz`.

2. **Replicated deployments**: upgrade every node in the same window. All nodes must run the same version. Read what
   [does not replicate meanwhile](../server_updates.md#replicated-servers).
3. **Stop** the server (`systemctl stop kubidmd`), install the new binary, then check the configuration with it:

   ```bash
   kubidmd configtest -c /etc/kubidmd/server.toml
   ```

   Skip `configtest` on a replicated server that was off for more than 7 days. It writes to the database, and the server
   then [no longer refreshes itself](replication.md#the-server-does-not-repair-itself). If you did run it, refresh the
   server by hand.

4. **Start** it (`systemctl start kubidmd`). The startup migrations, including raising the domain level, run in one
   transaction: if they fail nothing is changed and the old version still starts on the database. Allow a long startup
   for a reindex (startup probe or systemd timeout). Run `kubidmd domain remigrate` only when the server log asks for it
   (`To repair the built-in access control profiles, run ...`) or a project member does, and never run
   `kubidmd domain raise` unless a project member asks you to. If the log says that a built-in entry was deleted, the
   server runs without it: see
   [how to get it back](../developers/designs/missing_builtin_entries.md#get-the-entry-back). If such a message has the
   word `SECURITY`, people can do more than before, for example take over the accounts of full administrators. Do what
   it says right away: see
   [the groups that protect others](../developers/designs/missing_builtin_entries.md#groups-that-protect-others).
5. **Check** that it serves: `/readyz` answers 200, and `kubidmd domain show` prints the same `domain_uuid` and a
   `domain_level` equal or higher than before. Then upgrade the next node.
6. **Take a new backup right after the upgrade.** A server only restores base backups written by its own version series:
   after the upgrade the earlier bases are listed by `kubidmd database pitr-list` as
   `(another version, not restorable by this one)`, so nothing after the upgrade is recoverable until a new base exists.
   With local base backups, write it into `online_backup.path` under an online backup name, which makes it a PITR base:

   ```bash
   kubidmd database backup -c /etc/kubidmd/server.toml \
       "/var/lib/private/kubidmd/backups/backup-$(date -u +%Y-%m-%dT%H:%M:%SZ).json.gz"
   ```

   With S3 base backups a manual backup is never a base: the first scheduled online backup after the upgrade is.

## Roll back

Going back means running the old version on the backup taken before the upgrade. Changes made since then are lost.

The old version refuses a database that the new one has raised. It may not even be able to read it: the new version can
store data that the old one doesn't know, such as a credential reset link made after the upgrade from 1.13.0-rc.2. Then
it does not start, and the log shows `unknown variant` and `SerdeJsonError`, not a word about a newer release.

The old version also refuses a `server.toml` with an option that it doesn't know, for every command, also for
`kubidmd database restore`. If you set `password_minimum_strength`, which is new after 1.13.0-rc.6, remove the line
first. The variable `KUBIDM_PASSWORD_MINIMUM_STRENGTH` does no harm.

The restore runs with the version you go back **to**, so that version decides which steps you need:

| You go back to                          | Steps                                                               |
| --------------------------------------- | ------------------------------------------------------------------- |
| 1.13.0-rc.4 or later                    | [Restore over the database](#restore-over-the-database)             |
| 1.13.0-rc.1, 1.13.0-rc.2 or 1.13.0-rc.3 | [Move the database aside by hand](#move-the-database-aside-by-hand) |

The database file is `db_path` of `server.toml`, or `KUBIDM_DB_PATH`. In containers it is usually `/data/kubidm.db`, and
`/data/kanidm.db` after a migration from Kanidm.

### Restore over the database

Stop the server, and restore the backup with the old version. No file has to be moved.

```bash
# Package install
systemctl stop kubidmd
# Install the old package, then:
kubidmd database restore -c /etc/kubidmd/server.toml /var/lib/private/kubidmd/pre-upgrade.json.gz
systemctl start kubidmd
```

```bash
# Docker. If you run the server with --user, pass it here too.
docker stop <container name>
docker run --rm -v kubidmd:/data ghcr.io/pando85/kubidmd:<old version> \
    /sbin/kubidmd database restore /data/pre-upgrade.json.gz
# Then create the container again from the old image, with your usual arguments.
```

With the Helm chart, follow [Kubernetes](#kubernetes-helm-chart) below and leave the whole `initContainers` part out.

If the old version can load the database, the backup replaces its content, as in every restore. If it can't, it restores
into a new file next to it, `<database>.restoring`, and puts that in the place of the database when it is complete. It
keeps the old one, and the end of the output says where:

```text
The database /data/kubidm.db was replaced by the restored one. The old database is kept as /data/kubidm.db.replaced-20260115T103000Z: delete it once you no longer need it.
```

- The new file has the owner and the mode of the old one.
- When the restore fails, the old database is still in place and unchanged. When it is killed, there is always a
  complete database under the old name. Run the restore again. If you go forward instead, delete what the killed restore
  left: `<database>.restoring` and the files whose names start like it. They hold credentials. The server and the next
  restore only log a warning about them.
- It needs a file system with hard links, and a database file that isn't mounted alone, as with
  `-v /srv/kubidm.db:/data/kubidm.db`. Otherwise it stops at the start and changes nothing: then
  [move the database aside by hand](#move-the-database-aside-by-hand). For a file that is mounted alone, do that on the
  host and mount an empty file, or better the whole directory.
- It needs free space next to the database: about twice the size of the restored one while it runs. If the volume is too
  full, the log shows `database or disk is full` and nothing changes. Make room, or copy the database file to another
  disk and [move it aside by hand](#move-the-database-aside-by-hand).
- `Unable to take the database ... out of use` means that another program, such as `sqlite3`, has it open. Stop it
  first.
- Kubidm never deletes the kept file. It holds every credential, like the database itself.

`restore-s3` and `recover` do the same.

#### Go forward again

To use the kept database with the new version again, **first move the restored one aside, with its `-wal`, `-shm` and
`-journal` files**. Never rename the kept file over it. A server that was killed leaves a `-wal` file, and SQLite would
write its content into whatever database has that name next. The rename would also destroy the restored database.

Set `kept` to the name that the restore printed. If your database is `kanidm.db`, as after a migration from Kanidm, put
`kanidm.db` in place of `kubidm.db` in both `db` and `kept`. The commands stop at the first error. They move the
restored database into a new directory, `restored-<time>`.

```bash
systemctl stop kubidmd &&
sh -ec '
  cd /var/lib/private/kubidmd   # the directory of db_path
  db=kubidm.db
  kept=kubidm.db.replaced-<time>
  aside=restored-$(date -u +%Y%m%dT%H%M%SZ)
  ls -l "$kept"
  mkdir "$aside"
  for file in "$db" "$db-wal" "$db-shm" "$db-journal"; do
      if [ -e "$file" ]; then mv "$file" "$aside/"; fi
  done
  mv "$kept" "$db"' &&
echo "The kept database is back"
```

When it prints `The kept database is back`, install the new package and run `systemctl start kubidmd`.

In a container, run the same on the volume with the tools image. Then start the new image.

```bash
docker stop <container name> &&
docker run --rm -v kubidmd:/data ghcr.io/pando85/kubidm-tools:<new version> sh -ec '
  cd /data
  db=kubidm.db
  kept=kubidm.db.replaced-<time>
  aside=restored-$(date -u +%Y%m%dT%H%M%SZ)
  ls -l "$kept"
  mkdir "$aside"
  for file in "$db" "$db-wal" "$db-shm" "$db-journal"; do
      if [ -e "$file" ]; then mv "$file" "$aside/"; fi
  done
  mv "$kept" "$db"' &&
echo "The kept database is back"
```

Changes made on the restored database are not in the kept one. With WAL archiving, take a new backup after the start.

### Move the database aside by hand

For 1.13.0-rc.3 and older. There `kubidmd database restore` over a database that it can't read fails, so don't restore
over it: **move the database file aside**, and restore into a new one. This works in every case, and with every version.

If the database is `/data/kanidm.db`, use that name instead in the commands below. Move the `-wal`, `-shm` and
`-journal` files beside it along, where they exist. Leave everything else, also the WAL archive directory, where it is.
Keep the moved files until the old version works.

#### Package install

```bash
systemctl stop kubidmd &&
sh -ec '
  cd /var/lib/private/kubidmd   # the directory of db_path
  mkdir upgraded
  for file in kubidm.db kubidm.db-wal kubidm.db-shm kubidm.db-journal; do
      if [ -e "$file" ]; then mv "$file" upgraded/; fi
  done
  ls -l upgraded/kubidm.db'
```

If that shows the moved database, install the old package. Then:

```bash
cd /var/lib/private/kubidmd &&
kubidmd database restore -c /etc/kubidmd/server.toml /var/lib/private/kubidmd/pre-upgrade.json.gz &&
chown --reference=upgraded/kubidm.db kubidm.db* &&   # the restore ran as root, the server does not
systemctl start kubidmd
```

The restore logs `SQLite Error ... no such table: id2entry` once, because the database is new. It is harmless.

If the restore exits with code 3 or 4, the commands after it did not run, but the database was restored. Run only the
last two, and see [the exit codes](restore_and_pitr.md#fix).

#### Docker

`<old version>` is the version you go back to, such as `1.13.0-rc.2`. If you run the server with `--user`, pass it to
both `docker run` commands too.

```bash
docker stop <container name>

docker run --rm -v kubidmd:/data ghcr.io/pando85/kubidm-tools:<old version> sh -c '
  set -e
  cd /data
  mkdir upgraded
  for file in kubidm.db kubidm.db-wal kubidm.db-shm kubidm.db-journal; do
      if [ -e "$file" ]; then mv "$file" upgraded/; fi
  done'

docker run --rm -v kubidmd:/data ghcr.io/pando85/kubidmd:<old version> \
    /sbin/kubidmd database restore /data/pre-upgrade.json.gz
```

Then create the container again from the old image, with your usual arguments.

#### Kubernetes (Helm chart)

Stop the server, and save this as `rollback.yaml`. Set the old version in both images, and the names of your release:
the volume claim is `data-<release>-0` (or your `persistence.existingClaim`) and the ConfigMap is `<release>-config` (or
your `config.existingConfigMap`; leave the ConfigMap and `KUBIDM_CONFIG` out with `config.fromPersistentVolume`). Give
the `restore` container the same further environment and volumes as the StatefulSet has, such as the backup encryption
passphrase. If you go back to 1.13.0-rc.4 or later, leave the whole `initContainers` part out.

```bash
kubectl scale statefulset <release> --replicas=0
```

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: kubidm-rollback
spec:
  restartPolicy: Never
  securityContext:
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
  initContainers:
    - name: move-aside
      image: ghcr.io/pando85/kubidm-tools:<old version>
      command: ["sh", "-c"]
      args:
        - |
            set -e
            cd /data
            mkdir upgraded
            for file in kubidm.db kubidm.db-wal kubidm.db-shm kubidm.db-journal; do
                if [ -e "$file" ]; then mv "$file" upgraded/; fi
            done
      volumeMounts:
        - { name: data, mountPath: /data }
  containers:
    - name: restore
      image: ghcr.io/pando85/kubidmd:<old version>
      command: ["/sbin/kubidmd", "database", "restore", "/data/pre-upgrade.json.gz"]
      env:
        - { name: KUBIDM_CONFIG, value: /config/server.toml }
      volumeMounts:
        - { name: data, mountPath: /data }
        - { name: config, mountPath: /config }
        - { name: tmp, mountPath: /tmp }
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: data-<release>-0
    - name: config
      configMap:
        name: <release>-config
    - name: tmp
      emptyDir: {}
```

```bash
kubectl apply -f rollback.yaml
kubectl wait --for=jsonpath='{.status.phase}'=Succeeded pod/kubidm-rollback --timeout=15m
kubectl logs kubidm-rollback -c restore
kubectl delete pod kubidm-rollback
helm rollback <release> <revision from before the upgrade>   # helm history <release>
kubectl scale statefulset <release> --replicas=1
```

### Replicated deployments

Stop **all** nodes, and do the steps above on every one of them, each with its own backup from before the upgrade, so
that it keeps its replication certificate. Start them, then refresh all but one from that one with
`kubidmd refresh-replication-consumer --i-want-to-refresh-this-servers-database --from <origin>` (see
[Replication](replication.md)).

## Verify recovery

- `kubidmd version` prints the expected version on every node.
- `/readyz` answers 200 with `"serving_ready":"ready"` and, with replication, `"replication_state":"healthy"`.
- With WAL archiving, `kubidmd database pitr-list -c /etc/kubidmd/server.toml` shows a base of the new version and a
  recoverable window that starts after the upgrade.

## See also

- [Server updates](../server_updates.md)
- [Manual backups as recovery bases](../backup_and_restore.md#manual-backups-as-recovery-bases)
- [Migrating from Kanidm (runbook)](migrating_to_kubidm.md)
