# Database Maintenance

## Server Migration

There are three methods available to migrate your Kubidm instance between servers.

### Backup/Restore

1. Ensure the original server is stopped.
1. [Backup](backup_and_restore.md) on the original server.
1. Restore the data on the new server.
1. Start the new server.

### Data Copy

1. Ensure the original server is stopped.
1. Copy the full content of your `kubidmd` volume to the new server.
1. Start the new server with the same docker arguments.

### Replication

1. Create a new server.
1. Configure [replication](repl/) between the new and original server.
1. Ensure that that the initial [refresh](repl/#refresh) is complete.
1. Stop the original server.

## Reindexing

In some (rare) cases you may need to reindex. Please note the server will sometimes reindex on startup as a result of
the project changing its internal schema definitions. This is normal and expected - you may never need to start a
reindex yourself as a result!

You only need to reindex if you add custom schema elements and you see a message in your logs such as:

```text
Index EQUALITY name not found
Index {type} {attribute} not found
```

This indicates that an index of type equality has been added for `name`, but the indexing process has not been run. The
server will continue to operate and the query execution code will correctly process the query - however it will not be
the optimal method of delivering the results as we need to disregard this part of the query and act as though it's
un-indexed.

Reindexing will resolve this by forcing all indexes to be recreated based on their schema definitions.

```bash
docker stop <container name>
docker run --rm -i -t -v kubidmd:/data \
    ghcr.io/pando85/kubidmd:latest /sbin/kubidmd database reindex -c /data/server.toml
docker start <container name>
```

## Vacuum

Vacuuming is the process of reclaiming un-used pages from the database freelists, as well as performing some data
reordering tasks that may make some queries more efficient. It is recommended that you vacuum after a reindex is
performed or when you wish to reclaim space in the database file.

Vacuum is also able to change the pagesize of the database. After changing `db_fs_type` (which affects pagesize) in
server.toml, you must run a vacuum for this to take effect:

```bash
docker stop <container name>
docker run --rm -i -t -v kubidmd:/data \
    ghcr.io/pando85/kubidmd:latest /sbin/kubidmd database vacuum -c /data/server.toml
docker start <container name>
```

## Verification

The server ships with a number of verification utilities to ensure that data is consistent such as referential integrity
or memberof.

Note that verification really is a last resort - the server does _a lot_ to prevent and self-heal from errors at run
time, so you should rarely if ever require this utility. This utility was developed to guarantee consistency during
development!

You can run a verification with:

```bash
docker stop <container name>
docker run --rm -i -t -v kubidmd:/data \
    ghcr.io/pando85/kubidmd:latest /sbin/kubidmd database verify -c /data/server.toml
docker start <container name>
```

An entry that can not be loaded is reported as `EntryCorrupt`, with its UUID and name when they can be read, and the
attribute at fault. The row id (`entry_id`) is the one `kubidmd db-scan get-id2entry` and `quarantine-id2entry` take; it
changes when a backup is restored, the UUID does not.

If you have errors, please contact the project to help support you to resolve these.

## Inspecting the database

The `kubidmd db-scan` commands (`list-id2entry`, `get-id2entry`, `list-indexes`, ...) print the raw content of the
database. They refuse to run while a server holds the database, the read-only ones included. To inspect the data without
stopping the server, run them on a restored copy of a backup: copy `server.toml`, set `db_path` in the copy to a new
file, then

```bash
kubidmd database restore -c /tmp/inspect/server.toml <backup file>
kubidmd db-scan list-id2entry -c /tmp/inspect/server.toml
```

Remove `[online_backup]` from the copy, so that it does not touch the backups or the WAL archive of the server; keep its
encryption settings when the backup is encrypted. The copy holds every credential of the original: keep it private and
delete it afterwards. A restore renumbers the row ids, so look entries up by UUID when you go back to the server.
