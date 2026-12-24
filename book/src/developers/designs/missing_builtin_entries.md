# Deleted Built-in Entries

Kubidm creates its built-in groups, accounts and access rules itself. A migration writes them again: an upgrade to a new
domain level, `kubidmd domain remigrate`, and an extension level of Kubidm. This page describes what a migration does if
a built-in entry was deleted. The code is in `server/lib/src/server/builtin_missing.rs`.

## How a Built-in Entry Gets Deleted

Nobody can delete one: since 2024, the server refuses that for every user, service account, sync connector and migration
file. It can still have happened in two ways:

- It was deleted with an older version.
- Two replicas changed it at the same time, and the merged entry is not valid. Replication then moves it to the recycle
  bin on every replica.

A deleted entry stays in the recycle bin for a week. Then it becomes a tombstone, which only has the UUID, for about
another week. After that it is gone.

## What a Migration Does

| State of the built-in entry | The migration                                                   |
| --------------------------- | --------------------------------------------------------------- |
| In the recycle bin          | Updates it, and leaves it in the recycle bin                    |
| Tombstone                   | Skips it, and logs an error. A tombstone never becomes an entry |
| Gone                        | Creates it again, with the same UUID                            |

Other built-in entries can refer to the deleted one:

- **A member or the manager of a group** is left out, with a warning.
- **An access rule without any receiver group** is not written, with an error in the log. It grants nothing.
- A reference that is already stored is never removed.

Everything else is written as usual. The migration only removes or skips, so replicas that run it on the same data have
the same result.

If the marker of the extension level is a tombstone, the server can't record the level. It then runs all extension
levels at each start, until the tombstone is gone.

## Entries the Server Can't Work Without

The domain info, the system config and the internal key provider are needed before any migration. If one of them was
deleted, the server does not start. The log names the entry. Restore a backup from before it was deleted, or refresh the
server from a replica that still has it.

## Get the Entry Back

**While it is in the recycle bin**, revive it as a member of `idm_recycle_bin_admins`, and then run
`kubidmd domain remigrate`, which adds the references that a migration left out:

```bash
kubidm recycle-bin revive --name admin <uuid>
```

**Once it is a tombstone**, wait until it is gone on every replica. That takes about two weeks from the day it was
deleted. Then run `kubidmd domain remigrate` on **one** replica, and let it replicate:

- Two replicas that create the same entry are in conflict.
- A replica that still has the tombstone ignores the new entry. If the entry is missing on a replica, run the command
  again on the one that has it.

The new entry has the members that Kubidm ships. Members that you added to the old one are lost. If another entry uses
its name by now, the migration fails and changes nothing: rename the other entry first.
