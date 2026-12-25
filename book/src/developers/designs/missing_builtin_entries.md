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
| In the recycle bin          | Updates it, leaves it in the recycle bin, and logs an error     |
| Tombstone                   | Skips it, and logs an error. A tombstone never becomes an entry |
| Gone                        | Creates it again, with the same UUID                            |

Other built-in entries can refer to the deleted one:

- **A member or the manager of a group** is left out, with a warning.
- **An access rule without any receiver group** is not written, with an error in the log. It grants nothing.
- A reference that is already stored is never removed.

Everything else is written as usual. The migration only removes or skips, so replicas that run it on the same data have
the same result.

If the marker of the extension level is a tombstone, the server can't record the level. It then runs all extension
levels at each start, until the first start after the tombstone is gone. Until then, nothing stops an older Kubidm
version from starting on the database, and the log warns about it: don't start one.

## Groups That Protect Others

Most deleted entries only take access away. Without one of these groups, people can do **more** than before:

- **`idm_high_privilege`**: the access rules of lower administrators leave out the members of this group. Without it,
  they leave out no one: lower administrators can change full administrators, reset their credentials and take them
  over. The approval rules for privileged groups don't apply either.
- **`idm_all_persons`**: its account policy asks every person for multi-factor authentication, by default.
- **`idm_all_accounts`**: its account policy limits how long a session lasts, by default.

The server still starts, as only a running server can restore the group or purge its tombstone.

### Automatic Restore

A server checks these three groups before it accepts connections, and then every minute. If one is in the recycle bin,
it restores it. It also adds `idm_high_privilege` itself, and the groups that Kubidm ships in it, to its members again
if they are not there and nobody took them out: without that, lower administrators could change their members. Nobody
can delete these groups on purpose, so this undoes nobody's choice. Other built-in entries are not restored: those only
take access away.

**After a restore, check what changed while the group was missing.** People could do more than they should: a lower
administrator could have joined a privileged group, and the restored group then protects them too. The log has a warning
with the word `SECURITY`, and the [metric](../../runbooks/health_and_metrics.md#node-state-metrics)
`kubidm_protecting_groups_last_restore_timestamp_seconds` has the time.

- **A server that replicates from others gets their changes first.** A restore writes the member list of the group, so
  it replaces a newer one of another server, and a group that was added there would lose its protection without a
  notice. See [Wait for Replication](#wait-for-replication).

- **After an invalid merge**, a plain restore can fail. For example, one server made the group a Unix group while
  another one gave it an account policy: the merged entry has both settings, but only one of the two classes. The server
  first adds the class that is missing. It never removes anything from the group to make it valid. So if the account
  policy of the group was removed on one server at the moment when another one changed it, the policy can come back. The
  log names the class that was added.
- **After a failure, it tries again an hour later.** A failure changes nothing, and the log has the reason, such as a
  Unix ID that another group uses by now. Fix that, and the next try works. If a group that was restored gets lost
  again, the server waits five minutes.
- **Several servers can restore the group at the same time.** They end up with the same entry. For an older version, it
  looks like a restore by hand. If one server already made a tombstone of it, the tombstone wins on all of them. As with
  any change on two servers, the newer one of two member lists wins.
- **A read-only replica doesn't restore the group**, as what it writes stays there. It gets the group from the server
  that it replicates from.
- **In maintenance** a server refuses writes, so it restores the group after that.

What comes back:

| What                                                                               | After a deletion | After an invalid merge |
| ---------------------------------------------------------------------------------- | ---------------- | ---------------------- |
| Its members and its settings, with those of the merge                              | Yes              | Yes                    |
| Its own membership in `idm_high_privilege`, which protects `idm_high_privilege`    | Yes              | Yes                    |
| The groups that it was a member of                                                 | Yes              | No                     |
| Other references to it, such as OAuth2 scope maps or the manager of an entry       | No               | No                     |
| Members that were deleted meanwhile, and a parent group that was deleted before it | No               | No                     |

Check the rest by hand. `kubidmd domain remigrate` adds the references that Kubidm ships.

### Wait for Replication

A server with a `pull` or `mutual-pull` node in its configuration only restores a group once it has replicated from
every one of them since its start, and not too long ago: within four poll intervals. Until then, it only reports the
missing group.

- **One of several nodes doesn't answer**: after ten minutes, or four poll intervals if that is longer, the server goes
  on without its changes. At least one node must have answered.
- **No node answers**: the server never restores the group by itself, as it can't know what happened on the others. If
  two servers replicate with each other and one of them is off, the other one waits for it. If the other nodes no longer
  exist, remove them from the configuration and restart the server. If they do exist and none of them has the group,
  [revive it by hand](#get-the-entry-back). **You have 7 days** from the day the group was deleted: then it becomes a
  tombstone, and nothing can revive it.
- **A server that only supplies** (`allow-pull`) gets no changes from anyone, so it doesn't wait. It may replace the
  member list of the servers that pull from it, as with any change on both. Change the members on the server that
  supplies.

A change that another server made in the last moments can still be missing. So after a restore, wait until all servers
have replicated before you change the members.

### If It Can't Be Restored

Once the group is a tombstone or gone, the server doesn't create it again: see
[Get the Entry Back](#get-the-entry-back).

While a group is missing, the server logs an error with the word `SECURITY`: at the start, when it notices, and then
every hour. The [metric](../../runbooks/health_and_metrics.md#node-state-metrics) `kubidm_protecting_groups_missing` is
the number of missing groups. What to do meanwhile:

- **`idm_high_privilege`**: only leave people whom you trust with the whole server in `idm_service_desk`,
  `idm_people_admins`, `idm_people_on_boarding`, `idm_group_admins`, `idm_unix_admins`, `idm_service_account_admins`,
  `idm_oauth2_account_admins`, `idm_dyngroup_admins` and `idm_access_control_admins`. The same goes for delegated
  administrators.
- **`idm_all_persons` and `idm_all_accounts`**: set the same account policy on another group that has all of them as
  members.

If you set an account policy on another built-in group, it is lost with that group too. The server doesn't report that.

## Entries the Server Can't Work Without

The domain info, the system config and the internal key provider are needed before any migration. If one of them was
deleted, the server does not start. The log names the entry. There are two ways out:

- **Restore a backup** from before the entry was deleted.
- **Refresh from a replica** that still has the entry. A server that doesn't start can't be refreshed, so give it an
  empty database first:
  1. Move the database file aside, with its `-wal`, `-shm` and `-journal` files. Keep them until the server works again.
  2. Start the server. It creates an empty database, with a new replication certificate.
  3. Exchange the certificate with the other nodes, as for [a new node](../../repl/deployment.md).
  4. [Refresh the server](../../runbooks/replication.md#fix) from that replica.

## Get the Entry Back

**While it is in the recycle bin**, a server restores the [groups that protect others](#groups-that-protect-others) by
itself. Revive any other entry as a member of `idm_recycle_bin_admins`, and then run `kubidmd domain remigrate`, which
adds the references that a migration left out:

```bash
kubidm recycle-bin revive --name admin <uuid>
```

This is the only stage at which the entry comes back as it was. Later, it is created with what Kubidm ships.

**Once it is a tombstone**, there are three steps:

1. **Wait until the tombstone is gone on EVERY replica.** That takes about two weeks from the day the entry was deleted.
   A replica only purges while it runs, so one that was stopped can still have it. Check each one. The command does not
   run next to a server: stop the server first, or use
   [a restored copy of a new backup](../../database_maintenance.md#inspecting-the-database).

   ```bash
   if kubidmd db-scan list-id2entry -c /etc/kubidmd/server.toml > entries.txt; then
       grep -e 00000000-0000-0000-0000-ffffff000025 -e "<uuid>" entries.txt
   else
       echo "The scan failed, this says nothing about the entry. See entries.txt"
   fi
   ```

   The first UUID is the domain info, which every database has. What the lines mean:
   - **No line for the domain info, or the scan failed**: the check did not work. Fix that and run it again. The errors
     are in `entries.txt`.
   - **A line for the entry with `tombstoned`**: wait.
   - **A line for the entry without `tombstoned`**: the entry still exists on this replica, maybe in the recycle bin.
     Don't create it again. Revive it if it is in the recycle bin. If only this replica has it, refresh the others from
     this one.
   - **Only the line for the domain info**: the tombstone is gone here.

2. **Run `kubidmd domain remigrate` on one replica only**, and let it replicate. Two replicas that create the same entry
   are in conflict. If the log also said that the marker of the extension level was deleted, restart that replica first:
   without a marker, the command skips the entries that the extension levels added.
3. **Check that every replica has the entry.** If one lacks it,
   [refresh that replica](../../runbooks/replication.md#fix) from the one that has it. Don't run the command again, and
   don't change the entry before that.

Don't skip the first step unless **every** replica has the fix of [#766](https://github.com/pando85/kubidm/pull/766). A
replica with the fix takes the new entry, even if it still has the tombstone. The tombstone must still be gone on the
replica that runs the command. An older replica ignores it, and never asks for it again. Then:

- A later change of the entry only sends what changed. The older replica stores that part as an entry without a UUID.
- It keeps running, but **can't start again**, because it can't load that part.
- About a week later it can turn the part into a tombstone, which **deletes the new entry on the other replicas too**,
  also on those with the fix.
- Groups **lose the entry as a member** on the other replicas, even before that.

If this may have happened, don't restart the replica. See
[Entries that are not complete](../../runbooks/replication.md#entries-that-are-not-complete).

An upgrade to a new domain level also creates entries that are gone, and so does every start of a pre-release. So if a
built-in entry was deleted, check the first step before you upgrade too.

The new entry has the members and settings that Kubidm ships. Those that you added to the old one are lost. For
`idm_high_privilege`, this means that your own privileged groups are not protected until you add them again. If another
entry uses the name by now, the migration fails and changes nothing: rename the other entry first.
