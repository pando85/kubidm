# Administration

## Renew Replication Identity Certificate

The replication identity certificate defaults to an expiry of 4 years (1460 days).

To renew this run the command:

```bash
docker exec -i -t <container name> \
  kubidmd renew-replication-certificate
# certificate: "MII....."
```

You must then copy the new certificate to other nodes in the topology.

> [!NOTE]
>
> In the future we will develop a replication coordinator so that you don't have to manually renew this. But for now, if
> you want replication, you have to do it the hard way.

## Refresh a Lagging Consumer

If a consumer has been offline for more than 7 days, its error log will display that it requires a refresh.

You can manually perform this on the affected node.

```bash
docker exec -i -t <container name> \
  kubidmd refresh-replication-consumer
```

The command asks for confirmation with `--i-want-to-refresh-this-servers-database`. By default the refresh is taken by
whichever supplier answers first. To choose the source, add `--from` with the replication origin of the supplier as it
appears in this node's replication configuration:

```bash
docker exec -i -t <container name> \
  kubidmd refresh-replication-consumer --i-want-to-refresh-this-servers-database \
  --from repl://node2.example.com:8444
```

The command fails without changing anything if the origin is not a `pull` or `mutual-pull` supplier of this node, or if
it matches more than one of them. A server that predates `--from` never refreshes from any supplier in its place: it
does not understand the request, and the command waits without an answer until it is interrupted.

A refresh that cannot start within 15 seconds, for example because the supplier does not resolve or cannot be reached,
is reported as failed and is dropped: it does not run later when the supplier comes back. Run the command again once the
supplier is reachable.

## Troubleshooting: Two Entries With the Same Name or Number

A name, an SPN and a gid number belong to one entry. Each node checks this for its own changes, but two nodes can give
the same value to two different entries before they replicate. The nodes can't know which of the two you want. So the
first node that sees both moves **both** to the recycle bin, the other nodes follow, and that node logs an error for
each:

```text
Moving an entry to the recycle bin: it was given the same name or other unique value as another entry on another server.
The other entry is moved too. | entry_uuid: 2c0b7a1e-... | entry: my_group@idm.example.com | conflicts_with: {96ddb5ba-...}
```

An access control profile keeps a group in the recycle bin as its receiver if it has no other one. It grants nothing
until you repair it.

> [!WARNING]
>
> While a group is in the recycle bin, its members lose what it grants, but also what protects them: the account policy
> of the group, and the groups that it was a member of. If it was a member of `idm_high_privilege`, lower administrators
> can change its members meanwhile. Before you revive such a group, check its members and what was changed on them.

The server restores `idm_high_privilege`, `idm_all_persons` and `idm_all_accounts` from the recycle bin itself, usually
within a minute. The other entry of such a conflict stays there, and needs another name or gid number before you can
revive it.

To repair it, as a member of `idm_recycle_bin_admins`, within a week:

1. Revive the entry that keeps the value: `kubidm recycle-bin revive --name admin <uuid>`. Access control profiles that
   name it work again.
2. Add it again to the groups that it was a member of. A conflict removes it from them, and a revive does not bring that
   back. The same goes for other references to it, such as OAuth2 scope maps. For built-in groups, run
   `kubidmd domain remigrate`.
3. To keep the other entry too, first give the revived one another name or gid number, and then revive the other one.

A node with an older version can't apply such a conflict if the group is the only receiver of a profile. It logs
`MissingMustAttribute([AcpReceiverGroup])` and its replication stops, until it pulls from a node that has the fix.

## Troubleshooting: Dangling Required References

A reference is dangling when the entry it points to does not exist, for example after a bug, a manual database repair,
or when one node deletes a group while another node makes it the only receiver of an access control profile. Replication
removes dangling references from optional attributes. When a dangling reference is the only value of a required
attribute, removing it would make the entry invalid and fail the refresh or the incremental replication every time.
Replication keeps that value instead, so that the node can always catch up.

The same happens when two nodes give the same name or gid number to two groups, and one of them is the only receiver of
an access control profile. See
[Two Entries With the Same Name or Number](#troubleshooting-two-entries-with-the-same-name-or-number).

### How They Appear

The node that applies the replicated content logs an error for each kept reference:

```text
Keeping a dangling reference in a required attribute: its target is missing or in the recycle bin. ... | source_entry_uuid: 840065a2-...
| source_entry: my_policy | attribute: approver | missing_target_uuid: 96ddb5ba-...
```

Database verification (`kubidmd database verify`) reports it as `RefintNotUpheld`, with the entry, the attribute and the
missing target. A reference to an entry that is in the recycle bin is reported too.

### Why They Are Kept

- **It fails closed.** A dangling reference resolves to nothing, so it grants nothing: an access control profile whose
  receiver group is missing applies to nobody, an approver slot that points to nobody can not be filled, and an
  application whose linked group is missing grants access to nobody.
- **It is the same on every node.** The entry stays live and unchanged, so the nodes do not diverge, and an
  administrator can fix it on any node.
- **The uuid can not be reused.** While the reference dangles, the server refuses to create an entry with the uuid of
  its target, which would otherwise receive what the reference grants. This applies to every create with a uuid in the
  dynamic range, including the entries created by a sync connector. Before its tombstone is purged, the uuid of a
  deleted entry can not be reused anyway.
- **A recycled holder only blocks the uuid for a while.** An entry that holds the dangling reference and is then deleted
  keeps blocking the uuid on the node that deleted it. Replication only keeps the value on live entries, so once the
  deletion replicates the value is removed and the uuid is no longer blocked. Reviving such a holder then fails, because
  its required attribute is empty.

### How to Fix Them

Modify the entry so that the required attribute references an entry that exists, or delete the entry if it is no longer
needed. The change replicates like any other.

- **Revive the target.** If the missing target is still in the recycle bin, reviving it makes the reference valid again
  and restores what it grants, including the members the target had before it was deleted. Check that this is what you
  want before you revive it.
- **Approval policies can not be modified.** To fix a policy whose approver dangles, delete the policy and create it
  again.
- **A local delete can leave a dangling value.** While a dangling value remains in a required attribute, deleting the
  last _live_ value of that attribute succeeds, as the attribute is not empty. The entry then only holds dangling
  values: fix it as above.

### Known Gaps

- If two nodes create a group with the same **uuid**, and it is the only receiver of an access control profile,
  replication still stops, on every pull. The log has `MissingMustAttribute([AcpReceiverGroup])`. Keeping the reference
  would give the access to the group that wins, which may have other members. Nobody gains access while it is stopped.
  It can happen if the same migration file runs on two nodes. To get out of it:
  1. On each node that has the profile with that group, set another group as its receiver. The group must exist on that
     node.
  2. Wait until the nodes replicate. The group that was created first stays, and the other one goes to the recycle bin
     with a new uuid.
  3. Check the members of the group that stayed. On the node where it was created, remove them and add them again: they
     may no longer count as members there, and `kubidmd database verify` reports `MemberOfInvalid`.
  4. Set the group as the receiver again.

  Other required references, such as the approver of a policy, have the same gap.
- A dangling key provider reference never commits, because the keys are reloaded before the database commit. Only the
  internal key provider exists, so this can not happen in practice.
