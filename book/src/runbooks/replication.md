# Replication: Stale Node or Refresh Required

A replica stopped receiving changes, or a supplier told it that it must be refreshed.

## Symptoms

- `/readyz` answers 503 with `"replication_state":"refresh_required"`, `catching_up` or `failed`.
- `/readyz` answers 200 but `replication_state` stays `degraded`, or `peers.foreign` is not 0 and `message` says
  `Degraded: N peer(s) in another domain; operator action required` or
  `Degraded: N peer(s) refuse to send their changes; operator action required`.
- `/readyz` answers 200, and `message` says `Degraded: all N peers refuse to send their changes; ...` or
  `Degraded: the only peer refuses to send its changes; ...`. See [Every supplier refuses](#every-supplier-refuses).
- Changes made on one node do not show up on another.

## Check

```bash
curl -sk https://idm1.example.com:8443/readyz
```

| `replication_state` / `peers`                                      | Meaning                                                                            | Section                                                            |
| ------------------------------------------------------------------ | ---------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| `degraded`, `foreign` = 0                                          | A supplier had no successful sync for 4 × `task_poll_interval` (1 minute)          | Fix, step 1                                                        |
| `degraded`, `message` says that peers refuse to send their changes | This node or the supplier was away for more than 7 days; never recovers on its own | [Away for more than 7 days](#a-node-was-away-for-more-than-7-days) |
| `degraded`, `peers.refusing` = `peers.total`                       | Every supplier refuses; the node goes on signing people in with old data           | [Every supplier refuses](#every-supplier-refuses)                  |
| `degraded`, `peers.rejected` > 0                                   | This node refuses the changes of a supplier; either of the two can be out of date  | [This node refuses a supplier](#this-node-refuses-a-supplier)      |
| `degraded`, `foreign` > 0                                          | A supplier answered from another domain; never recovers on its own                 | Fix, steps 2-4                                                     |
| `refresh_required`                                                 | Behind the supplier's changelog (offline > 7 days), or a domain mismatch           | Fix, steps 2-4                                                     |
| `catching_up`                                                      | Fresh replica waiting for its first refresh from its `automatic_refresh` supplier  | Fix, step 1                                                        |
| `failed`                                                           | Applying what suppliers send has failed for 20 intervals (5 minutes)               | Fix, steps 2-4                                                     |
| `refreshing`                                                       | A full refresh is running; wait                                                    |                                                                    |

Logs on the affected node (`journalctl -u kubidmd`) name the supplier:

- `Consumer is out of date and must be refreshed. You must manually resolve this situation.`
- `Consumer was not able to apply changes.` or `Consumer was not able to apply refresh.`
- `Unable to connect to supplier, tried to connect to ...` or `Unable to resolve '<origin>' to ip:port.`
- `Replication TLS setup error, disconnecting client` (certificates, see [TLS rotation](tls_rotation.md)).

Compare the domain of both sides; refresh only from a node of the intended domain:

```bash
kubidmd domain show -c /etc/kubidmd/server.toml          # domain_uuid must match on every node
kubidmd show-replication-certificate-metadata -c /etc/kubidmd/server.toml   # expired : false
```

## Fix

1. **Unreachable supplier** (`degraded`, `catching_up`): fix DNS, the network or the supplier itself. Peers must be
   configured by DNS name, never by address. The node recovers at the next successful sync, without a restart.
2. **Pick the source.** Choose a node that is ready and holds the right content (`domain_uuid` as expected). With a
   domain mismatch, decide which side is out of the domain first: an empty or re-created supplier is the one to refresh,
   not this node ([recovering from a mismatch](../integrations/kubernetes_probes.md#recovering-from-a-mismatch)). The
   source's replication origin is the key of its `[replication."repl://..."]` section in the configuration of the node
   you refresh. It must be a `pull` or `mutual-pull` supplier of that node.
3. **Refresh the node.** This deletes all of its local content and replaces it with the supplier's, in a single
   transaction (a failed refresh changes nothing):

   ```bash
   kubidmd refresh-replication-consumer -c /etc/kubidmd/server.toml \
       --i-want-to-refresh-this-servers-database \
       --from repl://idm2.example.com:8444
   ```

   Always pass `--from`: without it, whichever supplier answers first is used, which may be stale or in another domain.
   The command fails without changing anything if the origin is not a configured supplier
   (`... is not a replication supplier of this node, refusing to refresh`), and fails if the refresh cannot start within
   15 seconds (supplier unreachable); run it again once the supplier is reachable. Without
   `--i-want-to-refresh-this-servers-database` it only prints `Unwilling to proceed. Check --help.`

4. **Several nodes.** Refresh one node at a time. After each one, check `kubidmd domain show` on it before using it as
   the source of the next refresh.
5. **Expired replication certificate** (`expired : true` above, TLS errors in the logs): renew it as described in
   [TLS rotation](tls_rotation.md#replication-certificates), then go back to step 1.

## Entries that are not complete

A node can hold only a part of an entry, without its UUID. Older versions stored one when an entry was created with the
UUID of a deleted one, on a node that had already purged the deletion, while another node had not. A node with such an
entry keeps running, but can't start again.

**Check first**, on every node, before you restart or upgrade it:

- Online backups fail, and the log of the node has `DB0005BackupEntrySemanticInvalid`.
- An entry is visible on one node and missing on another, although `replication_state` is `healthy`.

**If the node is still running**, do not restart it, and act immediately. [Save its own changes](#before-you-refresh),
then refresh it from a node that has the entry, with steps 2 and 3 of [Fix](#fix). You have at most 7 days after the
last change of that entry, and that change can be older than the first failed backup. Then the node turns the entry into
a deletion, which removes it on the other nodes too.

**If the node does not start any more:**

1. Stop the service. Move the database file (`db_path`) to another directory, with the `-wal`, `-shm` and `-journal`
   files beside it where they exist. Keep them: they are the only copy of changes that this node had not sent.
2. Start the node. It creates an empty database with a new replication certificate.
3. Exchange the certificates with the other nodes again, as described in
   [TLS rotation](tls_rotation.md#replication-certificates).
4. Refresh the node, with steps 2 and 3 of [Fix](#fix).

Then check the entry on every node. If it is missing everywhere, create it again. Add it to its groups again if they
lost it.

### The node refuses changes

The node stores no more entries like that. Instead it refuses all changes from that supplier, and changes nothing. The
refusal does not start an automatic refresh, because that could lose changes. The log has this line, with the UUID of
the entry:

```text
Unable to proceed with consumer incremental - the supplier sent a change of an entry that this server does not have.
```

**Alert on this log line.** `/readyz` is not enough:

| Suppliers of the node                        | `replication_state`                 | `/readyz` |
| -------------------------------------------- | ----------------------------------- | --------- |
| Only the refused one                         | `failed`, after 5 minutes           | 503       |
| Others too, and changes from them still work | `degraded`, for as long as it lasts | 200       |

**You have 7 days.** After that, one of these happens:

- The node is refreshed from that supplier without asking, if the supplier has `automatic_refresh = true` in the
  `server.toml` of this node.
- The node still refuses all changes from that supplier, but the log line is now
  `this server has missed changes of another server for too long`. Only a refresh by hand ends this. Then `/readyz` is
  back to `degraded` with 200 although nothing was repaired, see
  [This node refuses a supplier](#this-node-refuses-a-supplier).

If the log line changed or stopped without a refresh by hand, refresh one of the two nodes all the same.

Look up the UUID on the other nodes, and decide which node to refresh:

- If the entry was deleted on purpose, **the supplier is out of date**. Refresh the supplier from this node or from
  another good one. Do not refresh this node from it: that brings deleted entries back.
- If the entry should exist, refresh this node from a node that has it.

Then [save the changes](#before-you-refresh) of the node that you refresh, and refresh it by hand, with steps 2 and 3 of
[Fix](#fix).

### Before you refresh

A refresh loses every change that only the refreshed node has. This includes logouts, revoked sessions and revoked keys.

1. Stop making changes on that node. Take it out of the load balancer if there is one.
2. Let the other nodes pull from it. They still can while it refuses changes itself.
3. Check that they did: make a change on that node, such as the probe group in [Verify recovery](#verify-recovery), and
   wait until every other node shows it.
4. If a node can't pull from it, for example because it refuses changes too, look at what was changed on the node that
   you refresh. Repeat it after the refresh.

## A node was away for more than 7 days

Servers keep the record of a deletion for 7 days. A node that was off or cut off for longer has missed deletions,
logouts and revoked sessions, and must be refreshed. **Refresh the node that was away, never a node from it**: that
brings deleted accounts back.

- Upgraded nodes stop replicating with it.
- If the node was **off**, and has a supplier with `automatic_refresh = true`, it refreshes itself after the start, but
  only if that is safe. If not, it changes nothing, and [the log says why](#the-server-does-not-repair-itself). **Keep
  such a node out of the load balancer until it is repaired**: after the first login on it, the repair is by hand.
- If the node was running, but **cut off** or suspended, it is refreshed by itself only while it gets
  `refresh_required`. After its next purge, within 10 minutes, the repair is by hand.
- If the log of a node says `the supplier has indicated that our RUV is ahead`, or the log of its supplier says
  `Consumers RUV has desynchronised and diverged`, only a node that was off can still repair itself. In all other cases
  the repair is by hand. Then `/readyz` shows `degraded` after 1 minute, `message` says that the peer refuses (or peers
  refuse) to send their changes, and it stays 200: the node can't tell which of the two was away. See
  [Every supplier refuses](#every-supplier-refuses) if no supplier is left that sends them. Up to 1.13.0-rc.4 it showed
  `healthy`. Refresh the node that was away by hand, with steps 2 and 3 of [Fix](#fix). Both nodes can have these lines,
  so [find out which one is outdated](#which-node-is-outdated) first.
- If the log of a node says `this server has missed changes of another server for too long` or
  `the supplier has missed changes of another server for too long`, the node refuses to pull from that supplier. Only a
  node that was off can still repair itself, by a refresh from another supplier. In all other cases the repair is by
  hand, see [This node refuses a supplier](#this-node-refuses-a-supplier).

For up to 10 minutes after a node comes back from almost exactly 7 days, a healthy node that pulls from it can get
`refresh_required`. With `automatic_refresh` the healthy node then loses the changes that only it has. To be safe, turn
`automatic_refresh` off on the other nodes before you start a node that was away for about 7 days, or refresh that node
first.

For the same time, the node that was away can show `refresh_required` with 503 and then change to `degraded` with 200.
It is still outdated, unless its log says `Replication refresh was successful`.

**Versions up to 1.13.0-rc.3 could accept such a node** and go on replicating. The upgrade does not repair that, and it
does not find servers that an older version has already forgotten. If a node was ever away for more than 7 days and was
not refreshed after that:

1. Upgrade all nodes.
2. Look for accounts that exist on one node only. Deleted accounts can also have come back on the other nodes: delete
   them again.
3. Refresh the node that was away by hand, from a node that was not away, with steps 2 and 3 of [Fix](#fix).

Upgrade a node before you refresh it. An older node that was just refreshed can be told to refresh again, and with
`automatic_refresh` it could take the content of a node that was away.

A refresh loses the changes that only the refreshed node has. If other nodes can still pull from it, let them do that
first. Otherwise repeat the changes afterwards.

### This node refuses a supplier

One of the two missed changes for too long, and **it can be either of them**. So the node changes nothing and goes on
working without the changes of that supplier:

- `/readyz` shows `degraded` with 200, also if this is the only supplier. There is no setting for 503, for the same
  reason as if [every supplier refuses](#every-supplier-refuses).
- `peers.rejected` in `/readyz` and `kubidm_replication_peers_rejected` on `/metrics` count such suppliers.
  [The alert](health_and_metrics.md#fix) `KubidmSupplierRejected` fires after 5 minutes. They don't count in
  `kubidm_replication_peers_refusing`, because this node refuses, and not the supplier.
- It never starts an automatic refresh of this node.

**Find out which node is outdated before you refresh one.** The outdated node still signs in people who were deleted.
Refreshing the wrong node loses its newer changes and brings deleted accounts back.

1. Read the log of this node. `peer_url` is the address of the supplier, and the line before it says why it is refused:
   - `the supplier has missed changes of another server for too long`: most likely the supplier is outdated. Go on with
     [The supplier has missed changes](#the-supplier-has-missed-changes). But it can be this node, if
     [the supplier never gets its changes](#the-supplier-never-gets-the-changes-of-this-node).
   - `this server has missed changes of another server for too long`: this doesn't tell which of the two it is. If the
     line above was in the log before it, for the same supplier, it is most likely the supplier.
2. If this node could not pull for more than 7 days, this node is the outdated one. This also happens when only one
   direction was broken: the supplier could still pull from this node.
3. If the supplier was away, the supplier is the outdated one. It must also be refreshed if it was away for almost
   exactly 7 days and missed nothing: the node can't tell.
4. If you are not sure, [compare the two nodes](#which-node-is-outdated).
5. Follow [Before you refresh](#before-you-refresh), and refresh the outdated node with steps 2 and 3 of [Fix](#fix).
   Don't refresh from a third node that also has one of these log lines. It can have missed the same changes.

### The supplier has missed changes

A node that was cut off but kept running can look complete to the others for up to 10 minutes, after exactly 7 days.
Without this check it would bring deleted accounts and ended sessions back. So a node refuses all changes from such a
supplier, and changes nothing. The log has these lines:

```text
Unable to proceed with consumer incremental - the supplier has missed changes of another server for too long.
The supplier can still have entries and sessions that were deleted on this server. [...]
Consumer was not able to apply changes.
```

- **Which supplier:** `peer_url` in the last line is its address.
- **Which server it has missed:** `s_uuid` in the first line. It can be the node that has this log. `supplier_has_until`
  is the last change of that server that the supplier has, or `None`, and `needed_from` is what it needs at least.

At most 10 minutes later the log line changes to `this server has missed changes of another server for too long`. The
state and the alert are the same for both lines, see [This node refuses a supplier](#this-node-refuses-a-supplier).

What to do:

1. If each `s_uuid` is a node that joined or was refreshed since the supplier was cut off, the supplier may be fine, and
   only not know that node yet. Wait 15 minutes. If the supplier has pulled and the refusal has ended, there is nothing
   else to do. If the log line changed to `this server has missed changes of another server for too long`, the purge of
   the supplier came first: the supplier must be refreshed, go on with step 3.
2. If the supplier never gets the changes of this node, or those of another node that this one knows, stop here and go
   to [that case](#the-supplier-never-gets-the-changes-of-this-node). Then the supplier can be the good node.
3. [Check that the supplier is the outdated node](#which-node-is-outdated). Take it out of the load balancer.
4. Look at what was changed on the supplier since it was cut off, and write it down. Nodes that refuse it do not get
   these changes.
5. Refresh the supplier from this node, or from another good one, with steps 2 and 3 of [Fix](#fix). Don't refresh this
   node from the supplier, except in [the case of step 2](#the-supplier-never-gets-the-changes-of-this-node): that
   brings deleted accounts back.
6. Repeat the changes that you wrote down.

**If the refusal ended without a refresh, and not as in step 1, refresh the supplier all the same.** Another node can
have taken the changes of the supplier and passed them on. Then this node accepts the supplier again, but the supplier
still has the deleted accounts and ended sessions.

The check only works on an upgraded node, and only if the supplier runs 1.13.0-rc.5 or later. **Upgrade every node.**
One that is not upgraded still accepts such a supplier.

#### The supplier never gets the changes of this node

This is the case if this node only pulls, and no other node pulls from it. It is also the case for two replicas that
pull from each other and from the same supplier, if the supplier pulls from neither of them. The supplier can't know
these nodes, so each `s_uuid` in the log is one of them.

Then the supplier can be the good node. Another server was away for almost exactly 7 days, the supplier took its
changes, and this node can't tell that from a supplier that was cut off. This does not end by itself.

1. [Check that the supplier was not cut off](#which-node-is-outdated). If it was, go on with step 3 of
   [the list above](#the-supplier-has-missed-changes).
2. Look at what was changed on this node, and write it down. A refresh deletes all changes that were made on this node
   itself, such as logouts, and the supplier does not have them.
3. Refresh this node from the supplier, with steps 2 and 3 of [Fix](#fix). If there are two such replicas, both refuse
   the supplier. **Refresh both from the supplier.** That also deletes what they only had from each other.
4. Repeat the changes that you wrote down.

### The server does not repair itself

A node that was off for more than 7 days refreshes itself if one of its suppliers has `automatic_refresh = true` in its
`server.toml`. A wrong refresh loses deletions and revoked access for good, so the node first compares what it knew when
it stopped with what the supplier has. All of this must be true, or nothing is changed:

- The node has made no change of its own since it started. A login is such a change too, because it stores a session.
- The supplier has every change that the node knew when it stopped, of every server.
- The supplier has a change of the last day, and by its clock the node was off for more than 7 days.
- One server made changes during the last 7 days without a break of more than a day, and the supplier has them. A
  running server makes one every 10 minutes, also if nobody uses it.

So keep the node out of the load balancer until its log says `Replication refresh was successful`. Otherwise the first
login means a repair by hand.

The node asks each supplier every 5 minutes, and stops after 4 refreshes from it that did not pass the check. A supplier
that can't be reached does not use up a try, and neither does an error such as a timeout. While a try runs, `/readyz` is
`refreshing` with 503. After a try that changed nothing, it is 200 again, and the node still has its old data.

**The log says why nothing was changed:**

| The log says                                                        | What to do                                                                                                                                                                                                                                                                                                                                                               |
| ------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `it has made changes since it started`                              | No other try can work either. Look at what was changed on it since the start, see below. The log also said `has now changed an entry itself` at the time of the first change                                                                                                                                                                                             |
| `The supplier misses changes that this server knew when it stopped` | `s_uuid` is the server that made them, and `known_until` and `supplier_has_until` are the times of the last one here and there. A refresh loses what is between. Look at what was changed then, see below. A supplier that runs upstream's server, or a release candidate before 1.13.0-rc.4, always gives this result, because it doesn't send all that the check needs |
| `the supplier has no recent changes`                                | The supplier has just started, or a clock is wrong. Correct the clock. If the node has tries left, it asks again. If not, refresh it by hand                                                                                                                                                                                                                             |
| `compared to the supplier it was not off for more than 7 days`      | A clock is or was wrong. Correct it, and refresh the node by hand if its suppliers still refuse it                                                                                                                                                                                                                                                                       |
| `there was more than a day without any change on the supplier`      | The supplier was off or cut off too. [Find out which node is outdated](#which-node-is-outdated)                                                                                                                                                                                                                                                                          |
| `the supplier is in another domain`                                 | See [Recovering From a Mismatch](../integrations/kubernetes_probes.md#recovering-from-a-mismatch)                                                                                                                                                                                                                                                                        |
| `could not refresh itself from this supplier in 4 tries`            | It does not ask this supplier again. Refresh it by hand                                                                                                                                                                                                                                                                                                                  |

There is no try at all, and the log has none of these lines, if:

- no supplier of the node has `automatic_refresh = true`. This is right for the node that created the domain, see
  [the deployment guide](../repl/deployment.md)
- the node was running, but cut off or suspended. Only a start can show how long a node was off
- the node was started a second time, or an offline `kubidmd` command that writes to the database ran first. This is
  also true for `kubidmd configtest`: it runs the migrations. The time of the stop is then overwritten. So **skip
  `configtest` on a node that was off for more than 7 days**, or refresh the node by hand

Starting the node again does not help in any of these cases: the node then no longer knows that it was off. Refresh it
by hand.

**To repair it by hand:**

1. Take the node out of the load balancer or DNS. It still signs people in with its old data.
2. [Find out which node is outdated](#which-node-is-outdated).
3. If the node was in use since its start, look at what was changed there, for example people who were disabled or
   sessions that were ended. If the supplier misses changes, look at what was changed between the two times on the
   server with this `s_uuid`, in its logs or its audit log. The outdated node still shows the result, such as a person
   who is disabled there. Write it down.
4. Refresh the outdated node from the good one. This is not checked, so be sure about the direction:

   ```bash
   # On the outdated node
   kubidmd refresh-replication-consumer -c /etc/kubidmd/server.toml \
       --i-want-to-refresh-this-servers-database \
       --from repl://idm2.example.com:8444
   ```

5. Repeat the changes that you wrote down, and [verify](#verify-recovery).

### Every supplier refuses

If all of the replication suppliers of a node refuse to send it their changes, the node stays ready: `/readyz`
answers 200. **It goes on signing people in with its old data, also people who were deleted on the other servers
since.** Only a node that was off for more than 7 days can [repair itself](#the-server-does-not-repair-itself). In all
other cases the repair is by hand. This is on purpose, and there is no setting for 503: a node can't know alone whether
it is the outdated one. If all servers were off for more than 7 days, each refuses the others, and with 503 nobody could
sign in.

So you must be told by monitoring. After 1 minute:

- `kubidm_replication_peers_refusing` on `/metrics` equals `kubidm_replication_peers`. Alert on it, see
  [the alert rules](health_and_metrics.md#fix) (`KubidmAllSuppliersRefuse`).
- The log has an error, at once and then every 10 minutes, that starts with
  `All N replication suppliers of this server refuse to send their changes` or
  `The only replication supplier of this server refuses to send its changes`. If this node was off for more than 7 days,
  other lines in its log say whether it [repairs itself](#the-server-does-not-repair-itself).
- `peers.refusing` in `/readyz` equals `peers.total`, and `message` says so.

What to do:

1. With two or more suppliers, this node is probably the outdated one. With one supplier, it can be either of the two:
   both get the same refusal and both can raise the alert.
2. [Find out which node is outdated](#which-node-is-outdated). Take the outdated node out of the load balancer or DNS,
   so that nobody signs in there. Never take out every node: if all of them refuse each other, keep the one with the
   newest content in service.
3. Refresh the outdated node from the good one, with steps 2 and 3 of [Fix](#fix).

The state ends by itself with the first pull or refresh that works, and the log then says that a supplier sends its
changes again. A supplier that only can't be reached does not count as refusing: it is in `peers.stale`, not in
`peers.refusing`. So the alert above also ends if one of several refusing suppliers can't be reached for a minute,
although nothing was repaired. Keep the alert on `degraded` too.

### Which node is outdated

A refresh deletes everything on the node that is refreshed, and takes the content of the other. The wrong way round, it
brings deleted accounts back and loses the newer changes. Before you refresh:

1. Look when each node was off, cut off from the others, or restored from a backup. The outdated node is the one that
   missed more than 7 days.
2. Look for a recent change, such as a person who was added or deleted in the last days. The outdated node doesn't have
   it.
3. With three or more nodes, a node that all of its suppliers refuse is probably the outdated one. Take it out of the
   load balancer now: it still answers 200, and people who were deleted can sign in there. It is not certain, because
   after a long split between two sites it can also be the only good one.

Don't go by `Incremental Replication Success` in the logs. Versions up to 1.13.0-rc.4 also write it when a supplier
refuses, so an outdated node can seem to be the one that works. With two nodes, both had their last success at the same
time anyway.

If both nodes have changes that the other one doesn't, choose the one to keep, and see
[Before you refresh](#before-you-refresh).

## Access stays on one node

Before 1.13.0, and in upstream, a node could miss that people lost access. They still counted as members of a group on
that node, and on the others not. This happened in two cases:

- A group was taken out of its parent group and also changed, for example renamed or given another description, before
  the node pulled.
- Two groups got the same name on two nodes, so both went to the recycle bin. The node that saw this first was wrong.

If groups are members of each other, such as `a` in `b` and `b` in `a`, they and their members could also keep access on
all nodes, or on a single server, after one of the groups lost it. And members could be missing on one node, after two
nodes created a group with the same UUID.

A fixed version prevents new cases, and the migration from Kanidm corrects old ones on its first start. Only a server
that ran a release candidate of 1.13.0 can still have some. To check, stop the server and run this on each node. It
reports `MemberOfInvalid`, and its log names the entries:

```bash
kubidmd database verify -c /etc/kubidm/server.toml
```

The check leaves out who is directly in a group that has temporary members, because those can end a moment later than
planned. For such a group, ask each node for its former members instead, and compare the groups:

```bash
kubidm person get alice --url https://idm1.example.com
kubidm person get alice --url https://idm2.example.com
```

To correct it, let the nodes compute the memberships again. Upgrade all nodes first, or the groups in a loop stay wrong.
Then:

1. Create a new group that is in no other group, for example `recompute`.
2. Add the group that was taken out of its parent to it. If that group is in the recycle bin or gone, add its former
   members instead.
3. Wait until all nodes have the change, then remove the group or the members from `recompute` again, and delete it.
4. Run the check again.

A dynamic group could also keep an account on one node. That happened if the account was in a name conflict, and was
then revived and changed so that it no longer matches the rule. The check doesn't find that, and the steps above don't
correct it. Change the description of the dynamic group instead: each node then applies the rule again.

## Changes that don't fit together

Two nodes can change the same entry before they replicate, in a way that doesn't fit together. An example is a group
that gets its first temporary member on one node, and is made a POSIX group on the other. A node that sees this repairs
the entry, and the log says what it did:

- **`Changes from two servers didn't fit together, and the entry was repaired`**: the entry is live. Look at
  `classes_removed` and `attributes_removed`. If you still want what is in there, set it again. For temporary members,
  the log has who lost access.
- **`Changes from two servers don't fit together, so the entry goes to the recycle bin on all servers`**: **after a week
  it is deleted for good.** To keep it, revive it before that, and set what is missing again.
- **`An entry was deleted on one server, and changed later on another one that didn't know`**: the deletion counts, and
  the entry is in the recycle bin on all nodes. If it should not be deleted, revive it within a week, and check the
  groups that it is in. `member_of` has those that the node still knew. Built-in entries that are not groups stay live,
  such as `admin`, and the
  [groups that protect others](../developers/designs/missing_builtin_entries.md#groups-that-protect-others) are
  restored.
- **`A built-in group is in the recycle bin`**: each start logs it, and the metric `kubidm_builtin_groups_in_conflict`
  counts it. Revive the group within a week. It is then in `idm_high_privilege` again, but not in its other groups. The
  log of the revive says so.
- **`SECURITY: this entry was taken out of groups`**: this can happen during a rolling upgrade, see below, or if two
  nodes change the members of `idm_high_privilege` at the same time. `restored` is the group that the entry was put back
  into, such as `idm_high_privilege`. Add it to those in `not_restored` if it should be in them.

```bash
kubidm recycle-bin revive --name admin <uuid>
```

**During a rolling upgrade**, nodes that are not upgraded yet still move such entries to their own recycle bin. An
upgraded node brings the entry back on all nodes if it gets that change from them, and logs that it was repaired. One of
the two changes can be lost, see `attributes_removed`. In other cases the entry stays in the recycle bin of the old node
only, and the first start after its upgrade logs `An entry is in the recycle bin of this server`, see below. Upgrade all
nodes within a week, and don't enable POSIX, temporary members or account policies for a group until that is done.

An old node also takes the entry out of all its groups, and that goes to all nodes. An upgraded node puts a privileged
group back into `idm_high_privilege`, so that lower administrators can't change it, and logs the other groups. An old
node itself can have the group without that protection until its next pull, so upgrade it soon.

- **To take a group out of `idm_high_privilege` on purpose, do it on an upgraded node.** On an old node it is undone
  each time, because it looks the same as what the old node does by itself. If another node changes the members of
  `idm_high_privilege` in the same moment, it can also come back once. Then take it out again. Groups that are protected
  only because they are in this group lose their protection with it. To keep it, add them to `idm_high_privilege` first.
- **After the upgrade of the last node, check that your own privileged groups are still in `idm_high_privilege`.** If a
  group lost that while all nodes were old, the new version can't know it. It restores the groups that Kubidm ships.

  ```bash
  kubidm group get idm_high_privilege --name admin
  ```

Before 1.13.0, and in upstream, each node decided this for itself. An entry could be in the recycle bin of one node and
live on the others, and **after a week that node deleted it on all of them**. Each start of a node logs such entries:
`An entry is in the recycle bin of this server, but it can be live on others`. For each of them:

1. Look for the entry on the other nodes, and find out if somebody deleted it on purpose.
2. To keep it, revive it on the node that has the message, within a week from the last change of the entry. It is then
   live on all nodes. Check its members, and the groups that it is in:

   ```bash
   kubidm recycle-bin revive --name admin <uuid> --url https://idm1.example.com
   ```

   The revive removes attributes that don't fit, such as temporary members or the gid number. The log has them, and
   their values if they are not secret. Set them again. A POSIX group could otherwise get another gid number.
3. If the revive fails because an attribute is missing, the entry is broken on this node. Note what it has on a node
   where it is live, and create it again.
4. If it should be gone, delete it on a node where it is live.

## Clocks that are far apart

Keep the clocks of all nodes in sync. If they are more than 10 minutes apart, and two nodes change the same entry in a
way that [doesn't fit together](#changes-that-dont-fit-together), the nodes can keep different values. **Access that was
removed on one node can then remain on another one**, for example of a temporary member or a POSIX group. Further
replication doesn't correct that, and `kubidmd database verify` doesn't report it. Deletions are not affected.

A node logs this warning each time it gets changes that are too far ahead of its own clock:

```text
Incoming changes from <server uuid> are further than 600 seconds in the future.
```

If you see it:

1. Compare the time of all nodes, for example with `chronyc tracking` or `date -u`, and correct the wrong one.
2. Search the logs of all nodes for `Changes from two servers didn't fit together` since the clock was wrong. Compare
   these entries on every node, and also the groups where you removed access in that time. Look at temporary members and
   POSIX attributes:

   ```bash
   kubidm group get <group> --name idm_admin --url https://idm1.example.com
   ```

3. If they differ, set **the same attribute** again, or remove it again, on the node that still has it. Another change
   of the entry, such as its description, doesn't help.

## A removed member is back in a built-in group

Up to and including 1.13.0-rc.3, a server could undo changes to built-in groups that were made on another server. It
happened if the change was made while the server was stopped, or in the last seconds before (`task_poll_interval`), and
the server then started. For a pre-release every start counts, for other versions only one that upgraded to a new
`MAJOR.MINOR`. `kubidmd domain remigrate` did the same. Kanidm 1.12 has the same code.

If you run more than one server, check this once **all** of them run a later version. An older one can still do it.

1. Compare the members with the people who should be there. Start with the groups that give the most access:

   ```bash
   for group in idm_admins system_admins domain_admins idm_high_privilege idm_people_admins idm_group_admins \
       idm_unix_admins idm_oauth2_admins idm_service_account_admins idm_access_control_admins; do
       echo "== ${group}"
       kubidm group list-members "${group}" --name idm_admin
   done
   ```

   Then do the same for every other group that `idm_high_privilege` lists, such as `idm_service_desk`,
   `idm_account_policy_admins`, `idm_recycle_bin_admins`, `idm_schema_admins` and `idm_people_on_boarding`, and for the
   other built-in groups that you ever changed. Your own groups were not affected.
2. Think of people who left or changed roles around a restart or an upgrade. The change itself succeeded, and no message
   says that it was undone. If you keep the logs or the audit log, look for changes to these groups shortly before a
   server started.
3. Remove who should not be there, and add who is missing. If a person should have had no access at all, also look at
   what the account did since.
4. If you changed the password badlist at such a time, check it too.
5. If you ran 1.13.0-rc.2 or rc.3 and allowed [temporary access](../accounts/time_bounded_membership.md) to a built-in
   group at such a time, check that the group still exists. With a limit (`enable-temporary --max`), it can be in the
   recycle bin on all servers, as a conflict. Its members then lack the access that it gave. `recycle-bin revive`
   refuses it with a schema error for `max_grant_duration`. There are two ways back:
   - **Restore a backup from before the change.** This loses every later change. If the restored server pulls from one
     that is not restored, the damage comes back, so stop all servers first. Restore on one, and set its
     `[replication."repl://..."]` sections to `allow-pull` with `consumer_cert`, so that it doesn't pull. Then start the
     others one at a time and refresh each from it, with step 3 of [Fix](#fix). Once all have the group, put the
     configuration back. If the backup is more than 7 days old, `allow-pull` matters even more, see
     [Restoring Old Content](../backup_and_restore.md#restoring-old-content-in-a-replicated-deployment).
   - **Wait** until the group
     [can be created again](../developers/designs/missing_builtin_entries.md#get-the-entry-back), after about two weeks,
     and then add your own members again.

## Verify recovery

- `/readyz` on the refreshed node: `"serving_ready":"ready"`, `"replication_state":"healthy"`, `peers.healthy` equal to
  `peers.total`, `peers.foreign` 0.
- `kubidmd domain show` prints the same `domain_uuid` on every node.
- A change made on one node (for example `kubidm group create runbook_probe --name idm_admin`, then
  `kubidm group delete runbook_probe --name idm_admin`) is visible on the other nodes within a few
  `task_poll_interval`s.

## See also

- [Replication administration](../repl/administration.md)
- [Replication states and the domain mismatch guard](../integrations/kubernetes_probes.md#replication-states)
- [Health endpoints and metrics](health_and_metrics.md)
