# Replication: Stale Node or Refresh Required

A replica stopped receiving changes, or a supplier told it that it must be refreshed.

## Symptoms

- `/readyz` answers 503 with `"replication_state":"refresh_required"`, `catching_up` or `failed`.
- `/readyz` answers 200 but `replication_state` stays `degraded`, or `peers.foreign` is not 0 and `message` says
  `Degraded: N peer(s) in another domain; operator action required`.
- Changes made on one node do not show up on another.

## Check

```bash
curl -sk https://idm1.example.com:8443/readyz
```

| `replication_state` / `peers` | Meaning                                                                           | Section        |
| ----------------------------- | --------------------------------------------------------------------------------- | -------------- |
| `degraded`, `foreign` = 0     | A supplier had no successful sync for 4 × `task_poll_interval` (1 minute)         | Fix, step 1    |
| `degraded`, `foreign` > 0     | A supplier answered from another domain; never recovers on its own                | Fix, steps 2-4 |
| `refresh_required`            | Behind the supplier's changelog (offline > 7 days), or a domain mismatch          | Fix, steps 2-4 |
| `catching_up`                 | Fresh replica waiting for its first refresh from its `automatic_refresh` supplier | Fix, step 1    |
| `failed`                      | Applying what suppliers send has failed for 20 intervals (5 minutes)              | Fix, steps 2-4 |
| `refreshing`                  | A full refresh is running; wait                                                   |                |

Logs on the affected node (`journalctl -u kubidmd`) name the supplier:

- `Consumer is out of date and must be refreshed. You must manually resolve this situation.`
- `Consumer was not able to apply changes.` or `Consumer was not able to apply refresh.`
- `Unable to connect to supplier, tried to connect to ...` or `Unable to resolve '<origin>' to ip:port.`
- `Replication TLS setup error, disconnecting client` (certificates, see [TLS rotation](tls_rotation.md)).

Compare the domain of both sides; refresh only from a node of the intended domain:

```bash
kubidmd domain show -c /etc/kubidm/server.toml          # domain_uuid must match on every node
kubidmd show-replication-certificate-metadata -c /etc/kubidm/server.toml   # expired : false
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
   kubidmd refresh-replication-consumer -c /etc/kubidm/server.toml \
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

**If the node is still running**, do not restart it. Refresh it from a node that has the entry, with steps 2 and 3 of
[Fix](#fix). Do this within a week of the first failed backup. Later, the node can turn the entry into a deletion, which
then removes the entry on the other nodes.

**If the node does not start any more:**

1. Stop the service. Move the database file (`db_path`) to another directory, with the `-wal`, `-shm` and `-journal` files
   beside it where they exist. Keep them: they are the only copy of changes that this node had not sent.
2. Start the node. It creates an empty database with a new replication certificate.
3. Exchange the certificates with the other nodes again, as described in
   [TLS rotation](tls_rotation.md#replication-certificates).
4. Refresh the node, with steps 2 and 3 of [Fix](#fix).

Then check the entry on every node. If it is missing everywhere, create it again. Add it to its groups again if they lost
it.

### The node refuses changes

The node stores no more entries like that. Instead it refuses all changes from that supplier, and changes nothing. The log
has `the supplier sent a change of an entry that this server does not have`, with the UUID.

| Log says                               | `replication_state` | What to do                                                |
| -------------------------------------- | ------------------- | --------------------------------------------------------- |
| `This server must be refreshed`        | `refresh_required`  | Refresh this node. `automatic_refresh` does it on its own |
| `Check whether this entry was deleted` | `failed`            | Look up the UUID on the other nodes, then decide as below |

- If the entry was deleted on purpose, **the supplier is out of date**. Refresh the supplier from this node or from another
  good one. Do not refresh this node from it: that brings deleted entries back.
- If the entry should exist, refresh this node from a node that has it.

> **A refresh loses the changes that the refreshed node had not sent yet.** This includes logouts, revoked sessions and
> revoked keys. Look at what was changed on that node since it last replicated, and repeat it after the refresh.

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
