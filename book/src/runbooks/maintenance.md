# Maintenance: Drain, Fence and Resume a Node

How to take one node out of service for a reindex or a consistency check, and how to bring back a node that is stuck in
maintenance.

## Symptoms

- `/readyz` answers 503 with `"message":"Node is unavailable for maintenance (state: Fenced)"` (or `Draining`,
  `Maintenance`, `Recovering`, `Failed`).
- `/maintenance` reports a `state` other than `serving`.
- Changes on that node fail with HTTP 503 and `MT0001NodeInMaintenance`. Every write transaction is refused while the
  node is not `serving`, including `kubidmd recover-account`, which prints `Error - you should inspect the logs.` and
  logs `error during recover-account | err: MT0001NodeInMaintenance`.
- Logins and re-authentication on that node fail with the same error, because the node can't record the session. Log in
  through another node. Sessions that exist keep reading, and anonymous logins, LDAP binds, RADIUS and Unix (PAM and SSH
  keys) logins still work, because they record no session. Ending maintenance needs no login.

## Check

```bash
curl -sk https://idm1.example.com:8443/maintenance        # state and capabilities, no operation ID
kubidmd maintenance status -c /etc/kubidmd/server.toml     # state, active operation ID and last error
kubidmd maintenance -o json status -c /etc/kubidmd/server.toml
```

The `kubidmd maintenance` commands talk to the admin socket (`adminbindpath` of the configuration): run them on the
node, as root or as the server user. Read the state from `/maintenance`: the message of `/readyz` is for people, and
writes the state in another casing (`Fenced`, not `fenced`).

| State         | Meaning                                                              |
| ------------- | -------------------------------------------------------------------- |
| `draining`    | Waiting for in-flight writes before fencing                          |
| `fenced`      | Writes fenced, waiting for the next maintenance step                 |
| `maintenance` | `reindex` or `verify` is running                                     |
| `recovering`  | The node is receiving replication changes from a peer (`sync-until`) |
| `failed`      | A step failed; `maintenance status` shows the last error             |

## Fix

Planned maintenance of node B with replication peer A. Every step of one operation uses the same operation ID.

1. Drain B and keep the fence it prints:

   ```bash
   OP=$(uuidgen)
   kubidmd maintenance -o json drain --operation-id "$OP" -c /etc/kubidmd/server.toml > drain.json
   ```

2. On A, wait until A has everything B had (skip without replication). `timed_out` is retryable: run it again.

   ```bash
   kubidmd maintenance sync-until --operation-id "$OP" --fence "$(jq -c .output.fence drain.json)" \
       -c /etc/kubidmd/server.toml
   ```

3. On B, run the operation, `reindex` or `verify`:

   ```bash
   kubidmd maintenance run --operation-id "$OP" verify -c /etc/kubidmd/server.toml
   ```

4. With replication, capture a fence on A (`kubidmd maintenance -o json fence`) and run `sync-until` with it on B.
5. On B, serve again:

   ```bash
   kubidmd maintenance resume --operation-id "$OP" -c /etc/kubidmd/server.toml
   ```

A node **stuck** in maintenance (the orchestrator died, the state is `failed`):

1. Read the active operation ID and the last error: `kubidmd maintenance status -c /etc/kubidmd/server.toml`.
2. On `busy`, wait and repeat the same command with the same operation ID: `busy` never changes any state.
3. If the last error is a failed `verify`, `/readyz` also reports `database_health` `unhealthy`: fix the data first
   (reindex, [refresh](replication.md) or restore). `resume` clears the failed verification, so only resume a node that
   is fit to serve.
4. Resume with the operation ID that `status` printed: `kubidmd maintenance resume --operation-id <uuid> -c ...`.

## Verify recovery

- `kubidmd maintenance status` and `/maintenance` report `serving`.
- `/readyz` answers 200 with `"serving_ready":"ready"`.
- A change made through this node succeeds again.

## See also

- [Draining a node for maintenance](../integrations/kubernetes_probes.md#draining-a-node-for-maintenance)
- [Maintenance control protocol](../developers/designs/maintenance_control_protocol.md)
- [Health endpoints and metrics](health_and_metrics.md)
