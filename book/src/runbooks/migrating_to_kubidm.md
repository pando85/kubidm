# Upgrade: Migrating from Kanidm

Replacing a running upstream Kanidm server with Kubidm. The full procedure is
[Migrating from Kanidm](../migrating-from-kanidm.md): follow it, this page only lists the checks around it.

## Symptoms

- A planned migration of a Kanidm 1.12.x or 1.13.x deployment to Kubidm.
- After the swap, Kubidm refuses to start, or starts but clients, passkeys or replication misbehave.

## Check

Before the swap, run `version` and `domain upgrade-check -c /data/server.toml` with the upstream kanidmd binary on the
server. Every item of `upgrade-check` must be `PASS`.

Older upstream Kanidm releases first upgrade with upstream, one series at a time, to Kanidm 1.12.x
([prerequisites](../migrating-from-kanidm.md#prerequisites)).

## Fix

1. Back up with the upstream Kanidm version that wrote the database, and copy the whole data directory, as in
   [Back up](../migrating-from-kanidm.md#1-back-up).
2. Change only the image (or the package): the data volume, `/data/server.toml`, and the environment variables and
   command of upstream kanidmd keep working ([Change the image](../migrating-from-kanidm.md#2-change-the-image)).
3. Replicated deployments: stop all nodes and migrate them in the same window; upstream Kanidm and Kubidm nodes never
   replicate with each other ([Replicated deployments](../migrating-from-kanidm.md#replicated-deployments)).
4. Once the first Kubidm node is up, take a new backup with Kubidm: backups and PITR bases are only restorable by the
   version series that wrote them (see [Upgrade Kubidm](upgrade_kubidm.md), step 6).
5. If Kubidm refuses to start, nothing was changed: go back to the upstream Kanidm image and read
   [Troubleshooting](../migrating-from-kanidm.md#troubleshooting).

## Verify recovery

- `kubidmd version` prints Kubidm, and `/readyz` answers 200 with `"serving_ready":"ready"`.
- `kubidmd domain show -c /data/server.toml` prints the same `domain_uuid` as before the swap.
- An existing account logs in with an existing client, and on replicated deployments every node reports
  `"replication_state":"healthy"`.

## See also

- [Migrating from Kanidm](../migrating-from-kanidm.md)
- [Upgrade Kubidm](upgrade_kubidm.md)
- [Health endpoints and metrics](health_and_metrics.md)
