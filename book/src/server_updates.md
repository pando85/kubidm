# Server Updates

## Supported Version Upgrades

Only the newest release gets fixes, including security fixes, so upgrade to it when it comes out.

You can skip releases, but not a `MAJOR.MINOR` series. From 1.13.0 you can upgrade directly to 1.13.7 or 1.14.3. To get
from 1.13 to 1.15, first upgrade to the newest 1.14 release. The server refuses to skip a series.

The [support](support.md#upgrade-policy) page has the details.

## Replicated Servers

Upgrade all nodes of a topology in one go.

- **Patch upgrades** (such as 1.13.0 to 1.13.1) keep replicating while nodes differ.
- **Minor upgrades** (such as 1.13 to 1.14): nodes on different versions don't exchange changes until all are upgraded.
  Logouts, disabled accounts and revoked keys don't reach the other nodes in that time, so make urgent ones on every
  node. Change the members of a group on one node only in that time: of two changes on different nodes, the later one
  wins. Up to and including 1.13.0-rc.4, the upgrade of the last node could undo a change of `idm_high_privilege`
  without a message. A group of yours that is missing there has lost the protection of privileged groups. A node that
  has failed to apply changes for 20 replication intervals (5 minutes by default) answers `/readyz` with 503 until
  replication works again.
- **From a release candidate to the first stable release:** nodes also don't exchange changes until all are upgraded.
  Once one node runs the stable release, **don't start another one on the release candidate again**, move it straight to
  the stable release. Each start of a release candidate adds the members that Kubidm ships to the built-in groups again.
  When the nodes then replicate, that undoes what you changed on the stable node: a group that you added to
  `idm_high_privilege` can be gone, and one that you removed can be back.

Replication between pre-release or devel builds of different versions is unsupported, and so is replication with Kanidm
servers.

## General Update Notes

During some upgrades the Kubidm project must apply new constraints or limits on your data. If we are unable to migrate
these without disruption, we rely on administrators to make informed choices before the upgrade can proceed.

When these are required, we will tell you one `MAJOR.MINOR` series ahead, so that you have time to make changes. To
check for changes that will affect your instance you should run.

```bash
kubidmd domain upgrade-check

# Running domain upgrade check ...
# domain_name            : localhost
# domain_uuid            : 7dcc7a71-b488-4e2c-ad4d-d89fc49678cb
# ------------------------
# upgrade_item           : gidnumber range validity
# status                 : PASS
```

If _any_ task yields a `FAIL` then a future upgrade will also fail. A `FAIL` status will provide you a list of actions
and affected entries that must be resolved before the next upgrade can complete successfully. If all tasks yield a
`PASS` status then you can begin the upgrade process.

## Back Up Before and After

Before every upgrade, take a backup with the version that is running, and keep that version's binary or image
([step 1 of the upgrade runbook](runbooks/upgrade_kubidm.md#fix)). Take another one right after the upgrade, because a
server only restores backups of its own version series ([step 6](runbooks/upgrade_kubidm.md#fix)).

Downgrades are not possible. To go back, restore the backup from before the upgrade with the old version: see
[Roll back](runbooks/upgrade_kubidm.md#roll-back). Versions up to 1.13.0-rc.3 can't always restore over the upgraded
database file, which then has to be moved aside first.

Follow the procedure for your installation: [Docker](#docker-update-procedure), [packages](#package-update-procedure) or
the [Helm chart](#helm-chart-update-procedure).

## Docker Update Procedure

Docker doesn't follow a "traditional" method of updates. Rather you remove the old version of the container and recreate
it with a newer version. This document will help walk you through that process.

> [!TIP]
>
> You should have documented and preserved your Kubidm container create / run command from the server preparation guide.
> If not, you'll need to use `docker inspect` to work out how to recreate these parameters.

### Upgrade Check

Perform the pre-upgrade check.

```bash
docker exec -i -t <container name> \
  kubidmd domain upgrade-check

# Running domain upgrade check ...
# domain_name            : localhost
# domain_uuid            : 7dcc7a71-b488-4e2c-ad4d-d89fc49678cb
# ------------------------
# upgrade_item           : gidnumber range validity
# status                 : PASS
```

### Preserving the Previous Image

You may wish to preserve the previous image before updating. This is useful if an issue is encountered in upgrades.

```bash
docker tag ghcr.io/pando85/kubidmd:latest ghcr.io/pando85/kubidmd:<DATE>
docker tag ghcr.io/pando85/kubidmd:latest ghcr.io/pando85/kubidmd:2022-10-24
```

### Update your Image

Pull the latest version of Kubidm.

```bash
docker pull ghcr.io/pando85/kubidmd:latest
docker pull ghcr.io/pando85/radius:latest
docker pull ghcr.io/pando85/kubidm-tools:latest
```

### Perform a backup

See [step 1 of the upgrade runbook](runbooks/upgrade_kubidm.md#fix) and [backup and restore](backup_and_restore.md).

### Update your Instance

> [!WARNING]
>
> Downgrades are not possible. It is critical you know how to backup and restore before you proceed with this step.

Docker updates operate by deleting and recreating the container. All state that needs to be preserved is within your
storage volume.

```bash
docker stop <previous instance name>
```

You can test that your configuration is correct with the new version, and the server should correctly start.

```bash
docker run --rm -i -t -v kubidmd:/data \
    ghcr.io/pando85/kubidmd:latest /sbin/kubidmd configtest
```

Skip `configtest` on a replicated server that was off for more than 7 days. It writes to the database, and the server
then [no longer refreshes itself](runbooks/replication.md#the-server-does-not-repair-itself). If you did run it, refresh
the server by hand.

You can then follow through with the upgrade by running the create / run command with your existing volume.

```bash
docker run [Your Arguments Here] -v kubidmd:/data \
    OTHER_CUSTOM_OPTIONS \
    ghcr.io/pando85/kubidmd:latest
```

Once you confirm the upgrade is successful, take a new backup with the new version, because a server only restores
backups of its own version series. With WAL archiving, see
[step 6 of the upgrade runbook](runbooks/upgrade_kubidm.md#fix) for the name that makes the backup a recovery base.

```bash
docker exec <new instance name> kubidmd database backup /data/post-upgrade.json.gz
```

Then you can delete the previous instance

```bash
docker rm <previous instance name>
```

Upgrades are performed in a single transaction and no changes to your data are made unless the upgrade was successful.
So if the new version fails to start, you can go back to the previous one.

```bash
docker stop <new instance name>
docker start <previous instance name>
```

If you deleted the previous instance, you can recreate it from your preserved tag instead.

```bash
docker run [Your Arguments Here] -v kubidmd:/data \
    OTHER_CUSTOM_OPTIONS \
    ghcr.io/pando85/kubidmd:<DATE>
```

Once the new version has started, the previous one may refuse the database. To go back then, or if the previous version
fails to start, don't just start it again: follow [Roll back](runbooks/upgrade_kubidm.md#roll-back).

## Package Update Procedure

1. Run `kubidmd domain upgrade-check`, take a backup and keep the old package
   ([step 1 of the upgrade runbook](runbooks/upgrade_kubidm.md#fix)).
2. Stop the server, install the new package, check the configuration with the new version and start it:

   ```bash
   systemctl stop kubidmd
   # install the new package
   kubidmd configtest -c /etc/kubidmd/server.toml
   systemctl start kubidmd
   ```

   Skip `configtest` on a replicated server that was off for more than 7 days. It writes to the database, and the server
   then [no longer refreshes itself](runbooks/replication.md#the-server-does-not-repair-itself). If you did run it,
   refresh the server by hand.

3. Check that it serves (`/readyz` answers 200).
4. Take a new backup right after the upgrade ([step 6 of the upgrade runbook](runbooks/upgrade_kubidm.md#fix)):

   ```bash
   kubidmd database backup -c /etc/kubidmd/server.toml /var/lib/private/kubidmd/post-upgrade.json.gz
   ```

## Helm Chart Update Procedure

1. Run the upgrade check and take a backup with the version that is running:

   ```bash
   kubectl exec <release>-0 -- kubidmd domain upgrade-check
   kubectl exec <release>-0 -- kubidmd database backup /data/pre-upgrade.json.gz
   helm history <release>   # note the revision, to roll back
   ```

2. From a checkout of the new release, upgrade with the values you installed with. If they set `image.tag` or
   `image.digest`, set the new one.

   ```bash
   helm upgrade <release> ./charts/kubidm -f <your values file>
   kubectl rollout status statefulset <release>
   ```

3. Take a new backup right after the upgrade ([step 6 of the upgrade runbook](runbooks/upgrade_kubidm.md#fix)):

   ```bash
   kubectl exec <release>-0 -- kubidmd database backup /data/post-upgrade.json.gz
   ```

To go back, follow [Roll back](runbooks/upgrade_kubidm.md#roll-back): `helm rollback` alone doesn't restore the
database.
