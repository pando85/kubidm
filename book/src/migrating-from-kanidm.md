# Migrating from Kanidm

Kubidm is a downstream extension of [Kanidm](https://github.com/kanidm/kanidm). A server running a supported upstream
Kanidm release migrates to Kubidm by **changing only the container image**. The data volume, the database file, the
configuration file, environment variables, ports, the healthcheck and the clients you already have keep working.

This page is the operator guide. The guarantees behind it, and the rules developers follow to keep them, are in the
[Kanidm storage compatibility contract](kanidm-compatibility.md).

> [!WARNING]
>
> Migration is **one-way**. Once Kubidm has opened a Kanidm database there is no supported way back to Kanidm other than
> restoring the backup you took before the migration. Take that backup and keep it. How to restore it is in the
> [FAQ](#faq).

## Before you start

### Prerequisites

- **A supported source version.** Run upstream Kanidm **1.12.x**, and update to its latest patch release first: the
  automated tests migrate databases of Kanidm 1.12.4. Kubidm `1.13.x` tracks the storage-compatible upstream 1.13
  series, so it is also meant for databases of Kanidm 1.13.x. That is not tested with a release yet, because Kanidm
  1.13.0 is not out.
- **Older Kanidm releases upgrade with upstream first**, one upstream series at a time, with a backup before each step:
  - 1.11.x → Kanidm 1.12.4 → Kubidm 1.13.x (tested with the latest 1.11.x)
  - 1.10.x → Kanidm 1.11.3 → Kanidm 1.12.4 → Kubidm 1.13.x

  Skipping a series is never supported. Kubidm refuses to start on an unsupported domain level and leaves the database
  untouched. See the [historical upgrade path](kanidm-compatibility.md#historical-upgrade-path).
- **A database backup** made by your current Kanidm version (see [below](#1-back-up)).
- **A maintenance window.** The server is down from the moment you stop Kanidm until Kubidm finishes its startup
  migration. For replicated deployments every node is in the same window (see [Replication](#replicated-deployments)).
- **No changes until every server runs Kubidm.** From the backup until the last server is migrated and
  [verified](#3-verify), don't add, change or remove people, groups, memberships, credentials or OAuth2 clients, and
  stop tools that do, such as sync jobs and operators. A change made after the backup is lost if you have to go back to
  Kanidm. With several servers, a server that is migrated later can also undo a change that was made on one that is
  already migrated, for example bring a removed administrator back.
- **Your current run command, compose file or manifests**, so that you change only the image.

### Kubidm versions and image tags

Kubidm `MAJOR.MINOR` matches the upstream storage series it is compatible with (currently `1.13`). `PATCH` is Kubidm's
own and is independent of upstream patch numbers.

| Component   | Kanidm image              | Kubidm image                   |
| ----------- | ------------------------- | ------------------------------ |
| Server      | `docker.io/kanidm/server` | `ghcr.io/pando85/kubidmd`      |
| Tools (CLI) | `docker.io/kanidm/tools`  | `ghcr.io/pando85/kubidm-tools` |
| RADIUS      | `docker.io/kanidm/radius` | `ghcr.io/pando85/radius`       |

Release images are tagged `X.Y.Z`, `X.Y` and `latest`; `devel` follows the `master` branch. Pin `X.Y.Z` in production,
and move it with each release: [only the newest release gets fixes](support.md#releases), also when you pin `X.Y`.

Pre-releases are tagged only with their full version, such as `1.13.0-rc.7`, and do not move `X.Y` or `latest`. The
current Kubidm release is the release candidate `1.13.0-rc.7`: `1.13` and `latest` are published with stable 1.13.0, so
the examples below pin `1.13.0-rc.7`.

Like the upstream images, every Kubidm image is published for `linux/amd64` and `linux/arm64` under the same tag, so the
swap is the same on arm64 (aarch64) hosts: the container runtime pulls the image for its architecture.

### Check your dynamic groups

Skip this if you never created a dynamic group (class `dyngroup`) yourself. Kubidm keeps your dynamic groups and their
rules, but some of them **have no members after the migration, and the people in them lose the access that the group
gave them**:

- a dynamic group that is in a built-in group, such as `idm_people_admins`, directly or through other groups,
- one whose rule depends on its own membership,
- one whose rule excludes the members of such a group.

Otherwise whoever comes to match the rule would get the privileges of the built-in group. List your dynamic groups with
the groups that they are in, while Kanidm still runs. This needs the `kanidm` command line tool and
[jq](https://jqlang.org/):

```bash
kanidm login -D idm_admin
kanidm group list -D idm_admin -o json | jq -r '
    def builtin: .uuid[0] | startswith("00000000-0000-0000-0000-");
    [.[] | select(builtin) | .spn[0]] as $builtin
    | .[] | select((.class | index("dyngroup")) and (builtin | not))
    | "\(.spn[0])",
      "  built-in groups: \([(.memberof // [])[] | select(IN($builtin[]))] | join(", "))",
      "  other groups: \([(.memberof // [])[] | select(IN($builtin[]) | not)] | join(", "))"'
```

No output means that you have none. For each group that is listed:

- **If it is in a built-in group**, give the people who need that access a membership of their own, in a group with a
  list of members. Then take the group that leads there out of the built-in group.
- **Check its rule**, in the file or command that you created it with, because `idm_admin` can't see rules in Kanidm. A
  rule may not name, with `memberof` or `directmemberof`, its own group, one of the `other groups` that its group is in,
  or a dynamic group whose rule leads back to it. Otherwise whoever was in the group once stays in it.

Also make sure that you can sign in as `idm_admin`. If you miss a group, the log of the first start has an error that
begins with `A dynamic group has no members until this is corrected`, with the command to correct it. The members are
back as soon as you do. See [Dynamic Groups Without Members](accounts/groups.md#dynamic-groups-without-members).

Other dynamic groups can gain and lose members too, because Kubidm corrects those that did not follow their rule.

### Default members of built-in groups

Skip this if you never removed a member from a built-in group.

The migration of a Kanidm 1.12 database adds the members that built-in groups ship with again, as the upgrade to Kanidm
1.13 does. A member that you removed on purpose is back after the first start, with the rights of that group. An example
is `idm_admins` in `idm_unix_admins`.

Note them before you migrate. This command shows who is in a group now:

```bash
kanidm group list-members -D idm_admin idm_unix_admins
```

After the migration, [remove them again](#remove-default-members-again). The comparison of the memberships there also
shows the ones that you did not note.

## The image swap

### 1. Back up

While Kanidm still runs, record who is in which group, to [compare it afterwards](#compare-the-memberships). This needs
the `kanidm` command line tool and [jq](https://jqlang.org/):

```bash
kanidm login -D idm_admin

list_memberships() {
    for kind in group person service-account; do
        kanidm "$kind" list -D idm_admin -o json |
            jq -r '.[] | .spn[0] as $name | ((.member // [])[] | "\($name) has member \(.)"),
                ((.memberof // [])[] | "\($name) is in \(.)")'
    done | sort
}
list_memberships > memberships-before.txt
```

Then stop the Kanidm server and make an offline backup with the **Kanidm** image you are currently running, then copy
the whole volume as well. Keep both until you are satisfied with the migration.

```bash
docker stop kanidmd

# Logical backup, made by the version that wrote the database.
docker run --rm -i -t -v kanidmd:/data \
    docker.io/kanidm/server:1.12.4 \
    /sbin/kanidmd database backup -c /data/server.toml /data/kanidm-pre-kubidm.json

# File level copy of the whole volume (database, keys, certificates, config).
docker run --rm -v kanidmd:/data -v "$PWD":/backup alpine \
    tar -C /data -czf /backup/kanidmd-volume-pre-kubidm.tar.gz .
```

Never point Kanidm and Kubidm at the same live database at the same time. If you want to rehearse, copy the volume and
test against the copy.

### 2. Change the image

Docker:

```bash
docker rm kanidmd
docker run [your existing arguments] -v kanidmd:/data \
    ghcr.io/pando85/kubidmd:1.13.0-rc.7
```

Docker Compose:

```diff
 services:
   kanidmd:
-    image: docker.io/kanidm/server:1.12.4
+    image: ghcr.io/pando85/kubidmd:1.13.0-rc.7
     volumes:
       - kanidmd:/data
```

Kubernetes (Deployment or StatefulSet):

```diff
       containers:
         - name: kanidmd
-          image: docker.io/kanidm/server:1.12.4
+          image: ghcr.io/pando85/kubidmd:1.13.0-rc.7
```

Everything else stays as it is: the volume and its mount at `/data`, `/data/server.toml` (including `db_path`, for
example `/data/kanidm.db`), the TLS files, `KANIDM_*` environment variables, the container user, ports `8443` and
`3636`, the healthcheck and any `command:` that calls `kanidmd`. If you use the [Helm chart](#helm-chart) in this
repository, point it at your existing volume and configuration instead.

On first start Kubidm performs a one-time conversion: it keeps the Kanidm domain and patch levels and serialised data,
and adds the Kubidm-only built-in entries and access controls. Allow the same startup time you would allow for an
upstream upgrade (the server may reindex). It also corrects memberships that Kanidm left wrong. People can lose or gain
access by that. The log has a line `Corrected the access of an entry` for each person and group affected, with the
groups that they gained and lost.

With a very large database, such as tens of thousands of people, the first start can take several minutes. Nothing may
stop the server during that time, such as a Kubernetes probe or a service manager with a start timeout: it would begin
again from the start. Nothing is lost if that happens. Allow 30 minutes:

- **systemd**: the units in the Kubidm packages allow 30 minutes. If you use a unit of your own, set
  `TimeoutStartSec=30min` in its `[Service]` section, because the default is 90 seconds.
- **Kubernetes**: the Helm chart allows 30 minutes. For manifests of your own, see the
  [startup probe](integrations/kubernetes_probes.md#startup-probe-healthz).
- **Docker and Podman**: the health check of the Kubidm image allows 30 minutes. If you set your own start period, with
  `--health-start-period` or `start_period` in a compose file, raise it. This matters if something restarts unhealthy
  containers, such as Docker Swarm, `--health-on-failure` of Podman or an autoheal container.

### 3. Verify

```bash
# The server is up and ready.
curl -sk https://idm.example.com/status
curl -sk https://idm.example.com/readyz

# The binary is Kubidm.
docker exec kanidmd kanidmd version

# Existing credentials, sessions and data work with your existing client.
kanidm login -D idm_admin
kanidm person get <some-person>
kanidm group get <some-group>
kanidm system oauth2 list
```

Also check:

- users can log in with passwords and passkeys (WebAuthn depends on the unchanged `domain` and `origin`),
- OAuth2 clients still log in and refresh tokens,
- LDAP binds and RADIUS still work,
- Unix clients still resolve users (`getent passwd <user>`) and log in.

#### Compare the memberships

List the memberships again with the function of step [1](#1-back-up), and compare the two files:

```bash
kanidm login -D idm_admin
list_memberships > memberships-after.txt
diff memberships-before.txt memberships-after.txt
```

- **A line that starts with `<` is a membership that is gone.** Look for the person or group in the log of the first
  start. If a line `Corrected the access of an entry` names it with that group, Kanidm had left the membership wrong,
  and the person should not have had it. If not, a membership got lost: don't continue, keep the backup and
  [open an issue](https://github.com/pando85/kubidm/issues/new/choose).
- A line `> <group> has member <member>` with a built-in group that you had before can be a default member that you had
  removed, see [below](#remove-default-members-again).
- Lines that start with `>` are new. Kubidm adds built-in groups, such as `idm_access_review_admins`,
  `idm_approval_admins`, `idm_dyngroup_admins` and `idm_scim_provisioning_admins`. Members of `idm_admins` and
  `system_admins` join them, and the new groups join `idm_high_privilege`. People join
  `idm_people_self_display_name_write`.
- Look closely at a new line that names a person, or a group that you made. Only those built-in groups are expected
  there, and groups that the same log line says were gained.

#### Remove default members again

The migration adds the [default members of built-in groups](#default-members-of-built-in-groups) again. Remove each one
that you don't want, and check the group:

```bash
kanidm group remove-members -D idm_admin idm_unix_admins idm_admins
kanidm group list-members -D idm_admin idm_unix_admins
```

If `idm_admin` is refused, use `admin`.

- A stable release adds them once, at its first start on the Kanidm database. Later starts don't add them again.
- A release candidate adds them at every start. Remove them again after each restart. The stable release does not add
  them to the database of a release candidate, so remove them once more after you moved to it.
- `kubidmd domain remigrate` and an upgrade to a new `MAJOR.MINOR` add them again.

For a deeper offline check, stop the server and run `kanidmd database verify -c /data/server.toml` with the Kubidm
image.

### 4. Swap the remaining images

Replace `docker.io/kanidm/tools` and `docker.io/kanidm/radius` with their Kubidm counterparts in the same way. Their
configuration files and environment variables are unchanged. Upstream tool and RADIUS images also keep working against a
Kubidm server, so this step can happen later.

### Helm chart

The [Kubidm Helm chart](https://github.com/pando85/kubidm/tree/master/charts/kubidm) can adopt an existing Kanidm
deployment. Stop the Kanidm workload and take the backup first, then install the chart with:

```yaml
persistence:
  existingClaim: kanidm-data # the PVC that holds kanidm.db
config:
  # server.toml lives in the volume at /data/server.toml ...
  fromPersistentVolume: true
  # ... or it comes from a ConfigMap you already have:
  # existingConfigMap: kanidm-config
tls:
  existingSecret: "" # set when your certificate is in a kubernetes.io/tls Secret, mounted at /tls
```

Keep `db_path`, `domain`, `origin` and the TLS paths in your configuration unchanged. The chart runs the server as uid
1000 with `fsGroup: 1000`, so Kubernetes grants that group access to the existing files on the volume. If your storage
driver does not support `fsGroup`, run as root like the upstream image: set `podSecurityContext.runAsUser: 0` and
`podSecurityContext.runAsNonRoot: false`. See the chart's `values.yaml` for every option.

## Unix clients

Unix clients (`kanidm-unixd`, the PAM and NSS modules, the SSH authorized keys helper) can stay on upstream packages
while the server is Kubidm. When you want to switch, install the Kubidm packages: they `Provide`, `Replace` and
`Conflict` with the upstream ones, so the package manager swaps them in one transaction.

Kept as they are:

- `/etc/kanidm/unixd`, including its `[kanidm]` section, and `/etc/kanidm/config`,
- `passwd: kanidm` / `group: kanidm` in `/etc/nsswitch.conf`,
- `pam_kanidm.so` in your PAM stacks,
- `AuthorizedKeysCommand /usr/sbin/kanidm_ssh_authorizedkeys ...` in `sshd_config`,
- the `kanidm-unixd` and `kanidm-unixd-tasks` systemd units (aliases of the Kubidm units),
- the existing offline cache, so cached users can still log in while the server is unreachable.

One thing is different: an account can't sign in to a host where its UID belongs to an account in `/etc/passwd`. If you
use the same UID on both sides on purpose, read
[Accounts with the UID of a local account](integrations/pam_and_nsswitch.md#accounts-with-the-uid-of-a-local-account)
before the swap. The same goes for groups with the GID of a group in `/etc/group`. **An account is also refused if its
UID is the GID of a group in `/etc/group`**, for example one that was left behind when the local account was removed.
Remove that group, or map it to the account with `map_group`. If `uid_attr_map` or `gid_attr_map` is `name`, the names
are compared as well, and a leftover group with the name of the account counts too.

After the swap:

```bash
systemctl status kanidm-unixd kanidm-unixd-tasks
getent passwd <user>
kanidm-unix status
```

## Compatibility summary

### Kept

| Area             | What keeps working                                                                                   |
| ---------------- | ---------------------------------------------------------------------------------------------------- |
| Storage          | `/data` volume, `kanidm.db`, keys, online backups, domain and patch levels, UUIDs                    |
| Configuration    | `/data/server.toml`, `KANIDM_*` environment variables                                                |
| Container        | `kanidmd` command, `kanidmd recover-account`, healthcheck, ports `8443`/`3636`, user id              |
| Identities       | Passwords, passkeys, TOTP, sessions, OAuth2 client secrets, signing keys and scopes, group members   |
| Clients          | Upstream `kanidm` CLI, sync tools, RADIUS module, `pykanidm` code via `import kanidm`                |
| Protocol         | Legacy HTTP headers and the SCIM sync URN used by upstream clients                                   |
| Client config    | `/etc/kanidm/config`, `~/.config/kanidm`, `~/.cache/kanidm_tokens`                                   |
| Unix integration | `/etc/kanidm/unixd` `[kanidm]` section, `passwd: kanidm`, `pam_kanidm.so`, unit names, offline cache |

### Changed

| Area             | Change                                                                                                                                                            |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Images           | Published on GHCR (`ghcr.io/pando85/...`), not Docker Hub                                                                                                         |
| Names            | Native names are `kubidmd`, `kubidm`, `KUBIDM_*`, `/etc/kubidm`; legacy names are aliases                                                                         |
| Environment      | When both `KUBIDM_X` and `KANIDM_X` are set, `KUBIDM_X` wins                                                                                                      |
| Python SDK       | The package is `kubidm`; `import kanidm` is a compatibility shim                                                                                                  |
| Versioning       | `MAJOR.MINOR` follows the upstream storage series, `PATCH` is Kubidm's own                                                                                        |
| Built-in entries | Kubidm adds its own built-in groups and access controls (for example, approval admins)                                                                            |
| Memberships      | People join `idm_people_self_display_name_write` (upstream 1.13 migration)                                                                                        |
| Wrong access     | The first start corrects memberships that Kanidm left wrong, and logs who is affected                                                                             |
| Password length  | A `password-minimum-length` below 15 can take effect, see [Account Policy](accounts/account_policy.md#setting-minimum-password-length)                            |
| Outside login    | An upstream `OAuth2Client` provider that returns its issuer (`iss`) is refused, see [OAuth2 Federation](integrations/oauth2_federation.md#changes-during-a-login) |
| Web UI           | Kubidm branding                                                                                                                                                   |

The legacy names are supported permanently. You do not need to rename anything.

### Not supported

- Rolling back to Kanidm after Kubidm has opened the database. Restore your pre-migration backup instead, see the
  [FAQ](#faq).
- Replication between Kanidm and Kubidm nodes, or a mix of both in one topology.
- Running Kanidm and Kubidm against the same database files.
- Migrating from Kanidm releases older than 1.12 without the upstream intermediate upgrades.
- Migrating from an upstream series newer than the Kubidm series. Kubidm refuses to start; wait for the matching Kubidm
  release.
- Restoring a backup from a different series than the one it was taken with.

## Replicated deployments

All nodes of a replicated topology migrate in the same maintenance window. Kanidm and Kubidm nodes must never replicate
with each other.

A Kanidm 1.13 node that got changes from a Kubidm node before its own first start of Kubidm looks migrated already. It
would then keep memberships that Kanidm left wrong.

> [!WARNING]
>
> Stop **all** nodes before you start the first one with Kubidm, and don't change anything until all of them run Kubidm
> and replicate again. Kanidm and Kubidm nodes refuse each other's changes. Changes made on both sides meanwhile are
> merged once the last node is migrated, but if both sides changed the same list, only the later one stays: an API token
> that was revoked on one side can work again.

1. Stop writes, record the memberships on every node (step [1](#1-back-up)) and compare the files. If they differ, the
   nodes have not caught up: wait for replication, or fix it, before you go on. Then stop **all** nodes.
2. Back up every node (step [1](#1-back-up)).
3. Swap the image on the first node, start it and [verify](#3-verify) it. Keep users and tools away from it until the
   last node is done.
4. Swap the image on the remaining nodes and start them. Replication resumes between Kubidm nodes with the existing
   replication certificates and configuration.
5. [Compare the memberships](#compare-the-memberships) on every node, with the list from before and between the nodes.
   Only then allow changes again.
6. If a node does not converge, reinitialise it from the migrated node with
   `kanidmd refresh-replication-consumer --i-want-to-refresh-this-servers-database`, as you would in an upstream
   deployment (see [replication administration](repl/administration.md)).
7. Compare the members of `idm_high_privilege` on all nodes (`kubidm group get idm_high_privilege`, with the URL of each
   node). They can differ if a Kanidm node replicated with a Kubidm node against the rule above, and a restart does not
   repair that. Groups that are missing there are not protected as privileged groups. Reinitialise the node that lacks
   members from one that has them all, as in step 6. Don't edit the group on the node that lacks members: that spreads
   the incomplete list.

## Troubleshooting

**Kubidm refuses to start with a domain level or version error.** The database is from a series Kubidm does not support
(too old, or newer than this Kubidm release). Nothing has been changed. Go back to the Kanidm image you were running,
follow the [prerequisites](#prerequisites) and try again.

**The server starts but passkeys fail.** `domain` or `origin` in `server.toml`, or the public URL in front of the
server, changed during the migration. Restore the previous values; WebAuthn credentials are bound to them.

**Permission denied on `/data`.** The container runs as a different user than before. Use the same `--user`,
`securityContext` or volume ownership you used with Kanidm.

**Healthcheck or `command:` cannot find a binary.** Custom scripts may call `/sbin/kanidmd`; the Kubidm image provides
that path as an alias. If a script hard-codes a different path from a custom Kanidm image, update it to `/sbin/kubidmd`.

**A client reports an unknown server version.** Upstream clients compare versions loosely and keep working; upgrade the
client to the Kubidm build when convenient to silence the warning.

**The startup takes a long time.** The first start may reindex the database, and takes several minutes for a very large
one. Make sure probes allow for it (see [Kubernetes health probes](integrations/kubernetes_probes.md)) so the container
is not restarted mid-migration.

If you are stuck, go back to Kanidm as the [FAQ](#faq) describes and
[open an issue](https://github.com/pando85/kubidm/issues/new/choose) with the server logs.

## FAQ

**Can I roll back to Kanidm?** Not with the migrated database. Stop Kubidm and restore what you saved in step
[1](#1-back-up). Changes made after the migration are lost.

- With the copy of the volume: empty the volume, unpack the archive into it and start the original Kanidm image.
- With the logical backup: move the database file (`db_path`, usually `/data/kanidm.db`) aside first, with the `-wal`,
  `-shm` and `-journal` files beside it where they exist. Then run `database restore` with the original Kanidm image,
  which creates a new file. Don't restore over the migrated database: Kanidm can't read what Kubidm features such as
  temporary group members or credential reset links stored in it, and the restore fails.

**Can I run a mixed Kanidm/Kubidm replication topology during the migration?** No. Migrate every node in the same
maintenance window.

**Do I need to upgrade my clients at the same time?** No. Upstream `kanidm`, `kanidm-unixd`, sync tools, RADIUS and
`pykanidm` keep working against Kubidm. Swap them whenever convenient.

**Do I have to rename `KANIDM_*` variables, `kanidmd` commands or `/etc/kanidm` paths?** No. They are permanently
supported. Use the `KUBIDM_*` names for new deployments if you prefer.

**Can I follow upstream Kanidm upgrades after migrating?** Yes, by upgrading Kubidm. Each Kubidm `MAJOR.MINOR` series
tracks the corresponding upstream storage series.

**How is this guaranteed?** Two required CI checks gate every change: `compatibility-required` migrates databases
generated by unmodified upstream binaries with a build that has the version of a stable Kubidm release, and
`kanidm-image-swap-required` runs a real Kanidm deployment, swaps the image and verifies data, credentials and clients.
