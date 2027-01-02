# Kubidm Helm chart

Deploys a single Kubidm server (`ghcr.io/pando85/kubidmd`) as a StatefulSet with its database on a persistent volume.

## Install

```bash
helm install kubidm ./charts/kubidm \
  --namespace idm --create-namespace \
  --set domain=idm.example.com \
  --set tls.certManager.enabled=true \
  --set tls.certManager.issuerRef.name=letsencrypt
```

Then create the administrator accounts:

```bash
kubectl -n idm exec -it kubidm-0 -- kubidmd recover-account admin
kubectl -n idm exec -it kubidm-0 -- kubidmd recover-account idm_admin
```

## What it creates

| Resource                     | Notes                                                                                  |
| ---------------------------- | -------------------------------------------------------------------------------------- |
| StatefulSet                  | One replica, database at `/data` (PVC from `volumeClaimTemplates` or `existingClaim`). |
| ConfigMap                    | Generated `server.toml`, mounted at `/config` and selected with `KUBIDM_CONFIG`.       |
| Service and headless Service | HTTPS on 8443; LDAPS on 3636 when `ldap.enabled`.                                      |
| Certificate (optional)       | cert-manager certificate when `tls.certManager.enabled`.                               |
| Secret (fallback)            | Self-signed certificate when the chart generates the config and no TLS source is set.  |
| Ingress (optional)           | Backend protocol is HTTPS: the server only listens on TLS.                             |
| NetworkPolicy (optional)     | Ingress to the HTTPS and LDAPS ports only, when `networkPolicy.enabled`.               |
| ServiceAccount               | No API token is mounted.                                                               |

Probes use `/healthz` (startup and liveness) and `/readyz` (readiness) on the HTTPS port.

## Configuration sources

Exactly one of:

- **Generated** (default): set `domain`, `origin` and the `config.*` values. Use `config.extra` for any other
  `server.toml` setting.
- **`config.existingConfigMap`**: a ConfigMap with a `server.toml` key, mounted at `/config/server.toml`.
- **`config.fromPersistentVolume: true`**: the server reads `/data/server.toml` from the volume, as the upstream Kanidm
  container does.

TLS comes from `tls.existingSecret` or `tls.certManager`, mounted at `/tls/tls.crt` and `/tls/tls.key`. With your own
configuration you can also keep certificates in the volume and leave both unset.

`config.extra` is inserted after the generated top-level settings and before `[online_backup]`: put top-level keys
first, then tables. For example, to ask for less
[password strength](https://pando85.github.io/kubidm/master/accounts/account_policy.html#ask-for-less-strength) on a
home server:

```yaml
config:
  extra: |
    password_minimum_strength = 3
```

With another configuration source, set `KUBIDM_PASSWORD_MINIMUM_STRENGTH` in `env`.

## Backups to S3 and metrics

With the generated configuration, online backups (`config.onlineBackup`, on by default) can also go to an S3-compatible
bucket and expose Prometheus metrics:

```yaml
config:
  onlineBackup:
    s3:
      enabled: true
      bucket: kubidm-backups
      region: eu-west-1
      endpoint: "" # set for MinIO, Ceph and other S3-compatible stores
      credentials:
        existingSecret: kubidm-s3 # keys AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY (and optional AWS_SESSION_TOKEN)
    metrics:
      enabled: true # GET /metrics on the HTTPS port
      tokenSecret:
        name: kubidm-metrics-token # scrapers send `Authorization: Bearer <token>`
        key: token
    encryption:
      enabled: true
      secret:
        name: kubidm-backup-encryption # create it yourself, and keep a copy outside the cluster
        key: passphrase
      previousKeys: # keys used before, only to read the backups made with them
        - secret:
            name: kubidm-backup-encryption-2026
```

Without `credentials.existingSecret` the AWS SDK default chain is used (for example IRSA). Without `tokenSecret.name`,
`/metrics` is unauthenticated: the chart refuses that together with `ingress.enabled`, because its Ingress serves every
path, unless `metrics.allowUnauthenticatedIngress` is `true`. A Service of type `LoadBalancer` or `NodePort` exposes
`/metrics` too, and is not checked.

`encryption` mounts the Secret at `/backup-encryption` and encrypts the backups and the WAL archive. Without that Secret
no backup can be restored. With `type: key` the Secret holds key material instead of a passphrase. To change the key,
set the new Secret and move the old one to `previousKeys`, with the `keyIdentifier` and `type` it had. Keep it there as
long as a backup or WAL segment that needs it is kept. Previous keys are mounted at `/backup-encryption-previous`; a
Secret that is missing does not stop the pod, but the backups made with it can't be restored. Other backup settings (WAL
archive, replication of the bucket, key endpoints, key derivation) go in `config.extra` as `[online_backup.*]` tables;
an `[online_backup.encryption]` table there keeps working and replaces `encryption`. See the
[backup chapter](https://pando85.github.io/kubidm/master/backup_and_restore.html).

## Branding

`branding` sets the name, logo, colours, sign-in texts and footer links of the web UI. It works with every configuration
source, and `values.schema.json` checks the values. Image files come from a ConfigMap:

```bash
kubectl -n idm create configmap kubidm-branding --from-file=logo.svg --from-file=favicon.png
```

```yaml
branding:
  displayName: Quillmoor Works
  primaryColor: "#5a2380" # quote colours: an unquoted # starts a comment
  supportUrl: https://help.example.com
  images:
    existingConfigMap: kubidm-branding
    logo: logo.svg
    favicon: favicon.png
```

A changed ConfigMap needs a restart of the pod. See the
[customising chapter](https://pando85.github.io/kubidm/master/customising.html#branding) for all settings and limits.

## Network policy

`networkPolicy.enabled: true` allows connections to the HTTPS port, and to the LDAPS port when `ldap.enabled`, and to
nothing else. `httpsFrom` and `ldapsFrom` limit who may connect:

```yaml
networkPolicy:
  enabled: true
  httpsFrom:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: ingress-nginx
```

Outgoing connections are not restricted. The policy only works with a network plugin that enforces it.

## Migrating from Kanidm

Follow the [migration guide](https://pando85.github.io/kubidm/master/migrating-from-kanidm.html) and back up first. In
short: point `persistence.existingClaim` at the Kanidm PVC and set `config.fromPersistentVolume: true` (or
`config.existingConfigMap`), keeping `db_path`, `domain`, `origin` and the TLS paths. Migration is one-way.

## Limits

- `replicaCount` must be 0 or 1. Replicated deployments need per-node replication configuration that this chart does not
  generate.
- The image does not set a user. The chart runs it as uid/gid 1000 with `fsGroup: 1000`; see `podSecurityContext` in
  `values.yaml` for volume drivers without `fsGroup` support.

## Validation

CI checks every change to the chart:

- `helm-lint` job (`.github/workflows/helm.yml`, required): `helm lint --strict`, `helm template` and `kubeconform` on
  every file in `ci/`, rejection of unsupported values, the `helm-unittest` suites in `tests/`, and
  `scripts/test-helm-chart-configtest.sh`, which runs `kubidmd configtest` from the `devel` server image on the
  `server.toml` rendered for each `ci/` value set, with the pod's user, read-only root filesystem, mounts and
  environment.
- `helm-kind` job (`.github/workflows/helm-kind.yml`): `scripts/test-helm-chart-kind.sh` installs the chart on kind,
  runs `helm test`, upgrades it, and migrates an upstream Kanidm 1.12 deployment to the chart on the same PVC.

Run the unit tests locally with `helm unittest charts/kubidm`.
