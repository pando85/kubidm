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
first, then tables.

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
```

Without `credentials.existingSecret` the AWS SDK default chain is used (for example IRSA). Without `tokenSecret.name`,
`/metrics` is unauthenticated. Other backup settings (encryption, WAL archive, replication of the bucket) go in
`config.extra` as `[online_backup.*]` tables. See the
[backup chapter](https://pando85.github.io/kubidm/master/backup_and_restore.html).

## Branding

`branding` sets the defaults of the web UI's branding: product name, colours, login page texts, links and images. It
works with every configuration source. `values.schema.json` checks the values, and a setting stored in the domain with
`kubidm system domain branding set` takes precedence.

```bash
kubectl -n idm create configmap kubidm-branding --from-file=logo.svg --from-file=favicon.png
```

```yaml
branding:
  displayName: Example ID
  primaryColor: "#0a5c36" # quote colours: an unquoted # starts a comment
  supportUrl: https://help.example.com
  images:
    existingConfigMap: kubidm-branding
    logo: logo.svg
    favicon: favicon.png
```

See the [customising chapter](https://pando85.github.io/kubidm/master/customising.html) for all settings and limits.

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
