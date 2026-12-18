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

CI (`helm-lint` job in `.github/workflows/helm.yml`) runs `helm lint --strict`, `helm template` and `kubeconform` on
every file in `ci/`, and checks that unsupported values are rejected.
