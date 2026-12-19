# Kubidm roadmap

Last updated: 2026-12-19

This file is the source of truth for planned work. Every PR that starts, advances, finishes or defers an item updates
that item's row (status and PR link) in the same PR. Change only the rows you own.

Status legend: ✅ done · 🔄 in progress · ⏳ next · 🧊 deferred · ❌ won't do

## Decisions

These are settled. Do not reopen them without the project owner.

| Decision                     | Detail                                                                                                                                                                                                                                                                                                                                                                                                  |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| No SAML                      | Never.                                                                                                                                                                                                                                                                                                                                                                                                  |
| No AuthZEN / general PDP     | `/v1/authorize` stays as is. Application authorization belongs to OpenFGA, OPA or Cedar. Kubidm is their identity source, through OIDC claims and outbound SCIM.                                                                                                                                                                                                                                        |
| Kanidm drop-in compatibility | Mandatory. See the [storage compatibility contract](book/src/kanidm-compatibility.md) and [Migrating from Kanidm](book/src/migrating-from-kanidm.md).                                                                                                                                                                                                                                                   |
| Fork-only features may break | Kubidm has no production users yet, so fork-only features may change incompatibly, through the extension marker and the UUID registry.                                                                                                                                                                                                                                                                  |
| Benchmark                    | Microsoft Entra, the workforce IAM leader as of late 2026.                                                                                                                                                                                                                                                                                                                                              |
| Leave upstream's rework zone | Do not modify code that upstream is about to rework in the [Kanidm PQC token rework](https://fy.blackhats.net.au/blog/2026-12-10-kanidm-pqc/): UAT, API tokens and OAuth2 access tokens become opaque AES-256-GCM tokens with RFC 7662 introspection, RFC 9068 JWT access tokens are deprecated, ML-DSA SSH keys arrive in 1.13 and token exchange comes later. Items that depend on it are in Phase 4. |

## Phase 0: Kanidm drop-in compatibility ✅

| Item                                                                                     | Status | PR                                                                                                                         |
| ---------------------------------------------------------------------------------------- | ------ | -------------------------------------------------------------------------------------------------------------------------- |
| Drop-in migration plus merge-blocking compatibility checks                               | ✅     | [#652](https://github.com/pando85/kubidm/pull/652)                                                                         |
| Pin cosign-installer                                                                     | ✅     | [#655](https://github.com/pando85/kubidm/pull/655)                                                                         |
| Fix replication auto-refresh domain race                                                 | ✅     | [#657](https://github.com/pando85/kubidm/pull/657)                                                                         |
| Kaniop full e2e on Kubidm: 27/27 jobs, including the in-place upgrade from Kanidm 1.12.4 | ✅     | [pando85/kaniop#1317](https://github.com/pando85/kaniop/pull/1317) (kept open and unmerged on purpose by the Kaniop owner) |

## Phase 1: verify the fork's existing features ✅

| Item                                                                                        | Status | PR                                                                                                     |
| ------------------------------------------------------------------------------------------- | ------ | ------------------------------------------------------------------------------------------------------ |
| Time-bounded, ACP and step-up tests, plus expiry fix                                        | ✅     | [#664](https://github.com/pando85/kubidm/pull/664)                                                     |
| Delegation and approval                                                                     | ✅     | [#659](https://github.com/pando85/kubidm/pull/659)                                                     |
| Backup, PITR and S3; restore exit code 4 when the WAL archive is not updated                | ✅     | [#662](https://github.com/pando85/kubidm/pull/662), [#678](https://github.com/pando85/kubidm/pull/678) |
| Maintenance and DB health (#660 was superseded by #663, which already contained its commit) | ✅     | [#663](https://github.com/pando85/kubidm/pull/663)                                                     |
| Replication health e2e                                                                      | ✅     | [#663](https://github.com/pando85/kubidm/pull/663)                                                     |
| Federation and credential status                                                            | ✅     | [#661](https://github.com/pando85/kubidm/pull/661)                                                     |
| Helm chart tests and kind job                                                               | ✅     | [#658](https://github.com/pando85/kubidm/pull/658)                                                     |

## Phase 2: policy simplification ✅

| Item                                                                                                                                     | Status | PR                                                 |
| ---------------------------------------------------------------------------------------------------------------------------------------- | ------ | -------------------------------------------------- |
| Design doc, PIP removal, extension level 2                                                                                               | ✅     | [#665](https://github.com/pando85/kubidm/pull/665) |
| Per-OAuth2-client sign-in policy, checked only at the authorise/consent decision; report-only mode; `acr_values` and `max_age` as inputs | ✅     | [#668](https://github.com/pando85/kubidm/pull/668) |
| Admin-creatable dynamic groups built on upstream dyngroup                                                                                | ✅     | [#676](https://github.com/pando85/kubidm/pull/676) |

## Phase 3: enterprise foundations

| Item                                                                                                                                                                                                                                            | Status | PR                                                                                                     |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ | ------------------------------------------------------------------------------------------------------ |
| Structured audit event stream: JSON, OTLP and webhook sinks; metrics                                                                                                                                                                            | ✅     | [#667](https://github.com/pando85/kubidm/pull/667), [#670](https://github.com/pando85/kubidm/pull/670) |
| Outbound SCIM provisioning: pushes computed membership changes (dynamic groups, time-bounded expiry, disable/expiry), sends nested groups, uses the UUID as `id`/`externalId`, deprovisions with `active=false`, runs a periodic full reconcile | ✅     | [#669](https://github.com/pando85/kubidm/pull/669), [#675](https://github.com/pando85/kubidm/pull/675) |
| SCIM-to-OpenFGA adapter: a small connector that turns SCIM into OpenFGA tuples                                                                                                                                                                  | ✅     | [#677](https://github.com/pando85/kubidm/pull/677)                                                     |
| Just-in-time privileged access, built on approvals plus time-bounded grants                                                                                                                                                                     | ⏳     |                                                                                                        |
| Access reviews                                                                                                                                                                                                                                  | ⏳     |                                                                                                        |

## Phase 4: deferred until the upstream token rework lands 🧊

| Item                                                                                      | Status | PR |
| ----------------------------------------------------------------------------------------- | ------ | -- |
| Sign-in policy re-evaluation at refresh and at the token endpoint                         | 🧊     |    |
| `acr`, `amr` and `auth_time` on access tokens                                             | 🧊     |    |
| DPoP / sender-constrained tokens                                                          | 🧊     |    |
| Kubernetes and GitHub workload token federation (RFC 8693; upstream plans token exchange) | 🧊     |    |
| Shared Signals (SSF/CAEP/RISC) transmitter                                                | 🧊     |    |
| `acp_reauth_max_age`: done in #664, no new session fields needed                          | ✅     |    |

## Operations backlog ⏳

| Item                                                                                                                                | Status | PR                                                 |
| ----------------------------------------------------------------------------------------------------------------------------------- | ------ | -------------------------------------------------- |
| arm64 images (`kubidmd`, `kubidm`, `kubidm-tools`, `radius`) built on native arm64 runners                                          | ✅     | [#681](https://github.com/pando85/kubidm/pull/681) |
| Renovate tracking for the upstream kanidm/\* test image tags                                                                        | ⏳     |                                                    |
| systemd VM swap test                                                                                                                | ⏳     |                                                    |
| Debian bookworm packages                                                                                                            | ⏳     |                                                    |
| Tag v1.13.0 only after upstream 1.13.0 final                                                                                        | ⏳     |                                                    |
| Merge upstream sync PRs within 48 h                                                                                                 | ⏳     |                                                    |
| Decide whether the helm-kind CI job becomes required                                                                                | ⏳     |                                                    |
| CI: master pushes cancelled each other's runs; they no longer do (#680). Still open: skip heavy workflows on docs-only changes      | 🔄     | [#680](https://github.com/pando85/kubidm/pull/680) |
| Writes refused during maintenance return 500; they should return 503                                                                | ⏳     |                                                    |
| Casing mismatch: `/readyz` says `Fenced` but `/maintenance` says `fenced`                                                           | ⏳     |                                                    |
| Flaky test `backup_observability_test::test_metrics_survive_a_restart`: timestamp off by about 1.3 s under load                     | ⏳     |                                                    |
| Flaky test `replication_health_test::test_replication_health_end_to_end`: on beta, b stayed in `refresh_required` past the deadline | ⏳     |                                                    |
| Shared `CARGO_TARGET_DIR`: build-script output keeps paths of deleted worktrees (workaround: touch `build.rs`)                      | ⏳     |                                                    |
| PITR: recovery across a key-rotation window that needs more than one key                                                            | ⏳     |                                                    |
| PITR: error mapping when a restore cannot decrypt the base backup                                                                   | ⏳     |                                                    |
| Outbound SCIM: OAuth2 client-credentials auth to targets                                                                            | ⏳     |                                                    |
| Outbound SCIM: e2e tests for dry-run and for retries against a failing target                                                       | ⏳     |                                                    |
| Remove the unused `prctl` dependency from `server/daemon/Cargo.toml`                                                                | ⏳     |                                                    |
| Open question: should approvers read requests assigned to them? (recommended: yes)                                                  | ⏳     |                                                    |
| Open question: should the OpenFGA adapter's deactivate delete only the tuples it wrote? (recommended: yes)                          | ⏳     |                                                    |

## Won't do ❌

| Item                                  | Status |
| ------------------------------------- | ------ |
| SAML                                  | ❌     |
| AuthZEN / general PDP                 | ❌     |
| PIP (live external attribute lookups) | ❌     |
| ML risk engine                        | ❌     |
| Paid tiers                            | ❌     |
