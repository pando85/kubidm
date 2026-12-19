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

## UI roadmap ⏳

The web UI is Askama, HTMX and Bootstrap (`server/core/templates`, `server/core/static`, `server/core/src/https/views`).
None of the fork's IAM features has a UI yet. The mascot-guided mode (`KUBIDM_GUIDED_UI`) stays experimental and is not
on this roadmap.

The Backend column says whether the item can start now: ✅ the API is ready, ⚠️ an API or CLI must land first (see
[Backend prerequisites for the UI](#backend-prerequisites-for-the-ui)).

Rules for every UI item:

- Branding must not break the drop-in contract or upstream storage formats. New domain attributes go through the fork
  UUID registry and an extension level. Upstream attributes keep their meaning.
- Template and CSS changes to the login and consent pages are fine. An item that has to change OAuth2 token or session
  code is marked "after upstream token rework" (see Decisions).

### U1: branding and customization

The enterprise must-have. A company sets its logos, favicon, colours, product name, login-page text and links, and its
legal and support links, through the API, CLI, `server.toml` and Helm.

What exists today: upstream's domain display name (`kubidm system domain set-displayname`) and domain image
(`kubidm system domain set-image`, served at `/ui/images/domain`) already replace the name and logo on the login,
navbar, reauth, error, recover, signup and credential-reset pages. OAuth2 apps have images
(`kubidm system oauth2 set-image`), shown only in the apps list. Still hard-coded: the `- Kubidm` page-title suffix, the
favicon and touch icons (`/pkg/img`), `theme-color`, the device-login logo's alt text, and the mail sender's name (its
own `instance_display_name` setting). Colours are fixed `--kubidm-*` CSS variables in `style.css`. Light/dark follows
the OS through Bootstrap's `data-bs-theme` and cannot be forced. `/pkg/override.css` is an empty stylesheet loaded last.
Neither `server.toml` nor the Helm chart has any theming setting.

| Item                                                                                                                                                                                                                                              | Backend                           | Status | PR |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------- | ------ | -- |
| U1a: use the domain display name and logo everywhere: page titles, favicon and touch icons, `theme-color`, the device-login page, and the mail sender's default name                                                                              | ✅ upstream domain name and image | ⏳     |    |
| U1b: brand colours through CSS variables (primary, accent, navbar, links), with light and dark values and a forced light, dark or auto mode                                                                                                       | ⚠️ branding settings              | ⏳     |    |
| U1c: login-page heading and notice text, plus support, privacy and terms links on the login page, footer and error pages                                                                                                                          | ⚠️ branding settings              | ⏳     |    |
| U1d: optional custom CSS served in place of the empty `/pkg/override.css`. The CSP allows same-origin and inline styles, but images only from `'self'` and `data:` and fonts only from `'self'`, so assets are uploaded, not linked. No custom JS | ⚠️ branding settings              | ⏳     |    |
| U1e: show the OAuth2 app's image and display name on the consent page                                                                                                                                                                             | ✅ upstream OAuth2 app images     | ⏳     |    |

### U2: end-user essentials

| Item                                                                                                                                                                                                                                                                        | Backend                                                                     | Status | PR |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------- | ------ | -- |
| "Sign in with {IdP}" buttons on the login page. After upstream token rework if the login-flow change touches session issuance                                                                                                                                               | ⚠️ federation is API only; needs a public provider list and login-flow work | ⏳     |    |
| Approvals inbox: approve or reject with a comment, plus a "my requests" view                                                                                                                                                                                                | ✅ (#683)                                                                   | ⏳     |    |
| "My access" page: my groups, time-bounded expiry and pending requests                                                                                                                                                                                                       | ✅ mostly; check that users can read their own expiry                       | ⏳     |    |
| Sign-in policy denied page with the reason. Today #668 returns a bare `AccessDenied` and only logs the reasons (`source_cidr`, `time_window`, `invalid_policy`). Strength and auth-age failures already ask the user to sign in again: offer "sign in with a passkey" there | ⚠️ denial reasons in the authorise response                                 | ⏳     |    |

### U3: admin console GA

The admin console (`/ui/admin`) shows only for members with the experimental-features UI hint and has Persons and Groups
pages. Its OAuth2 page is a list whose create, view and delete links are broken.

| Item                                                  | Backend                                         | Status | PR |
| ----------------------------------------------------- | ----------------------------------------------- | ------ | -- |
| Remove the experimental-features gate                 | ✅                                              | ⏳     |    |
| Fix the OAuth2 create, view and delete pages          | ✅ upstream OAuth2 API                          | ⏳     |    |
| Group view: expiry and temporary grants               | ✅                                              | ⏳     |    |
| Dynamic-group rule editor                             | ✅ through raw create and generic attributes    | ⏳     |    |
| Delegation management                                 | ✅                                              | ⏳     |    |
| SCIM target management: status, dry-run and reconcile | ✅                                              | ⏳     |    |
| Federation provider management and account linking    | ⚠️ federation CLI/SDK and account-linking first | ⏳     |    |

### U4: operations dashboard (read-only)

| Item                              | Backend                                                                           | Status | PR |
| --------------------------------- | --------------------------------------------------------------------------------- | ------ | -- |
| Replication and maintenance state | ⚠️ maintenance is ready (`/maintenance`); replication needs a structured endpoint | ⏳     |    |
| Backup recency                    | ⚠️ backup status API                                                              | ⏳     |    |
| Outbound SCIM health              | ✅                                                                                | ⏳     |    |
| Audit sink health                 | ⚠️ audit sink status API                                                          | ⏳     |    |

### U5: policy editors

| Item                                                          | Backend                                                         | Status | PR |
| ------------------------------------------------------------- | --------------------------------------------------------------- | ------ | -- |
| Sign-in policy editor                                         | ⚠️ dedicated REST routes (the CLI and SDK go through `/v1/raw`) | ⏳     |    |
| ACP condition editor: reauth, reauth max age and time windows | ⚠️ CLI and SDK for ACP conditions                               | ⏳     |    |

### Backend prerequisites for the UI

| Item                                                                                                                                                       | Unblocks      | Status | PR |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------- | ------ | -- |
| Branding settings: fork domain attributes (UUID registry, extension level) with API, CLI and SDK, and `server.toml` and Helm values as deployment defaults | U1b, U1c, U1d | ⏳     |    |
| Federation CLI and SDK, plus account-linking commands (today generic attributes only; link policy is `manual` only)                                        | U2, U3        | ⏳     |    |
| Public list of enabled federation providers for the login page                                                                                             | U2            | ⏳     |    |
| Sign-in denial reasons carried in the authorise response                                                                                                   | U2            | ⏳     |    |
| CLI and SDK for ACP conditions (today raw API only)                                                                                                        | U5            | ⏳     |    |
| Dedicated REST routes for sign-in policies and dynamic groups (optional; today `/v1/raw` and generic attributes)                                           | U3, U5        | ⏳     |    |
| Backup status API: last backup, WAL archive state, next run (today `kubidmd` CLI and `/metrics` only; online backups cannot be triggered on demand)        | U4            | ⏳     |    |
| Audit sink status API (today metrics only)                                                                                                                 | U4            | ⏳     |    |
| Structured replication-health endpoint (today only in the `/readyz` body)                                                                                  | U4            | ⏳     |    |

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
| CI: master checks run one at a time per workflow; a newer push replaces the queued run (#680, #689). Open: skip docs-only changes   | 🔄     | [#689](https://github.com/pando85/kubidm/pull/689) |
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
| `kubidmd approval-policy` help names `kubidm approval policy`; the real path is `kubidm system approval policy` (`opt.rs:179`)      | ⏳     |                                                    |
| Security review: outbound SCIM, cap response body size and add a per-pass deadline                                                  | ⏳     |                                                    |
| Security review: redact `SecretValue` in the `Debug` output of `Value` (TRACE logs)                                                 | ⏳     |                                                    |
| Security review: scim_openfga full sync, refuse ids that are not UUIDs; image listens on plain http                                 | ⏳     |                                                    |
| Security review: audit, rate-limit the dropped-event warning; cap the ElasticBulk response body                                     | ⏳     |                                                    |
| Security review: canonicalise IPv4-mapped IPv6 peer addresses for sign-in policy CIDR checks                                        | ⏳     |                                                    |
| Load test with orca (10k persons, auth, read, write, LDAP, OAuth2) against Kanidm 1.12.4; numbers in the Performance page           | ✅     | [#691](https://github.com/pando85/kubidm/pull/691) |
| Backup and restore drill following only the book; book fixed where it was wrong or missing a step                                   | ✅     | [#691](https://github.com/pando85/kubidm/pull/691) |
| Operator runbooks (`book/src/runbooks/`): backup, restore and PITR, DR, replication, maintenance, TLS, keys, audit, SCIM, upgrades  | ✅     | [#691](https://github.com/pando85/kubidm/pull/691) |
| Security review: time-bounded grants can target dynamic groups; one bad dyngroup state blocks writes                                | ⏳     |                                                    |
| Security review: dyngroup recompute cost and self-referential rules                                                                 | ⏳     |                                                    |
| Security review: federation client secret readable by client admins; no maximum ID token age                                        | ⏳     |                                                    |
| Security review: per-requester cap on open approval requests; `timeout 0` never expires                                             | ⏳     |                                                    |
| Security review: backup verification memory caps (gzip size, Argon2 `m_cost` from the header)                                       | ⏳     |                                                    |
| Security review: retention deletes legitimate backups when a future-dated name is planted                                           | ⏳     |                                                    |
| Security review: redact the key endpoint URL in errors; warn on plain-http S3 with any credentials                                  | ⏳     |                                                    |
| Security review: PITR manifest is not authenticated; MAC it with the backup key                                                     | ⏳     |                                                    |
| Security review: Helm, encryption values, `/metrics` via ingress without a token, NetworkPolicy, test pod SA token                  | ⏳     |                                                    |
| Security review: `/v1/authorize` has no per-request cap on attributes                                                               | ⏳     |                                                    |
| Open question: dyngroup rules run as internal, bypassing read ACPs for dyngroup admins (recommended: evaluate as the author)        | ⏳     |                                                    |
| Open question: refuse federated login for accounts that became high privilege after linking (recommended: yes)                      | ⏳     |                                                    |
| Open question: refuse an approver deciding on their own elevation (recommended: yes)                                                | ⏳     |                                                    |
| Open question: should approvers read requests assigned to them? (recommended: yes)                                                  | ✅     | [#683](https://github.com/pando85/kubidm/pull/683) |
| Open question: should the OpenFGA adapter's deactivate delete only the tuples it wrote? (recommended: yes)                          | ✅     | [#682](https://github.com/pando85/kubidm/pull/682) |

## Won't do ❌

| Item                                  | Status |
| ------------------------------------- | ------ |
| SAML                                  | ❌     |
| AuthZEN / general PDP                 | ❌     |
| PIP (live external attribute lookups) | ❌     |
| ML risk engine                        | ❌     |
| Paid tiers                            | ❌     |
