# Kubidm roadmap

Last updated: 2026-12-22

This file is the source of truth for planned work. Every PR that starts, advances, finishes or
defers an item updates that item's row (status and PR link) in the same PR. Change only the rows you
own.

Status legend: ✅ done · 🔄 in progress · ⏳ next · 🧊 deferred · ❌ won't do

## Next up

State of merged `master` on 2026-12-22. The last upstream sync is from 2026-12-21
([#707](https://github.com/pando85/kubidm/pull/707)).

No maintainer decisions are open. Two were settled on 2026-12-22, see the
[operations backlog](#operations-backlog-): the helm-kind CI job stays non-required for now, and
read-only `db-scan` commands keep refusing to run next to the server.

The Forkline bot does not touch PRs: every PR carries the `no-merge-conflict-fix` and
`no-ci-auto-fix` labels, and Renovate adds them itself
([#698](https://github.com/pando85/kubidm/pull/698)).

Release path: v1.13.0-rc.1 is released ([#694](https://github.com/pando85/kubidm/pull/694)): tag
`v1.13.0-rc.1`, a GitHub pre-release and the multi-arch (`linux/amd64`, `linux/arm64`) images
`ghcr.io/pando85/{kubidmd,kubidm,kubidm-tools,radius}:1.13.0-rc.1`. The `1.13` and `latest` tags
were not moved. Next, soak the rc. Then cut stable 1.13.0, which publishes `1.13` and `latest`, once
upstream Kanidm finalises its 1.13 storage series.

In progress, in parallel:

- Delegated administration follow-ups ([#521](https://github.com/pando85/kubidm/issues/521)):
  finished by [#711](https://github.com/pando85/kubidm/pull/711).
- Phase 3 remainder: just-in-time privileged access and access reviews.
- Branding settings, the backend prerequisite of UI roadmap U1.
- The operations backlog.

Next, in order:

1. After access reviews, the Phase 4 items that are no longer frozen (see
   [Phase 4](#phase-4-upstream-token-rework)).
2. UI roadmap U1 (branding), once the branding settings land.
3. Around 2027-01-25, when upstream cuts its 1.13 branch: review the token freeze. Upstream
   schedules 1.13.0 for 2027-02-01.

The next free fork extension level is 8 (`KUBIDM_EXTENSION_TGT_LEVEL` is 7). Stable patch releases
never add one, see [AGENTS.md](AGENTS.md#release-workflow).

## Decisions

These are settled. Do not reopen them without the project owner.

| Decision                     | Detail                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| No SAML                      | Never.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| No AuthZEN / general PDP     | `/v1/authorize` stays as is. Application authorization belongs to OpenFGA, OPA or Cedar. Kubidm is their identity source, through OIDC claims and outbound SCIM.                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Kanidm drop-in compatibility | Mandatory. See the [storage compatibility contract](book/src/kanidm-compatibility.md) and [Migrating from Kanidm](book/src/migrating-from-kanidm.md).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Fork-only features may break | Kubidm has no production users yet, so fork-only features may change incompatibly, through the extension marker and the UUID registry.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| Benchmark                    | Microsoft Entra, the workforce IAM leader as of late 2026.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| Leave upstream's rework zone | Narrowed by the owner on 2026-12-22. Frozen until upstream's [Kanidm PQC token rework](https://fy.blackhats.net.au/blog/2026-12-10-kanidm-pqc/) reaches them: UAT, API token and OAuth2 access token formats and fields, DPoP, and workload token federation. No longer frozen, queued after access reviews: sign-in policy re-evaluation at refresh and at the token endpoint without a format change, the SSF transmitter as long as it stays away from UAT internals, and `acr`/`amr` on ID tokens only. The freeze is reviewed when upstream cuts its 1.13 branch, about 2027-01-25. See [Phase 4](#phase-4-upstream-token-rework). |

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
| Just-in-time privileged access, built on approvals plus time-bounded grants                                                                                                                                                                     | ✅     | [#714](https://github.com/pando85/kubidm/pull/714)                                                     |
| Access reviews                                                                                                                                                                                                                                  | ✅     | [#715](https://github.com/pando85/kubidm/pull/715)                                                     |

## Phase 4: upstream token rework

Upstream is moving UAT, API tokens and OAuth2 access tokens to opaque AES-256-GCM tokens with RFC
7662 introspection; token exchange comes later. State on 2026-12-22:

- Merged upstream and in our `master` as of the 2026-12-21 sync: RFC 9068 JWT access tokens
  deprecated ([upstream #4744](https://github.com/kanidm/kanidm/pull/4744)), ML-DSA SSH keys
  ([upstream #4771](https://github.com/kanidm/kanidm/pull/4771)), ID token signing algorithm
  selection ([upstream #4780](https://github.com/kanidm/kanidm/pull/4780),
  [upstream #4791](https://github.com/kanidm/kanidm/pull/4791)) and the groundwork for opaque tokens
  ([upstream #4793](https://github.com/kanidm/kanidm/pull/4793)).
- Not changed yet: the UAT and API token formats.

The freeze is reviewed when upstream cuts its 1.13 branch, about 2027-01-25 (1.13.0 is scheduled for
2027-02-01).

Queued after access reviews (no longer frozen):

| Item                                                                                           | Status | PR |
| ---------------------------------------------------------------------------------------------- | ------ | -- |
| Sign-in policy re-evaluation at refresh and at the token endpoint, with no token format change | ⏳     |    |
| `acr` and `amr` on ID tokens only                                                              | ⏳     |    |
| Shared Signals (SSF/CAEP/RISC) transmitter, kept away from UAT internals                       | ⏳     |    |

Still frozen:

| Item                                                                                      | Status | PR |
| ----------------------------------------------------------------------------------------- | ------ | -- |
| `acr`, `amr` and `auth_time` on access tokens                                             | 🧊     |    |
| DPoP / sender-constrained tokens                                                          | 🧊     |    |
| Kubernetes and GitHub workload token federation (RFC 8693; upstream plans token exchange) | 🧊     |    |

Done: `acp_reauth_max_age` needed no new session fields
([#664](https://github.com/pando85/kubidm/pull/664)).

## UI roadmap ⏳

The web UI is Askama, HTMX and Bootstrap (`server/core/templates`, `server/core/static`,
`server/core/src/https/views`). None of the fork's IAM features has a UI yet. The mascot-guided mode
(`KUBIDM_GUIDED_UI`) stays experimental and is not on this roadmap.

The Backend column says whether the item can start now: ✅ the API is ready, ⚠️ an API or CLI must
land first (see [Backend prerequisites for the UI](#backend-prerequisites-for-the-ui)).

Rules for every UI item:

- Branding must not break the drop-in contract or upstream storage formats. New domain attributes go
  through the fork UUID registry and an extension level. Upstream attributes keep their meaning.
- Template and CSS changes to the login and consent pages are fine. An item that has to change a
  frozen token format or field (UAT, API token, OAuth2 access token) is marked "after upstream token
  rework" (see [Decisions](#decisions)).

### U0: redesign

The design is approved. It replaces the pages one pull request at a time, so old and new pages live
side by side: section 8 of `server/core/static/theme.css` holds what only the old ones need, and
goes away with the last of them. Fork styles live in `theme.css`; upstream's `style.css` stays as it
is. The logo does not change. The mascot-guided mode is removed page by page, as pages are replaced.
Branding (U1) can start after pull request 2: it sets three colours (`--k-primary`, `--k-navbar`,
`--k-link`) and the text colours that go with them.

| Pull request                                                                                                 | Backend work                              | Status | PR                                                 |
| ------------------------------------------------------------------------------------------------------------ | ----------------------------------------- | ------ | -------------------------------------------------- |
| 1: colours, sizes and font (`theme.css`), colour mode set before the first paint, reduced motion             | none                                      | 🔄     | [#719](https://github.com/pando85/kubidm/pull/719) |
| 2: band with one sentence that says what is going on; name, icon and footer partials; error and denied pages | none                                      | 🔄     | [#721](https://github.com/pando85/kubidm/pull/721) |
| 3: sign-in steps. The passkey prompt still opens by itself, plus a "Try again" button                        | none                                      | 🔄     |                                                    |
| 4: consent page with the account, the app image, plain wording and Cancel (covers U1e)                       | reject route; app and value data          | ⏳     |                                                    |
| 5: navigation, apps, section menu                                                                            | count of open decisions                   | ⏳     |                                                    |
| 6: credentials and profile                                                                                   | none                                      | ⏳     |                                                    |
| 7: people and groups                                                                                         | search, paging, previous and next         | ⏳     |                                                    |
| 8: access requests, under "Decisions"                                                                        | UI routes on the existing API             | ⏳     |                                                    |
| 9: access reviews, under "Decisions"                                                                         | UI routes; one save for several decisions | ⏳     |                                                    |

### U1: branding and customization

The enterprise must-have. A company sets its logos, favicon, colours, product name, login-page text
and links, and its legal and support links, through the API, CLI, `server.toml` and Helm.

What exists today: upstream's domain display name (`kubidm system domain set-displayname`) and
domain image (`kubidm system domain set-image`, served at `/ui/images/domain`) already replace the
name and logo on the login, navbar, reauth, error, recover, signup and credential-reset pages.
OAuth2 apps have images (`kubidm system oauth2 set-image`), shown only in the apps list. Still
hard-coded: the `- Kubidm` page-title suffix, the favicon and touch icons (`/pkg/img`),
`theme-color`, the device-login logo's alt text, and the mail sender's name (its own
`instance_display_name` setting). Colours are fixed `--kubidm-*` CSS variables in `style.css`.
Light/dark follows the OS through Bootstrap's `data-bs-theme` and cannot be forced.
`/pkg/override.css` is an empty stylesheet loaded last. Neither `server.toml` nor the Helm chart has
any theming setting.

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
| "Sign in with {IdP}" buttons on the login page. After upstream token rework if the login-flow change needs a new token format or field                                                                                                                                      | ⚠️ federation is API only; needs a public provider list and login-flow work | ⏳     |    |
| Approvals inbox: approve or reject with a comment, plus a "my requests" view                                                                                                                                                                                                | ✅ (#683)                                                                   | ⏳     |    |
| "My access" page: my groups, time-bounded expiry and pending requests                                                                                                                                                                                                       | ✅ mostly; check that users can read their own expiry                       | ⏳     |    |
| Sign-in policy denied page with the reason. Today #668 returns a bare `AccessDenied` and only logs the reasons (`source_cidr`, `time_window`, `invalid_policy`). Strength and auth-age failures already ask the user to sign in again: offer "sign in with a passkey" there | ⚠️ denial reasons in the authorise response                                 | ⏳     |    |

### U3: admin console GA

The admin console (`/ui/admin`) shows only for members with the experimental-features UI hint and
has Persons and Groups pages. Its OAuth2 page is a list whose create, view and delete links are
broken.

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

| Item                                                                                                                                                                                                                                                                                                                                          | Status | PR                                                 |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ | -------------------------------------------------- |
| arm64 images (`kubidmd`, `kubidm`, `kubidm-tools`, `radius`) built on native arm64 runners                                                                                                                                                                                                                                                    | ✅     | [#681](https://github.com/pando85/kubidm/pull/681) |
| CI: stop `RUSTFLAGS=-Ctarget-cpu=native` leaking into nested test builds (SIGILL in `rust_build`)                                                                                                                                                                                                                                             | ✅     | [#690](https://github.com/pando85/kubidm/pull/690) |
| Backup: refuse plain (unencrypted) artifacts on restore when encryption is enabled, unless `--allow-unencrypted`                                                                                                                                                                                                                              | ✅     | [#687](https://github.com/pando85/kubidm/pull/687) |
| Approval: approval policy and backup approvers must be high privilege                                                                                                                                                                                                                                                                         | ✅     | [#688](https://github.com/pando85/kubidm/pull/688) |
| Orca: parse and print group names without `toml`; orca tests run in CI                                                                                                                                                                                                                                                                        | ✅     | [#692](https://github.com/pando85/kubidm/pull/692) |
| Release blockers (upstream bugs): the server holds the `.klock` database lock and offline commands refuse to run next to it; the `kubidm` CLI, `recover-account` and `scripting healthcheck` (2xx only) exit non-zero on failure; `recover --dry-run` and `pitr-list` print `--target-cid` values                                             | ✅     | [#693](https://github.com/pando85/kubidm/pull/693) |
| Renovate tracking for the upstream kanidm/\* test image tags                                                                                                                                                                                                                                                                                  | ⏳     |                                                    |
| Renovate automerges safe updates through GitHub auto-merge, gated by the required checks; storage and crypto crates stay manual                                                                                                                                                                                                               | ✅     | [#698](https://github.com/pando85/kubidm/pull/698) |
| CI: `javascript_lint` is a required check; the oauth2-tester manifest no longer breaks Renovate lock file maintenance                                                                                                                                                                                                                         | ✅     | [#701](https://github.com/pando85/kubidm/pull/701) |
| systemd VM swap test                                                                                                                                                                                                                                                                                                                          | ⏳     |                                                    |
| Debian bookworm packages                                                                                                                                                                                                                                                                                                                      | ⏳     |                                                    |
| Release v1.13.0-rc.1: tag, GitHub pre-release with notes, and amd64 + arm64 images `ghcr.io/pando85/{kubidmd,kubidm,kubidm-tools,radius}:1.13.0-rc.1`; `1.13` and `latest` not moved                                                                                                                                                          | ✅     | [#694](https://github.com/pando85/kubidm/pull/694) |
| Stable v1.13.0 (publishes `1.13` and `latest`): after the rc has soaked and upstream Kanidm finalises its 1.13 storage series                                                                                                                                                                                                                 | ⏳     |                                                    |
| Before stable 1.13.0: `qs_test_access_reload_strict_for_builtin_acp` and `qs_test_migrations_builtin_acp_rewrite_strict` pass only in pre-release builds (they rely on the development-taint remigrate at start up, which rc builds keep since #694); fix them and run the compatibility matrix and image swap with a non-pre-release version | ⏳     |                                                    |
| Bump `master` back to `1.13.0-dev` after the rc (semver orders `1.13.0-dev` below `1.13.0-rc.1`; `master` images stay `devel`)                                                                                                                                                                                                                | ✅     | [#695](https://github.com/pando85/kubidm/pull/695) |
| Merge upstream sync PRs within 48 h                                                                                                                                                                                                                                                                                                           | ⏳     |                                                    |
| helm-kind stays a non-required CI job (owner decision, 2026-12-22). Prerequisite for revisiting it: a gate job that always reports, since the job is path filtered                                                                                                                                                                            | 🧊     |                                                    |
| CI: master checks run one at a time per workflow; a newer push replaces the queued run (#680, #689)                                                                                                                                                                                                                                           | ✅     | [#689](https://github.com/pando85/kubidm/pull/689) |
| Release rule: stable patch releases add no extension level or stored data; snapshot guard and upgrade docs                                                                                                                                                                                                                                    | ✅     | [#720](https://github.com/pando85/kubidm/pull/720) |
| CI: skip docs-only changes                                                                                                                                                                                                                                                                                                                    | ⏳     |                                                    |
| Writes refused during maintenance return 503 (`MT0001NodeInMaintenance`), not 500                                                                                                                                                                                                                                                             | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Casing mismatch: `/readyz` says `Fenced` but `/maintenance` says `fenced`                                                                                                                                                                                                                                                                     | ⏳     |                                                    |
| Flaky test `backup_observability_test::test_metrics_survive_a_restart`: the tolerance now covers the duration of the backup                                                                                                                                                                                                                   | ✅     | [#707](https://github.com/pando85/kubidm/pull/707) |
| Flaky test `replication_health_test::test_replication_health_end_to_end`: refresh messages were dropped (#707), and a foreign peer kept its refresh request for ever                                                                                                                                                                          | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Shared `CARGO_TARGET_DIR`: build-script output keeps paths of deleted worktrees (workaround: touch `build.rs`)                                                                                                                                                                                                                                | ⏳     |                                                    |
| PITR: recovery across a key-rotation window that needs more than one key                                                                                                                                                                                                                                                                      | ⏳     |                                                    |
| PITR: error mapping when a restore cannot decrypt the base backup                                                                                                                                                                                                                                                                             | ⏳     |                                                    |
| Outbound SCIM: OAuth2 client-credentials auth to targets                                                                                                                                                                                                                                                                                      | ⏳     |                                                    |
| Outbound SCIM: e2e tests for dry-run and for retries against a failing target                                                                                                                                                                                                                                                                 | ⏳     |                                                    |
| Cargo `unused_dependencies` warnings: `anyhow` in `rlm_kanidm/module` and `fs4` in `server/daemon` are unused. `prctl` in `server/daemon` is NOT unused: release builds call `prctl::set_dumpable(false)`, so only silence the debug-build warning                                                                                            | ⏳     |                                                    |
| `kubidmd approval-policy` help names `kubidm approval policy`; the real path is `kubidm system approval policy` (`opt.rs:179`)                                                                                                                                                                                                                | ⏳     |                                                    |
| Security review: outbound SCIM, cap response body size and add a per-pass deadline                                                                                                                                                                                                                                                            | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Security review: redact `SecretValue` in the `Debug` output of `Value` (TRACE logs)                                                                                                                                                                                                                                                           | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Security review: scim_openfga full sync, refuse ids that are not UUIDs; image listens on plain http                                                                                                                                                                                                                                           | ⏳     |                                                    |
| Security review: audit, rate-limit the dropped-event warning; cap the ElasticBulk response body                                                                                                                                                                                                                                               | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Security review: canonicalise IPv4-mapped IPv6 peer addresses, for sign-in policy CIDR checks, audit events and LDAP                                                                                                                                                                                                                          | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Load test with orca (10k persons, auth, read, write, LDAP, OAuth2) against Kanidm 1.12.4; numbers in the Performance page                                                                                                                                                                                                                     | ✅     | [#691](https://github.com/pando85/kubidm/pull/691) |
| Backup and restore drill following only the book; book fixed where it was wrong or missing a step                                                                                                                                                                                                                                             | ✅     | [#691](https://github.com/pando85/kubidm/pull/691) |
| Operator runbooks (`book/src/runbooks/`): backup, restore and PITR, DR, replication, maintenance, TLS, keys, audit, SCIM, upgrades                                                                                                                                                                                                            | ✅     | [#691](https://github.com/pando85/kubidm/pull/691) |
| Login storm (10 000 actors at once): re-run on a quiet machine with fresh, equal session state. Kubidm served about half upstream's reads, but the run was confounded (longer session history, noisy machine). See [Performance](book/src/performance.md)                                                                                     | ⏳     |                                                    |
| Group member add is 15-50 % (5-10 ms) slower than upstream; profile with debug spans (`perf` was blocked). See [Performance](book/src/performance.md)                                                                                                                                                                                         | ⏳     |                                                    |
| Prometheus metrics for replication state, maintenance mode and the time-bounded tick's last successful check (today alerts must probe `/readyz`; the tick retries on `DatabaseLockAcquisitionTimeout` under overload)                                                                                                                         | ⏳     |                                                    |
| Log volume: with `[audit] log = true` the load test wrote a 1.7 GB server log; document log rotation and sending audit events to a dedicated sink                                                                                                                                                                                             | ⏳     |                                                    |
| WAL archive: the default `open_segment_journal = "Commit"` costs about 37 % of writes (`Interval` about 10 %), documented in [Performance](book/src/performance.md). Link it from the Helm values and PITR runbook; consider group commit                                                                                                     | ⏳     |                                                    |
| Offline `kubidmd` commands `domain rename`, `reindex` and `db-scan` exit non-zero on failure                                                                                                                                                                                                                                                  | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Read-only `db-scan` commands next to a running server (owner decision, 2026-12-22): they keep refusing; run them on a restored backup copy, see [Database Maintenance](book/src/database_maintenance.md#inspecting-the-database)                                                                                                              | ❌     |                                                    |
| `database verify` names the entries that can not be loaded: UUID, name, attribute ([#362](https://github.com/pando85/kubidm/issues/362))                                                                                                                                                                                                      | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| An offline `database backup` is not excluded from running during an offline `restore` (backups take no database lock)                                                                                                                                                                                                                         | ⏳     |                                                    |
| `kubidmd scripting healthcheck`: the `-v/--verify-tls` help text is inverted                                                                                                                                                                                                                                                                  | ⏳     |                                                    |
| `kubidmd <cmd> --help` renders env-backed options as positional arguments                                                                                                                                                                                                                                                                     | ⏳     |                                                    |
| Backup: local `list-backups` does not show the key identifier (the S3 listing does); `recover` record counts (plan, replayed, skipped) are confusing                                                                                                                                                                                          | ⏳     |                                                    |
| Maintenance: logins still succeed on a drained node                                                                                                                                                                                                                                                                                           | ⏳     |                                                    |
| Read-ticket overload (`Failed to acquire read ticket`) returns HTTP 503, not 500                                                                                                                                                                                                                                                              | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Docs: `server_updates.md` is Docker-only and does not say to take a backup after upgrading; `integrations/ldap.md` does not name the read group an LDAP bind account needs                                                                                                                                                                    | ⏳     |                                                    |
| Orca: no passkey, LDAP or OAuth2 models; `populate` ignores each person task's result; an `auth_only` run writes no raw CSV                                                                                                                                                                                                                   | ⏳     |                                                    |
| Security review: time-bounded grants can target dynamic groups; one bad dyngroup state blocks writes                                                                                                                                                                                                                                          | ⏳     |                                                    |
| Security review: dyngroup recompute cost and self-referential rules                                                                                                                                                                                                                                                                           | ⏳     |                                                    |
| Security review: federation client secret readable by client admins; no maximum ID token age                                                                                                                                                                                                                                                  | ⏳     |                                                    |
| Security review: per-requester cap on open approval requests; `timeout 0` never expires                                                                                                                                                                                                                                                       | ⏳     |                                                    |
| Security review: backup verification memory caps (gzip size, Argon2 `m_cost` from the header)                                                                                                                                                                                                                                                 | ⏳     |                                                    |
| Security review: retention deletes legitimate backups when a future-dated name is planted                                                                                                                                                                                                                                                     | ⏳     |                                                    |
| Security review: redact the key endpoint URL in errors; warn on plain-http S3 with any credentials                                                                                                                                                                                                                                            | ⏳     |                                                    |
| Security review: PITR manifest is not authenticated; MAC it with the backup key                                                                                                                                                                                                                                                               | ⏳     |                                                    |
| Security review: Helm, encryption values, `/metrics` via ingress without a token, NetworkPolicy, test pod SA token                                                                                                                                                                                                                            | ⏳     |                                                    |
| Security review: `/v1/authorize` has no per-request cap on attributes                                                                                                                                                                                                                                                                         | ⏳     |                                                    |
| Credential reset tokens stay valid after their target gains authority (left over from #521): consider an authorization check at commit                                                                                                                                                                                                        | ⏳     |                                                    |
| Security review: a dyngroup rule can only refer to attributes its author can read (checked when the rule is written)                                                                                                                                                                                                                          | ✅     | [#699](https://github.com/pando85/kubidm/pull/699) |
| Security review: high privilege accounts can't sign in through a federation nor be linked to one                                                                                                                                                                                                                                              | ✅     | [#699](https://github.com/pando85/kubidm/pull/699) |
| Security review: approvers can't decide on a request that adds them (or a group they are in)                                                                                                                                                                                                                                                  | ✅     | [#699](https://github.com/pando85/kubidm/pull/699) |
| Open question: should approvers read requests assigned to them? (recommended: yes)                                                                                                                                                                                                                                                            | ✅     | [#683](https://github.com/pando85/kubidm/pull/683) |
| Open question: should the OpenFGA adapter's deactivate delete only the tuples it wrote? (recommended: yes)                                                                                                                                                                                                                                    | ✅     | [#682](https://github.com/pando85/kubidm/pull/682) |

## Won't do ❌

| Item                                  | Status |
| ------------------------------------- | ------ |
| SAML                                  | ❌     |
| AuthZEN / general PDP                 | ❌     |
| PIP (live external attribute lookups) | ❌     |
| ML risk engine                        | ❌     |
| Paid tiers                            | ❌     |
