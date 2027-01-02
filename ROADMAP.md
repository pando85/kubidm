# Kubidm roadmap

Last updated: 2027-01-02

This file is the source of truth for planned work. Every PR that starts, advances, finishes or defers an item updates
that item's row (status and PR link) in the same PR. Change only the rows you own.

Status legend: ✅ done · 🔄 in progress · ⏳ next · 🧊 deferred · ❌ won't do

## Path to stable 1.13.0

Stable 1.13.0 comes when everything on this page that is not deferred is done, and the frozen Phase 4 rows as well,
which need an upstream release first. This section gives the order. The rows in the sections below have the detail and
the status.

**Upgrade tests:** until stable is out, only the migration from the latest Kanidm release to the latest Kubidm counts.
That is Kanidm 1.12.4 today, and each newer Kanidm release once it is out. Upgrades between release candidates are not a
goal.

### Stages

1. **v1.13.0-rc.4:** released on 2026-12-25 ([#776](https://github.com/pando85/kubidm/pull/776)).
2. **v1.13.0-rc.5:** released on 2026-12-26 ([#798](https://github.com/pando85/kubidm/pull/798)). It brings together
   what was finished since rc.4 ([#791](https://github.com/pando85/kubidm/pull/791),
   [#794](https://github.com/pando85/kubidm/pull/794), [#796](https://github.com/pando85/kubidm/pull/796),
   [#797](https://github.com/pando85/kubidm/pull/797)): group memberships after replication, dynamic groups, sessions,
   Unix clients, the migration from Kanidm, and more administration in the web interface.
3. **v1.13.0-rc.6:** released on 2026-12-31 ([#818](https://github.com/pando85/kubidm/pull/818)). It brings delegations
   in the web interface ([#802](https://github.com/pando85/kubidm/pull/802)) and the Arch Linux packages
   ([#815](https://github.com/pando85/kubidm/pull/815)).
4. **v1.13.0-rc.7:** released on 2027-01-02 ([#849](https://github.com/pando85/kubidm/pull/849)). It brings fixes for
   local accounts on Unix hosts and for replication, the AUR packages of the Unix integration
   ([#838](https://github.com/pando85/kubidm/pull/838)), and a password length and strength that can be configured
   ([#826](https://github.com/pando85/kubidm/pull/826), [#828](https://github.com/pando85/kubidm/pull/828)).
5. **In progress:** the next checks of replication and of ended sessions.
6. **The rest of the backlog**, in the order below, with more release candidates along the way.
7. **The upstream release with the token rework**, 1.13.0 or 1.14.0, which unblocks the last items, listed below.
8. **Stable 1.13.0**, which publishes `1.13` and `latest`.

### Order of the backlog

The lists can go on at the same time. Within a list, the order counts. The "stable" version of the book needs no work:
the book workflow builds it once the first stable release tag exists.

- **Migration from Kanidm** (done: item 1, in [#846](https://github.com/pando85/kubidm/pull/846))
  1. Test with richer Kanidm data: nested groups, own access rules, changed built-in groups, deleted entries.
- **Replication** (done: items 1, 3 and 4, and the status per peer of item 2, in
  [#791](https://github.com/pando85/kubidm/pull/791), [#796](https://github.com/pando85/kubidm/pull/796),
  [#797](https://github.com/pando85/kubidm/pull/797) and [#841](https://github.com/pando85/kubidm/pull/841))
  1. Replication checks.
  2. Status per peer, and a server that gets "unwilling to supply".
  3. `kubidmd database verify` also checks indirect memberships.
  4. The purge that can fail with `ReplInvalidRUVState`.
- **Web interface** ([U2](#u2-end-user-essentials), [U3](#u3-admin-console-ga),
  [U4](#u4-operations-dashboard-read-only), [U5](#u5-policy-editors)): done are the dashboard and delegations. Then SCIM
  targets, access rule conditions, sign-in policies, federation providers, and last the "Sign in with" buttons.
- **Server:** administrators can end the sessions of another person on the person page (the API and the CLI can), the
  [status APIs and the provider list](#backend-prerequisites-for-the-ui) that these pages need, OAuth2 client
  credentials for outbound SCIM, recovery across several key rotations, and the Shared Signals transmitter. The status
  APIs are done ([#796](https://github.com/pando85/kubidm/pull/796)), and no provider list is needed. The client
  credentials and the transmitter are skipped for now.
- **Packages and release:** the login storm test on a quiet machine.

### Blocked by upstream releases

Stable waits for upstream's token rework. We expect it in Kanidm 1.13.0 or 1.14.0, but upstream has not named a version
or a date. A stable Kubidm runs the migration of its level only once, and upstream can change that migration until its
release, so stable can't come before the upstream release either. The final sync and the migration tests cover the
Kanidm release that is the latest at that point.

| Item                                                                                                                                          | Can be prepared before                                    |
| --------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- |
| The three rows that are [still frozen](#phase-4-upstream-token-rework): sign-in details on access tokens, DPoP, and workload token federation | Nothing that touches the token formats                    |
| Final upstream sync, with the UUID and storage guards                                                                                         | Regular syncs, and one when upstream cuts its branch      |
| Migration tests from the latest Kanidm release, with one and with two servers                                                                 | The source version as a setting, a run against the branch |
| Migration guide and [compatibility contract](book/src/kanidm-compatibility.md) for the source versions                                        | The text                                                  |
| Release pull request, with the compatibility matrix and the image swap on the stable version                                                  | The migration test with a stable-version build            |

## Next up

State on 2027-01-02, with v1.13.0-rc.7. The last upstream sync is from 2026-12-31
([#814](https://github.com/pando85/kubidm/pull/814)), up to upstream `2713c7965`. We merge upstream sync PRs within two
days.

No maintainer decisions are open. Two were settled on 2026-12-22: the helm-kind CI job stays non-required, and read-only
`db-scan` commands keep refusing to run next to the server (see the [operations backlog](#operations-backlog-)). Two
more were settled on 2026-12-31: outbound SCIM gets no OAuth2 client credentials until a real target needs them (they
need new stored data, so 1.14 at the earliest), and there is no Shared Signals transmitter until an app in use can
receive its signals.

The Forkline bot does not touch PRs: every PR carries the `no-merge-conflict-fix` and `no-ci-auto-fix` labels, and
Renovate adds them itself ([#698](https://github.com/pando85/kubidm/pull/698)).

Release path: v1.13.0-rc.1 was released on 2026-12-20 ([#694](https://github.com/pando85/kubidm/pull/694)), v1.13.0-rc.2
on 2026-12-23 ([#738](https://github.com/pando85/kubidm/pull/738)), v1.13.0-rc.3 on 2026-12-24
([#751](https://github.com/pando85/kubidm/pull/751)), v1.13.0-rc.4 on 2026-12-25
([#776](https://github.com/pando85/kubidm/pull/776)), v1.13.0-rc.5 on 2026-12-26
([#798](https://github.com/pando85/kubidm/pull/798)), v1.13.0-rc.6 on 2026-12-31
([#818](https://github.com/pando85/kubidm/pull/818)) and v1.13.0-rc.7 on 2027-01-02
([#849](https://github.com/pando85/kubidm/pull/849)), the last five with extension level 8. They are pre-releases: the
`1.13` and `latest` tags are not moved. Next, soak rc.7 and finish the rows marked "Before stable 1.13.0" in the
[operations backlog](#operations-backlog-). Then cut stable 1.13.0, which publishes `1.13` and `latest`, once upstream
Kanidm finalises its 1.13 storage series.

Finished since rc.6: ending the sessions of another person ([#824](https://github.com/pando85/kubidm/pull/824)), SCIM
targets in the web interface ([#822](https://github.com/pando85/kubidm/pull/822)), the offer to unlock
([#843](https://github.com/pando85/kubidm/pull/843)), a minimum password length and strength that can be configured
([#826](https://github.com/pando85/kubidm/pull/826), [#828](https://github.com/pando85/kubidm/pull/828)), the Unix
integration in the AUR ([#838](https://github.com/pando85/kubidm/pull/838),
[#847](https://github.com/pando85/kubidm/pull/847)), fixes for local accounts and PAM on Unix hosts
([#839](https://github.com/pando85/kubidm/pull/839), [#840](https://github.com/pando85/kubidm/pull/840),
[#844](https://github.com/pando85/kubidm/pull/844)), for replication
([#817](https://github.com/pando85/kubidm/pull/817), [#823](https://github.com/pando85/kubidm/pull/823),
[#830](https://github.com/pando85/kubidm/pull/830), [#841](https://github.com/pando85/kubidm/pull/841),
[#842](https://github.com/pando85/kubidm/pull/842)), a weekly test of the Debian and Ubuntu packages
([#827](https://github.com/pando85/kubidm/pull/827)) and a migration test with richer Kanidm data
([#846](https://github.com/pando85/kubidm/pull/846)). The operations backlog goes on.

Next, in order:

1. The open rows of the [operations backlog](#operations-backlog-) and of the [UI roadmap](#ui-roadmap-), in the order
   of the backlog above.
2. Around 2027-01-25, when upstream cuts its 1.13 branch: review the token freeze. Upstream schedules 1.13.0 for
   2027-02-01.

The next free fork extension level is 9 (`KUBIDM_EXTENSION_TGT_LEVEL` is 8). Stable patch releases never add one, see
[AGENTS.md](AGENTS.md#release-workflow).

## Decisions

These are settled. Do not reopen them without the project owner.

| Decision                     | Detail                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ---------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| No SAML                      | Never.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| No AuthZEN / general PDP     | `/v1/authorize` stays as is. Application authorization belongs to OpenFGA, OPA or Cedar. Kubidm is their identity source, through OIDC claims and outbound SCIM.                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Kanidm drop-in compatibility | Mandatory. See the [storage compatibility contract](book/src/kanidm-compatibility.md) and [Migrating from Kanidm](book/src/migrating-from-kanidm.md).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| Rolling releases             | No release schedule, and no maintained old versions: only the newest release gets fixes, including security fixes. Releases come when needed. See [the policy](book/src/support.md#releases).                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| New stored data              | Only with a new `MAJOR.MINOR` series, never in a patch release of a stable series. Features that need it wait for the next series, which follows Kanidm. See the [extension level rule](AGENTS.md#release-workflow).                                                                                                                                                                                                                                                                                                                                                                                                                    |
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

Upstream is moving UAT, API tokens and OAuth2 access tokens to opaque AES-256-GCM tokens with RFC 7662 introspection;
token exchange comes later. State on 2026-12-22:

- Merged upstream and in our `master` as of the 2026-12-21 sync: RFC 9068 JWT access tokens deprecated
  ([upstream #4744](https://github.com/kanidm/kanidm/pull/4744)), ML-DSA SSH keys
  ([upstream #4771](https://github.com/kanidm/kanidm/pull/4771)), ID token signing algorithm selection
  ([upstream #4780](https://github.com/kanidm/kanidm/pull/4780),
  [upstream #4791](https://github.com/kanidm/kanidm/pull/4791)) and the groundwork for opaque tokens
  ([upstream #4793](https://github.com/kanidm/kanidm/pull/4793)).
- Not changed yet: the UAT and API token formats.

The freeze is reviewed when upstream cuts its 1.13 branch, about 2027-01-25 (1.13.0 is scheduled for 2027-02-01).

Queued after access reviews (no longer frozen):

| Item                                                                                                                                              | Status | PR                                                 |
| ------------------------------------------------------------------------------------------------------------------------------------------------- | ------ | -------------------------------------------------- |
| Sign-in policy re-evaluation at refresh and at the token endpoint, with no token format change                                                    | ✅     | [#745](https://github.com/pando85/kubidm/pull/745) |
| `acr` and `amr` on ID tokens only                                                                                                                 | ✅     | [#760](https://github.com/pando85/kubidm/pull/760) |
| Shared Signals (SSF/CAEP/RISC) transmitter, kept away from UAT internals. Skipped until an app in use can receive the signals (owner, 2026-12-31) | 🧊     |                                                    |

Still frozen, until the upstream release that brings the rework. Stable waits for them:

| Item                                                                                      | Status | PR |
| ----------------------------------------------------------------------------------------- | ------ | -- |
| `acr`, `amr` and `auth_time` on access tokens                                             | 🧊     |    |
| DPoP / sender-constrained tokens                                                          | 🧊     |    |
| Kubernetes and GitHub workload token federation (RFC 8693; upstream plans token exchange) | 🧊     |    |

Done: `acp_reauth_max_age` needed no new session fields ([#664](https://github.com/pando85/kubidm/pull/664)).

## UI roadmap ⏳

The web UI is Askama, HTMX and Bootstrap (`server/core/templates`, `server/core/static`, `server/core/src/https/views`).
Of the fork's IAM features, access requests, access reviews, temporary memberships, dynamic groups, delegations and the
state of the server have a UI. For the guide with the mascot (`KUBIDM_GUIDED_UI`), see [below](#guide-with-the-mascot).

The Backend column says whether the item can start now: ✅ the API is ready, ⚠️ an API or CLI must land first (see
[Backend prerequisites for the UI](#backend-prerequisites-for-the-ui)).

Rules for every UI item:

- No item may break the drop-in contract or upstream storage formats. New attributes go through the fork UUID registry
  and an extension level. Upstream attributes keep their meaning.
- Template and CSS changes to the login and consent pages are fine. An item that has to change a frozen token format or
  field (UAT, API token, OAuth2 access token) is marked "after upstream token rework" (see [Decisions](#decisions)).

### U0: redesign

The design is approved. It replaces the pages one pull request at a time, so old and new pages live side by side:
section 8 of `server/core/static/theme.css` holds what only the old ones need, and goes away with the last of them. Fork
styles live in `theme.css`; upstream's `style.css` stays as it is. The logo does not change. The guide with the mascot
stays on the account pages (credentials, profile, devices, Wi-Fi and reset links). Branding (U1) can start after pull
request 2: it sets three colours (`--k-primary`, `--k-navbar`, `--k-link`) and the text colours that go with them.

| Pull request                                                                                                 | Backend work                              | Status | PR                                                 |
| ------------------------------------------------------------------------------------------------------------ | ----------------------------------------- | ------ | -------------------------------------------------- |
| 1: colours, sizes and font (`theme.css`), colour mode set before the first paint, reduced motion             | none                                      | ✅     | [#719](https://github.com/pando85/kubidm/pull/719) |
| 2: band with one sentence that says what is going on; name, icon and footer partials; error and denied pages | none                                      | ✅     | [#721](https://github.com/pando85/kubidm/pull/721) |
| 3: sign-in steps. The passkey prompt still opens by itself, plus a "Try again" button                        | none                                      | ✅     | [#724](https://github.com/pando85/kubidm/pull/724) |
| 4: consent page with the account, the app image, plain wording and Cancel (covers U1e)                       | reject route; app and value data          | ✅     | [#726](https://github.com/pando85/kubidm/pull/726) |
| 5: navigation, apps, section menu                                                                            | count of open decisions                   | ✅     | [#727](https://github.com/pando85/kubidm/pull/727) |
| 6: credentials, profile, devices, Wi-Fi, reset link, recovery and sign-up, with the guide of the mascot      | none                                      | ✅     | [#729](https://github.com/pando85/kubidm/pull/729) |
| 7: people and groups                                                                                         | search, paging, previous and next         | ✅     | [#728](https://github.com/pando85/kubidm/pull/728) |
| 8: access requests, under "Decisions"                                                                        | UI routes on the existing API             | ✅     | [#730](https://github.com/pando85/kubidm/pull/730) |
| 9: access reviews, under "Decisions"                                                                         | UI routes; one save for several decisions | ✅     | [#735](https://github.com/pando85/kubidm/pull/735) |
| 10: people and groups: end dates of memberships, reset link, "Add to a group" from a person                  | what the reader may do; ends of members   | ✅     | [#736](https://github.com/pando85/kubidm/pull/736) |

### U1: branding and customization

One brand per installation, for internal use: name, logo, favicon, colours, colour mode, sign-in texts and footer links.
It is part of the server configuration (`[branding]` in `server.toml`, `KUBIDM_BRANDING_*`, Helm values, image files
from one mounted directory), so it can live in Git. The configuration wins over the domain display name and image that
are stored in the database, which keep working. There is no write API, no database attribute and no custom HTML or
JavaScript. See [Customising](book/src/customising.md#branding).

Still the stored name, on purpose or for later: passkey prompts, authenticator apps, and the mail sender, which has its
own `instance_display_name` setting.

| Item                                                                                                                                                                                                                                                               | Backend                       | Status | PR                                                |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------- | ------ | ------------------------------------------------- |
| U1a: name and logo on every page, favicon and touch icon, `theme-color`, web app manifest                                                                                                                                                                          | configuration                 | ✅     | [723](https://github.com/pando85/kubidm/pull/723) |
| U1b: three colours (primary, navbar, link) for light and dark, with computed text colours and contrast warnings; a forced light or dark mode                                                                                                                       | configuration                 | ✅     | [723](https://github.com/pando85/kubidm/pull/723) |
| U1c: sign-in heading and notice; Support, Privacy and Terms links in the footer                                                                                                                                                                                    | configuration                 | ✅     | [723](https://github.com/pando85/kubidm/pull/723) |
| U1e: show the OAuth2 app's image and display name on the consent page (UI redesign, pull request 4)                                                                                                                                                                | ✅ upstream OAuth2 app images | ✅     | [726](https://github.com/pando85/kubidm/pull/726) |
| U1f: more settings, so that most companies need no CSS: logo plate on or off, logo size on phones, neutral and background colours, corners, "Powered by Kubidm" on or off, start background of the web app. Includes the places where corners ignore the variables | configuration                 | 🧊     |                                                   |
| U1g: app icons in the admin app list                                                                                                                                                                                                                               | ✅ upstream OAuth2 app images | 🧊     |                                                   |
| U1h: the icon of an app on its sign-in page. The owner decides first: may anybody see icons before sign-in?                                                                                                                                                        | ✅ upstream OAuth2 app images | 🧊     |                                                   |
| U1i: branded e-mail templates. After that own texts and translations (`[branding.text.<language>]` is reserved)                                                                                                                                                    | configuration                 | 🧊     |                                                   |
| U1j: small gaps. The sign-in page of an app drops the own heading, error pages say "give support this ID" without a link to the support address, and a few admin and guide texts say "Kubidm"                                                                      | none                          | 🧊     |                                                   |

Not planned: several brands per installation, a sign-in look per app, and another mascot. The owner decided on one brand
per installation, without custom HTML or JavaScript.

### Guide with the mascot

The crab explains the account pages in plain words (see [Guided Web UI](book/src/guided_web_ui.md)), and comes to the
thing that it explains. Nothing in the UI may depend on it, and it only fades for anyone who asks for reduced motion.

| Item                                                                                                                                                                                                            | Needs                        | Status | PR                                                                                                     |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------- | ------ | ------------------------------------------------------------------------------------------------------ |
| Plain-language messages on the account pages, on by default, which each person can turn off                                                                                                                     | choice stored on the account | ✅     | [#741](https://github.com/pando85/kubidm/pull/741)                                                     |
| [Animated mascot: parts of the approved picture, moved by a script](book/src/developers/designs/mascot_animation.md). Rive ([#388](https://github.com/pando85/kubidm/issues/388)) is not needed, and is removed | the guide has shipped        | ✅     | [#744](https://github.com/pando85/kubidm/pull/744), [#749](https://github.com/pando85/kubidm/pull/749) |

### U2: end-user essentials

| Item                                                                                                                                                                                            | Backend                                                            | Status | PR                                                 |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ | ------ | -------------------------------------------------- |
| "Sign in with {IdP}" buttons on the login page. After upstream token rework if the login-flow change needs a new token format or field                                                          | ✅ federation has a CLI and SDK. No public provider list is needed | ⏳     |                                                    |
| Approvals inbox: approve or reject with a comment, plus a "my requests" view                                                                                                                    | ✅ (#683)                                                          | ✅     | [#730](https://github.com/pando85/kubidm/pull/730) |
| "My access" page: my groups, time-bounded expiry and pending requests                                                                                                                           | ✅                                                                 | ✅     | [#758](https://github.com/pando85/kubidm/pull/758) |
| Sign-in policy denied page with the reason, in general words (#668 only logged it). When a policy needs a stronger or more recent sign-in, the page says so and offers "Sign in with a passkey" | ✅                                                                 | ✅     | [#754](https://github.com/pando85/kubidm/pull/754) |

### U3: admin console GA

The admin console (`/ui/admin`) shows for everyone who can manage people, groups, OAuth2 clients, delegations or SCIM
targets, or may see the state of the server, and has only the pages that are of use to them. OAuth2 clients can be
viewed, created and deleted there, and are changed with the command line tool.

| Item                                                  | Backend                                         | Status | PR                                                 |
| ----------------------------------------------------- | ----------------------------------------------- | ------ | -------------------------------------------------- |
| Remove the experimental-features gate                 | ✅                                              | ✅     | [#778](https://github.com/pando85/kubidm/pull/778) |
| Offer to unlock when reading a list needs it          | ✅                                              | ✅     | [#843](https://github.com/pando85/kubidm/pull/843) |
| No offer to unlock if a session can only read         | ✅                                              | ✅     | [#850](https://github.com/pando85/kubidm/pull/850) |
| OAuth2 client page: view, secret on request, delete   | ✅ upstream OAuth2 API                          | ✅     | [#791](https://github.com/pando85/kubidm/pull/791) |
| Create an OAuth2 client                               | ✅ upstream OAuth2 API                          | ✅     | [#791](https://github.com/pando85/kubidm/pull/791) |
| Group view: expiry and temporary grants               | ✅                                              | ✅     | [#736](https://github.com/pando85/kubidm/pull/736) |
| Dynamic-group rule editor                             | ✅ through raw create and generic attributes    | ✅     | [#794](https://github.com/pando85/kubidm/pull/794) |
| Delegation management                                 | ✅                                              | ✅     | [#802](https://github.com/pando85/kubidm/pull/802) |
| SCIM target management: status, dry-run and reconcile | ✅                                              | ✅     | [#822](https://github.com/pando85/kubidm/pull/822) |
| Federation provider management and account linking    | ✅ CLI and SDK for federation and account links | ⏳     |                                                    |

The command line tool and the SDK for federation providers and account linking are done
([#764](https://github.com/pando85/kubidm/pull/764)), so the federation pages can start.

An access control profile can need an unlocked session also to read (`acp_require_reauth`, `acp_reauth_max_age`). Then
the lists and the pages for a record that isn't there offer to unlock. They don't say whether that shows more. No
built-in profile is like this.

### U4: operations dashboard (read-only)

| Item                              | Backend | Status | PR                                                 |
| --------------------------------- | ------- | ------ | -------------------------------------------------- |
| Replication and maintenance state | ✅      | ✅     | [#796](https://github.com/pando85/kubidm/pull/796) |
| Backup recency                    | ✅      | ✅     | [#796](https://github.com/pando85/kubidm/pull/796) |
| Outbound SCIM health              | ✅      | ✅     | [#796](https://github.com/pando85/kubidm/pull/796) |
| Audit sink health                 | ✅      | ✅     | [#796](https://github.com/pando85/kubidm/pull/796) |

### U5: policy editors

| Item                                                          | Backend                                    | Status | PR                                                 |
| ------------------------------------------------------------- | ------------------------------------------ | ------ | -------------------------------------------------- |
| Sign-in policy editor                                         | ✅ through `/v1/raw`, like the CLI and SDK | ✅     | [#850](https://github.com/pando85/kubidm/pull/850) |
| ACP condition editor: reauth, reauth max age and time windows | ✅ CLI and SDK for ACP conditions          | ✅     | [#850](https://github.com/pando85/kubidm/pull/850) |

### Backend prerequisites for the UI

| Item                                                                                                                                                | Unblocks | Status | PR                                                 |
| --------------------------------------------------------------------------------------------------------------------------------------------------- | -------- | ------ | -------------------------------------------------- |
| Federation CLI and SDK, plus account-linking commands (today generic attributes only; link policy is `manual` only)                                 | U2, U3   | ✅     | [#764](https://github.com/pando85/kubidm/pull/764) |
| Sign-in denial reasons carried in the authorise response, for the web UI only                                                                       | U2       | ✅     | [#754](https://github.com/pando85/kubidm/pull/754) |
| CLI and SDK for ACP conditions (raw API only before)                                                                                                | U5       | ✅     | [#784](https://github.com/pando85/kubidm/pull/784) |
| Backup status API: last backup, WAL archive state, next run (today `kubidmd` CLI and `/metrics` only; online backups cannot be triggered on demand) | U4       | ✅     | [#796](https://github.com/pando85/kubidm/pull/796) |
| Audit sink status API (today metrics only)                                                                                                          | U4       | ✅     | [#796](https://github.com/pando85/kubidm/pull/796) |
| Structured replication-health endpoint (today only in the `/readyz` body)                                                                           | U4       | ✅     | [#796](https://github.com/pando85/kubidm/pull/796) |

## Operations backlog ⏳

| Item                                                                                                                                                                                                                                                                                                                                                                              | Status | PR                                                 |
| --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------ | -------------------------------------------------- |
| arm64 images (`kubidmd`, `kubidm`, `kubidm-tools`, `radius`) built on native arm64 runners                                                                                                                                                                                                                                                                                        | ✅     | [#681](https://github.com/pando85/kubidm/pull/681) |
| CI: stop `RUSTFLAGS=-Ctarget-cpu=native` leaking into nested test builds (SIGILL in `rust_build`)                                                                                                                                                                                                                                                                                 | ✅     | [#690](https://github.com/pando85/kubidm/pull/690) |
| Backup: refuse plain (unencrypted) artifacts on restore when encryption is enabled, unless `--allow-unencrypted`                                                                                                                                                                                                                                                                  | ✅     | [#687](https://github.com/pando85/kubidm/pull/687) |
| Approval: approval policy and backup approvers must be high privilege                                                                                                                                                                                                                                                                                                             | ✅     | [#688](https://github.com/pando85/kubidm/pull/688) |
| Orca: parse and print group names without `toml`; orca tests run in CI                                                                                                                                                                                                                                                                                                            | ✅     | [#692](https://github.com/pando85/kubidm/pull/692) |
| Release blockers (upstream bugs): the server holds the `.klock` database lock and offline commands refuse to run next to it; the `kubidm` CLI, `recover-account` and `scripting healthcheck` (2xx only) exit non-zero on failure; `recover --dry-run` and `pitr-list` print `--target-cid` values                                                                                 | ✅     | [#693](https://github.com/pando85/kubidm/pull/693) |
| Renovate tracking for the upstream kanidm/\* test image tags                                                                                                                                                                                                                                                                                                                      | ✅     | [#755](https://github.com/pando85/kubidm/pull/755) |
| Renovate automerges safe updates through GitHub auto-merge, gated by the required checks; storage and crypto crates stay manual                                                                                                                                                                                                                                                   | ✅     | [#698](https://github.com/pando85/kubidm/pull/698) |
| CI: `javascript_lint` is a required check; the oauth2-tester manifest no longer breaks Renovate lock file maintenance                                                                                                                                                                                                                                                             | ✅     | [#701](https://github.com/pando85/kubidm/pull/701) |
| Debian and Ubuntu packages in two stages, see [below](#debian-and-ubuntu-packages)                                                                                                                                                                                                                                                                                                | ✅     | [#827](https://github.com/pando85/kubidm/pull/827) |
| Arch Linux: `kubidm-clients` and `kubidm-clients-bin` (the command line tool) in the AUR, published after each release                                                                                                                                                                                                                                                            | ✅     | [#815](https://github.com/pando85/kubidm/pull/815) |
| Arch Linux: `kubidm-unixd-clients` and `kubidm-unixd-clients-bin` in the AUR, with the Unix daemon and the PAM and NSS modules. They never change the PAM files or `nsswitch.conf`; CI checks sign-in, sudo and offline use on Arch first                                                                                                                                         | ✅     | [#838](https://github.com/pando85/kubidm/pull/838) |
| Release v1.13.0-rc.1: tag, GitHub pre-release with notes, and amd64 + arm64 images `ghcr.io/pando85/{kubidmd,kubidm,kubidm-tools,radius}:1.13.0-rc.1`; `1.13` and `latest` not moved                                                                                                                                                                                              | ✅     | [#694](https://github.com/pando85/kubidm/pull/694) |
| Release v1.13.0-rc.2: tag, GitHub pre-release with notes, and the same images `:1.13.0-rc.2`; `1.13` and `latest` not moved                                                                                                                                                                                                                                                       | ✅     | [#738](https://github.com/pando85/kubidm/pull/738) |
| Release v1.13.0-rc.3: tag, GitHub pre-release with notes, and the same images `:1.13.0-rc.3`; `1.13` and `latest` not moved                                                                                                                                                                                                                                                       | ✅     | [#751](https://github.com/pando85/kubidm/pull/751) |
| Release v1.13.0-rc.4: tag, GitHub pre-release with notes, and the same images `:1.13.0-rc.4`; `1.13` and `latest` not moved                                                                                                                                                                                                                                                       | ✅     | [#776](https://github.com/pando85/kubidm/pull/776) |
| Release v1.13.0-rc.5: tag, GitHub pre-release with notes, and the same images `:1.13.0-rc.5`; `1.13` and `latest` not moved                                                                                                                                                                                                                                                       | ✅     | [#798](https://github.com/pando85/kubidm/pull/798) |
| Release v1.13.0-rc.6: tag, GitHub pre-release with notes, and the same images `:1.13.0-rc.6`; `1.13` and `latest` not moved                                                                                                                                                                                                                                                       | ✅     | [#818](https://github.com/pando85/kubidm/pull/818) |
| Release v1.13.0-rc.7: tag, GitHub pre-release with notes, and the same images `:1.13.0-rc.7`; `1.13` and `latest` not moved                                                                                                                                                                                                                                                       | ✅     | [#849](https://github.com/pando85/kubidm/pull/849) |
| Stable v1.13.0 (publishes `1.13` and `latest`): after the rc has soaked and upstream Kanidm finalises its 1.13 storage series. Then check that the book has its "stable" version                                                                                                                                                                                                  | ⏳     |                                                    |
| Before stable 1.13.0: `qs_test_access_reload_strict_for_builtin_acp` and `qs_test_migrations_builtin_acp_rewrite_strict` pass in release builds too. There a broken built-in rule is repaired by `domain remigrate`, as operators do it. CI runs both in a release-shaped build of the compatibility matrix, so that neither fails unnoticed.                                     | ✅     | [#746](https://github.com/pando85/kubidm/pull/746) |
| Before stable 1.13.0: run the compatibility matrix and image swap with a non-pre-release version. The matrix migrates Kanidm 1.12.4 and 1.11.x with a stable-version build on every pull request; the 1.13.0 release PR adds the image swap                                                                                                                                       | ⏳     |                                                    |
| Before stable 1.13.0: upgrade from the previous release tested with containers (data, logins, reset links), with the documented way back                                                                                                                                                                                                                                          | ✅     | [#746](https://github.com/pando85/kubidm/pull/746) |
| Two replicating Kanidm 1.12.4 servers migrated to Kubidm one after the other, with changes in between; also two Kubidm nodes upgraded one by one, off in CI until stable                                                                                                                                                                                                          | ✅     | [#781](https://github.com/pando85/kubidm/pull/781) |
| Built-in access rules changed in a stable patch release: release builds rewrite them only when the domain level changes, so a changed or repaired rule needs `domain remigrate` on each node                                                                                                                                                                                      | ✅     | [#757](https://github.com/pando85/kubidm/pull/757) |
| CI: a built-in access rule that differs from a stable release of its series must be on the repair list                                                                                                                                                                                                                                                                            | ✅     | [#774](https://github.com/pando85/kubidm/pull/774) |
| A tombstoned built-in entry makes `domain remigrate` and the next domain level upgrade panic at start-up; same code upstream                                                                                                                                                                                                                                                      | ✅     | [#765](https://github.com/pando85/kubidm/pull/765) |
| Restore `idm_high_privilege`, `idm_all_persons` and `idm_all_accounts` from the recycle bin, and repeat the warning and count them in the metrics while they are missing                                                                                                                                                                                                          | ✅     | [#783](https://github.com/pando85/kubidm/pull/783) |
| Replication: an entry created again on one node while another still has its tombstone can end up missing or damaged there; same code upstream                                                                                                                                                                                                                                     | ✅     | [#766](https://github.com/pando85/kubidm/pull/766) |
| Replication: a start of a pre-release, a domain level upgrade or `domain remigrate` undoes changes to built-in groups that another server made in the meantime, so a removed member comes back; same code upstream                                                                                                                                                                | ✅     | [#782](https://github.com/pando85/kubidm/pull/782) |
| Replication: the upgrade from Kanidm adds members to `idm_high_privilege`, and on the last server that undoes what was changed on the others after their upgrade; same code upstream                                                                                                                                                                                              | ✅     | [#790](https://github.com/pando85/kubidm/pull/790) |
| The first stable release repeats the domain migration once on a database that a release candidate used. No release candidate stored the mark that this needs; same code upstream                                                                                                                                                                                                  | ✅     | [#794](https://github.com/pando85/kubidm/pull/794) |
| `database restore` can replace a database that it can't load (one a newer version wrote), so that the way back needs no manual step                                                                                                                                                                                                                                               | ✅     | [#761](https://github.com/pando85/kubidm/pull/761) |
| Bump `master` back to `1.13.0-dev` after the rc (semver orders `1.13.0-dev` below `1.13.0-rc.1`; `master` images stay `devel`)                                                                                                                                                                                                                                                    | ✅     | [#695](https://github.com/pando85/kubidm/pull/695) |
| Bump `master` back to `1.13.0-dev` after rc.2, as after rc.1                                                                                                                                                                                                                                                                                                                      | ✅     | [#740](https://github.com/pando85/kubidm/pull/740) |
| After rc.3: `master` back to `1.13.0-dev`, and `OLD_VERSION` `1.13.0-rc.3` and `OLD_LEVEL` `8` in `scripts/test-upgrade-from-release.sh`                                                                                                                                                                                                                                          | ✅     | [#752](https://github.com/pando85/kubidm/pull/752) |
| After rc.4: `master` back to `1.13.0-dev`, and `OLD_VERSION` `1.13.0-rc.4` in `scripts/upgrade-test-lib.sh`. The restore over the database becomes a check once a release raises the extension level                                                                                                                                                                              | ✅     | [#788](https://github.com/pando85/kubidm/pull/788) |
| After rc.5: `master` back to `1.13.0-dev`, and `OLD_VERSION` `1.13.0-rc.5` in `scripts/upgrade-test-lib.sh`                                                                                                                                                                                                                                                                       | ✅     | [#800](https://github.com/pando85/kubidm/pull/800) |
| After rc.6: `master` back to `1.13.0-dev`, and `OLD_VERSION` `1.13.0-rc.6` in `scripts/upgrade-test-lib.sh`                                                                                                                                                                                                                                                                       | ✅     | [#821](https://github.com/pando85/kubidm/pull/821) |
| After rc.7: `master` back to `1.13.0-dev`, and `OLD_VERSION` `1.13.0-rc.7` in `scripts/upgrade-test-lib.sh`                                                                                                                                                                                                                                                                       | ✅     | [#848](https://github.com/pando85/kubidm/pull/848) |
| CI: master checks run one at a time per workflow; a newer push replaces the queued run (#680, #689)                                                                                                                                                                                                                                                                               | ✅     | [#689](https://github.com/pando85/kubidm/pull/689) |
| Release rule: stable patch releases add no extension level or stored data; snapshot guard and upgrade docs                                                                                                                                                                                                                                                                        | ✅     | [#720](https://github.com/pando85/kubidm/pull/720) |
| CI: skip docs-only changes                                                                                                                                                                                                                                                                                                                                                        | ✅     | [#755](https://github.com/pando85/kubidm/pull/755) |
| CI: a pull request runs each check once (`push` only for `master` and release tags)                                                                                                                                                                                                                                                                                               | ✅     | [#763](https://github.com/pando85/kubidm/pull/763) |
| Writes refused during maintenance return 503 (`MT0001NodeInMaintenance`), not 500                                                                                                                                                                                                                                                                                                 | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Flaky test `backup_observability_test::test_metrics_survive_a_restart`: the tolerance now covers the duration of the backup                                                                                                                                                                                                                                                       | ✅     | [#707](https://github.com/pando85/kubidm/pull/707) |
| Flaky test `replication_health_test::test_replication_health_end_to_end`: refresh messages were dropped (#707), and a foreign peer kept its refresh request for ever                                                                                                                                                                                                              | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Before stable 1.13.0: replication sees that a server was away for over 7 days, so deleted accounts and revoked sessions do not come back; same code upstream                                                                                                                                                                                                                      | ✅     | [#767](https://github.com/pando85/kubidm/pull/767) |
| Before stable 1.13.0: an OAuth2 sign-in that was started with a TLS client certificate or an API token lasts as long as the certificate or the token                                                                                                                                                                                                                              | ✅     | [#794](https://github.com/pando85/kubidm/pull/794) |
| Before stable 1.13.0: a session ends on every server when its credential is removed, also if it started on another server before the change arrived; same code upstream                                                                                                                                                                                                           | ✅     | [#794](https://github.com/pando85/kubidm/pull/794) |
| Administrators can end the sessions of another person: whoever may reset their credentials, so not for high privilege accounts. The person page of the web interface does not have it yet                                                                                                                                                                                         | ✅     | [#824](https://github.com/pando85/kubidm/pull/824) |
| Before stable 1.13.0: stricter merge of API tokens that change on two servers at the same time; same code upstream                                                                                                                                                                                                                                                                | ✅     | [#794](https://github.com/pando85/kubidm/pull/794) |
| The minimum password length can be set below the defaults too, from 8 to 128, for account and UNIX passwords                                                                                                                                                                                                                                                                      | ✅     | [#826](https://github.com/pando85/kubidm/pull/826) |
| The strength that new passwords need can be set to 2, 3 or 4 in the server configuration, for home servers                                                                                                                                                                                                                                                                        | ✅     | [#828](https://github.com/pando85/kubidm/pull/828) |
| Replication: a pull rebuilds all indexes only if the schema changes with it, so its cost no longer grows with the size of the database                                                                                                                                                                                                                                            | ✅     | [#817](https://github.com/pando85/kubidm/pull/817) |
| Before stable 1.13.0: a server that could not pull from another one for over 7 days refuses its changes, instead of missing deletions silently                                                                                                                                                                                                                                    | ✅     | [#770](https://github.com/pando85/kubidm/pull/770) |
| Before stable 1.13.0: access that is taken away does not stay on other servers when a nested group also changed, or after a name conflict; same code upstream                                                                                                                                                                                                                     | ✅     | [#791](https://github.com/pando85/kubidm/pull/791) |
| Before stable 1.13.0: groups that are members of each other lose access when one of them is taken out of a group; same code upstream                                                                                                                                                                                                                                              | ✅     | [#791](https://github.com/pando85/kubidm/pull/791) |
| Before stable 1.13.0: a dynamic group no longer keeps an account on one server after a name conflict; same code upstream                                                                                                                                                                                                                                                          | ✅     | [#791](https://github.com/pando85/kubidm/pull/791) |
| Before stable 1.13.0: changes of one entry on two servers that do not fit together no longer delete it; same code upstream                                                                                                                                                                                                                                                        | ✅     | [#797](https://github.com/pando85/kubidm/pull/797) |
| Replication: a server that was off for over 7 days refreshes itself with `automatic_refresh`, also after its first purge, if the supplier has all that it knew. In doubt, or if it was running but cut off, the repair is by hand                                                                                                                                                 | ✅     | [#830](https://github.com/pando85/kubidm/pull/830) |
| Replication: a purge no longer fails with `ReplInvalidRUVState` if two servers made a tombstone of the same entry at different times                                                                                                                                                                                                                                              | ✅     | [#841](https://github.com/pando85/kubidm/pull/841) |
| Replication: a server refuses a supplier that was cut off for 7 days but kept running, so deleted entries do not come back                                                                                                                                                                                                                                                        | ✅     | [#842](https://github.com/pando85/kubidm/pull/842) |
| Before stable 1.13.0: replication goes on when two servers give the same name or gid number to two groups and one of them is the only receiver of an access rule                                                                                                                                                                                                                  | ✅     | [#791](https://github.com/pando85/kubidm/pull/791) |
| PITR: recovery across a key-rotation window that needs more than one key                                                                                                                                                                                                                                                                                                          | ✅     | [#848](https://github.com/pando85/kubidm/pull/848) |
| PITR: error mapping when a restore cannot decrypt the base backup                                                                                                                                                                                                                                                                                                                 | ✅     | [#731](https://github.com/pando85/kubidm/pull/731) |
| Outbound SCIM: OAuth2 client-credentials auth to targets. Skipped until a real target needs it (owner, 2026-12-31). It needs new stored data, so 1.14 at the earliest                                                                                                                                                                                                             | 🧊     |                                                    |
| Outbound SCIM: e2e tests for dry-run and for retries against a failing target                                                                                                                                                                                                                                                                                                     | ✅     | [#762](https://github.com/pando85/kubidm/pull/762) |
| Cargo `unused_dependencies` warnings: `anyhow` in `rlm_kanidm/module` and `fs4` in `server/daemon` are unused. `prctl` in `server/daemon` is NOT unused: release builds call `prctl::set_dumpable(false)`, so only silence the debug-build warning                                                                                                                                | ✅     | [#753](https://github.com/pando85/kubidm/pull/753) |
| `kubidmd approval-policy` help named `kubidm approval policy`; the real path is `kubidm system approval policy`                                                                                                                                                                                                                                                                   | ✅     | [#746](https://github.com/pando85/kubidm/pull/746) |
| Security review: outbound SCIM, cap response body size and add a per-pass deadline                                                                                                                                                                                                                                                                                                | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Outbound SCIM: keep a bearer token that a target repeats out of the last error, logs and audit events                                                                                                                                                                                                                                                                             | ✅     | [#772](https://github.com/pando85/kubidm/pull/772) |
| Outbound SCIM: **Switch off** also stops a run that has already started. The engine reads again whether the target is on, and not in a trial, before each operation                                                                                                                                                                                                               | ✅     | [#848](https://github.com/pando85/kubidm/pull/848) |
| Security review: redact `SecretValue` in the `Debug` output of `Value` (TRACE logs)                                                                                                                                                                                                                                                                                               | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Request log: no query values, reset tokens or passwords in the log or in traces                                                                                                                                                                                                                                                                                                   | ✅     | [#737](https://github.com/pando85/kubidm/pull/737) |
| The `trace` log lines about creating and changing entries, and the `Debug` output of entries, filters and changes, don't show secrets. The names of the attributes stay                                                                                                                                                                                                           | ✅     | [#742](https://github.com/pando85/kubidm/pull/742) |
| Security review: scim_openfga full sync, refuse ids that are not UUIDs; image listens on plain http                                                                                                                                                                                                                                                                               | ✅     | [#733](https://github.com/pando85/kubidm/pull/733) |
| Security review: audit, rate-limit the dropped-event warning; cap the ElasticBulk response body                                                                                                                                                                                                                                                                                   | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Security review: canonicalise IPv4-mapped IPv6 peer addresses, for sign-in policy CIDR checks, audit events and LDAP                                                                                                                                                                                                                                                              | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Load test with orca (10k persons, auth, read, write, LDAP, OAuth2) against Kanidm 1.12.4; numbers in the Performance page                                                                                                                                                                                                                                                         | ✅     | [#691](https://github.com/pando85/kubidm/pull/691) |
| Backup and restore drill following only the book; book fixed where it was wrong or missing a step                                                                                                                                                                                                                                                                                 | ✅     | [#691](https://github.com/pando85/kubidm/pull/691) |
| Operator runbooks (`book/src/runbooks/`): backup, restore and PITR, DR, replication, maintenance, TLS, keys, audit, SCIM, upgrades                                                                                                                                                                                                                                                | ✅     | [#691](https://github.com/pando85/kubidm/pull/691) |
| Login storm (10 000 actors at once): re-run on a quiet machine with fresh, equal session state. Kubidm served about half upstream's reads, but the run was confounded (longer session history, noisy machine). See [Performance](book/src/performance.md)                                                                                                                         | ⏳     |                                                    |
| Prometheus metrics for replication state and peers, maintenance mode and the time-bounded tick's last successful check; database health is still only in `/readyz`                                                                                                                                                                                                                | ✅     | [#748](https://github.com/pando85/kubidm/pull/748) |
| Log volume: with `[audit] log = true` the load test wrote a 1.7 GB server log; document log rotation and sending audit events to a dedicated sink                                                                                                                                                                                                                                 | ✅     | [#753](https://github.com/pando85/kubidm/pull/753) |
| WAL archive: the default `open_segment_journal = "Commit"` costs about 37 % of writes (`Interval` about 10 %). The Helm values and PITR runbook link [Performance](book/src/performance.md)                                                                                                                                                                                       | ✅     | [#753](https://github.com/pando85/kubidm/pull/753) |
| Offline `kubidmd` commands `domain rename`, `reindex` and `db-scan` exit non-zero on failure                                                                                                                                                                                                                                                                                      | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Read-only `db-scan` commands next to a running server (owner decision, 2026-12-22): they keep refusing; run them on a restored backup copy, see [Database Maintenance](book/src/database_maintenance.md#inspecting-the-database)                                                                                                                                                  | ❌     |                                                    |
| `database verify` names the entries that can not be loaded: UUID, name, attribute ([#362](https://github.com/pando85/kubidm/issues/362))                                                                                                                                                                                                                                          | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| An offline `database backup` and an offline restore or recovery exclude each other                                                                                                                                                                                                                                                                                                | ✅     | [#731](https://github.com/pando85/kubidm/pull/731) |
| `kubidmd scripting healthcheck`: the `-v/--verify-tls` help text is inverted                                                                                                                                                                                                                                                                                                      | ✅     | [#746](https://github.com/pando85/kubidm/pull/746) |
| `kubidmd <cmd> --help` renders env-backed options as positional arguments                                                                                                                                                                                                                                                                                                         | ✅     | [#753](https://github.com/pando85/kubidm/pull/753) |
| Backup: local `list-backups` does not show the key identifier (the S3 listing does); `recover` record counts (plan, replayed, skipped) are confusing                                                                                                                                                                                                                              | ✅     | [#753](https://github.com/pando85/kubidm/pull/753) |
| Maintenance: logins still succeed on a drained node                                                                                                                                                                                                                                                                                                                               | ✅     | [#733](https://github.com/pando85/kubidm/pull/733) |
| Read-ticket overload (`Failed to acquire read ticket`) returns HTTP 503, not 500                                                                                                                                                                                                                                                                                                  | ✅     | [#712](https://github.com/pando85/kubidm/pull/712) |
| Docs: `server_updates.md` is Docker-only and does not say to take a backup after upgrading; `integrations/ldap.md` does not name the read group an LDAP bind account needs                                                                                                                                                                                                        | ✅     | [#753](https://github.com/pando85/kubidm/pull/753) |
| Security review: time-bounded grants can target dynamic groups; one bad dyngroup state blocks writes                                                                                                                                                                                                                                                                              | ✅     | [#733](https://github.com/pando85/kubidm/pull/733) |
| Security review: dyngroup recompute cost and self-referential rules                                                                                                                                                                                                                                                                                                               | ✅     | [#733](https://github.com/pando85/kubidm/pull/733) |
| Security review: federation client secret readable by client admins; no maximum ID token age                                                                                                                                                                                                                                                                                      | ✅     | [#733](https://github.com/pando85/kubidm/pull/733) |
| Security review: per-requester cap on open approval requests; `timeout 0` never expires                                                                                                                                                                                                                                                                                           | ✅     | [#733](https://github.com/pando85/kubidm/pull/733) |
| Security review: backup verification memory caps: gzip size (the Argon2 costs in the header already had caps)                                                                                                                                                                                                                                                                     | ✅     | [#731](https://github.com/pando85/kubidm/pull/731) |
| Security review: retention leaves out backups with a name dated in the future                                                                                                                                                                                                                                                                                                     | ✅     | [#731](https://github.com/pando85/kubidm/pull/731) |
| Security review: redact the key endpoint URL in errors; warn on plain-http S3 with any credentials                                                                                                                                                                                                                                                                                | ✅     | [#731](https://github.com/pando85/kubidm/pull/731) |
| Security review: the PITR manifest is sealed with the backup key                                                                                                                                                                                                                                                                                                                  | ✅     | [#731](https://github.com/pando85/kubidm/pull/731) |
| Security review: Helm, encryption values, `/metrics` via ingress without a token, NetworkPolicy, test pod SA token                                                                                                                                                                                                                                                                | ✅     | [#731](https://github.com/pando85/kubidm/pull/731) |
| Security review: `/v1/authorize` has no per-request cap on attributes                                                                                                                                                                                                                                                                                                             | ✅     | [#733](https://github.com/pando85/kubidm/pull/733) |
| Credential reset links end when whoever made them may no longer reset the account, for example because it is high privilege now (left over from #521). The issuer is stored with the link, at extension level 8                                                                                                                                                                   | ✅     | [#742](https://github.com/pando85/kubidm/pull/742) |
| Security review: a dyngroup rule can only refer to attributes its author can read (checked when the rule is written)                                                                                                                                                                                                                                                              | ✅     | [#699](https://github.com/pando85/kubidm/pull/699) |
| Security review: high privilege accounts can't sign in through a federation nor be linked to one                                                                                                                                                                                                                                                                                  | ✅     | [#699](https://github.com/pando85/kubidm/pull/699) |
| Security review: approvers can't decide on a request that adds them (or a group they are in)                                                                                                                                                                                                                                                                                      | ✅     | [#699](https://github.com/pando85/kubidm/pull/699) |
| Open question: should approvers read requests assigned to them? (recommended: yes)                                                                                                                                                                                                                                                                                                | ✅     | [#683](https://github.com/pando85/kubidm/pull/683) |
| Open question: should the OpenFGA adapter's deactivate delete only the tuples it wrote? (recommended: yes)                                                                                                                                                                                                                                                                        | ✅     | [#682](https://github.com/pando85/kubidm/pull/682) |
| Dynamic groups follow the membership that their rule names: access through a rule on `memberof` ends with the temporary membership, just-in-time access or removal that it depends on. Each start corrects the groups an older version left wrong                                                                                                                                 | ✅     | [#759](https://github.com/pando85/kubidm/pull/759) |
| Replication status tracks failures per peer. With another supplier that works, the node stays `degraded` and `/readyz` answers 200                                                                                                                                                                                                                                                | ✅     | [#797](https://github.com/pando85/kubidm/pull/797) |
| Decided 2026-12-31: `/readyz` keeps answering 200 when every replication supplier refuses a server, with no setting for 503, as a server can not know alone whether it is the outdated one. It may sign in persons who were deleted elsewhere, so it says so loudly: the metric `kubidm_replication_peers_refusing`, the `/readyz` message, an error in the log and an alert rule | ✅     | [#823](https://github.com/pando85/kubidm/pull/823) |
| CI: a pull request builds each container image once per architecture, and the drop-in tests run on those builds                                                                                                                                                                                                                                                                   | ✅     | [#768](https://github.com/pando85/kubidm/pull/768) |

### Debian and Ubuntu packages

Two stages: Kanidm's packages work with our server, and later we publish our own. Servers stay on containers, so the
packages are only for the hosts that people sign in to and for the command line tool.

**Stage 1: Kanidm's packages, now.** On 2026-12-25 we tested the published Kanidm 1.12.3 packages on amd64 with a build
of `master`. Accounts and groups, SSH with keys and passwords, sudo, sign-in without the server, and the command line
tool work on Debian 12 and 13 and on Ubuntu 24.04, 26.04 and 26.10. arm64 and hosts with a TPM are not tested.

| Item                                                                                                                     | Status | PR                                                 |
| ------------------------------------------------------------------------------------------------------------------------ | ------ | -------------------------------------------------- |
| The book points to Kanidm's packages, and no longer to package addresses that do not exist                               | ✅     | [#787](https://github.com/pando85/kubidm/pull/787) |
| Weekly CI job, not required: Kanidm's published packages against our server, on Debian 12 and 13, Ubuntu 24.04 and 26.04 | ✅     | [#827](https://github.com/pando85/kubidm/pull/827) |

The job starts a container with systemd and sshd for each version, on amd64 and arm64, and checks sign-in, groups, SSH
keys, sudo, offline use and the command line tool. It then moves the host to our packages and back. It is not required,
because Kanidm's repository keeps only its newest packages, so a new Kanidm release can break it without a change of
ours.

Two limits stay in this stage. Kanidm's command line tool has no commands for what only Kubidm has, and warns about the
server version. Upstream also supports its Unix clients only up to one minor release behind the server.

**Stage 2: our own packages.** The packages are `kubidm`, `kubidm-unixd`, `libpam-kubidm` and `libnss-kubidm`, for
Debian 12 and 13, Ubuntu 24.04 and 26.04 and the latest Ubuntu release, on amd64 and arm64.

- **Where:** `https://pando85.github.io/kubidm/apt/`, on the site of the book. The project owner chose this on
  2026-12-25.
- **Build:** the release workflow builds once per architecture, on Debian 12, the oldest version. One such build for
  amd64 installs and works on all five versions. The packages must be stripped of debug information, which takes them
  from about 50 MB to 14 MB per architecture.
- **Repository:** the release workflow signs one repository and attaches it to the GitHub release, and the deployment of
  the book adds it to the site. The suite `testing` has the two newest releases and the two newest stable ones, and the
  suite `stable` has only the stable ones. No package and no private key goes into git.
- **Moving over:** a host adds our repository and installs our packages, which replace Kanidm's and keep using its
  configuration files.

| Item                                                                                                                 | Status | PR                                                 |
| -------------------------------------------------------------------------------------------------------------------- | ------ | -------------------------------------------------- |
| Moving between the packages: a purge of Kanidm's package keeps the configuration, and going back starts the service  | ✅     | [#793](https://github.com/pando85/kubidm/pull/793) |
| `kubidm-unixd` needs the PAM and NSS packages of its own version                                                     | ✅     | [#793](https://github.com/pando85/kubidm/pull/793) |
| Build script in this repository with cargo-deb 3 or later, and removal of the submodule with Kanidm's scripts        | ✅     | [#793](https://github.com/pando85/kubidm/pull/793) |
| The packages name the project owner as their maintainer, no longer an upstream developer                             | ✅     | [#793](https://github.com/pando85/kubidm/pull/793) |
| Project owner: create the signing key, keep an offline copy, and store it as a secret that only release tags can use | ✅     | [#793](https://github.com/pando85/kubidm/pull/793) |
| Release workflow: build, sign and attach the repository. Book deployment: add it to the site                         | ✅     | [#793](https://github.com/pando85/kubidm/pull/793) |
| The job of stage 1 also installs our packages, moves a host over from Kanidm's packages and back, and covers arm64   | ✅     | [#827](https://github.com/pando85/kubidm/pull/827) |
| Package page of the book: how to add the repository, how to check the key, and how to move over                      | ✅     | [#801](https://github.com/pando85/kubidm/pull/801) |

## Won't do ❌

| Item                                  | Status |
| ------------------------------------- | ------ |
| SAML                                  | ❌     |
| AuthZEN / general PDP                 | ❌     |
| PIP (live external attribute lookups) | ❌     |
| ML risk engine                        | ❌     |
| Paid tiers                            | ❌     |
