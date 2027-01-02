# AGENTS.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Kubidm is a simple, secure, and fast identity management platform. It provides an LDAP-compatible directory service,
OAuth2/OIDC authentication, RADIUS integration, and Unix integration for PAM/NSS.

**Tech Stack**: Rust (stable channel), Cargo workspace, Python (pykubidm), JavaScript (Web UI), Docker multi-arch
builds, mdBook documentation.

**Components**:

- `server/daemon` - Main Kubidm server (kubidmd)
- `server/core` - Web UI and HTTP API
- `server/lib` - Core library
- `server/testkit` - Integration testing framework
- `libs/client` - Kubidm client SDK
- `libs/crypto` - Cryptographic utilities
- `libs/proto` - Protocol definitions
- `tools/cli` - Kubidm CLI tools
- `unix_integration/` - PAM/NSS modules
- `pykubidm/` - Python SDK
- `rlm_python/` - RADIUS module
- `charts/kubidm/` - Helm chart for the server

## Essential Commands

### Development Workflow

```bash
# Lint and format check
make precommit

# Run cargo test
make test

# Run dev server (insecure, for testing)
make run

# Build Docker images locally
make build/kubidmd

# Build multi-arch Docker images and push
make buildx/kubidmd

# Kanidm drop-in check: start the Kubidm image on a Kanidm 1.12 data volume
make test/kanidm-image-swap

# Migrate two replicating Kanidm servers to Kubidm, one after the other (needs docker: CI runs it)
make test/kanidm-two-nodes

# Upgrade the previous release to the local server image and go back (needs docker)
make test/upgrade-from-release

# The same for two replicating nodes, one after the other (needs docker)
make test/upgrade-two-nodes

# Spell check
make codespell

# Format markdown docs
make doc/format

# Fix markdown formatting
make doc/format/fix
```

### Helm chart

```bash
# Lint and render the chart with every CI value set (what the helm-lint job runs)
for f in charts/kubidm/ci/*-values.yaml; do helm lint --strict charts/kubidm -f "$f"; done

# Unit tests (helm-unittest plugin), also run by helm-lint
helm unittest --strict charts/kubidm

# scripts/test-helm-chart-configtest.sh (kubidmd configtest per value set) and
# scripts/test-helm-chart-kind.sh (kind install + Kanidm migration) need docker/kind: run them in CI only
```

### Python (pykubidm)

```bash
# Run all Python tests (pytest + mypy + ruff)
make test/pykubidm

# Run pytest only
make test/pykubidm/pytest

# Run mypy type check
make test/pykubidm/mypy

# Run ruff lint
make test/pykubidm/lint

# Run with coverage
make test/pykubidm/coverage
```

### Documentation

```bash
# Build the Kubidm book
make book

# Build Rust docs
make doc

# Build pykubidm docs (mkdocs)
make docs/pykubidm/build

# Serve pykubidm docs locally
make docs/pykubidm/serve
```

### Release

```bash
# Build CLI release binary (set KUBIDM_BUILD_PROFILE)
make release/kubidm

# Build daemon release binary
make release/kubidmd

# Check outdated dependencies
make prep
```

## Architecture

### Workspace Structure

**Libraries** (`libs/`):

- `client` - Kubidm client SDK for connecting to servers
- `crypto` - Cryptographic operations (password hashing, encryption)
- `proto` - SCIM and internal protocol definitions
- `scim_proto` - SCIM protocol types
- `sketching` - Logging and tracing setup
- `users` - User-related utilities
- `file_permissions` - File permission handling
- `profiles` - Build profile configuration

**Server** (`server/`):

- `daemon` - Main server binary (kubidmd)
- `core` - HTTP API, Web UI, OAuth2 endpoints
- `lib` - Core server logic (authentication, identity management)
- `lib-macros` - Proc macros for server
- `testkit` - Integration testing utilities
- `testkit-macros` - Test macros

**Tools** (`tools/`):

- `cli` - Kubidm CLI (kubidm command)
- `orca` - Load testing tool
- `iam_migrations/ldap` - LDAP migration tool
- `iam_migrations/freeipa` - FreeIPA migration tool
- `device_flow` - OAuth2 device flow helper
- `mail_sender` - Email notification sender

**Unix Integration** (`unix_integration/`):

- `resolver` - Unix resolver daemon
- `pam_kubidm` - PAM module
- `nss_kubidm` - NSS module
- `common` - Shared Unix integration code

**Python** (`pykubidm/`):

- Kubidm Python SDK with async support
- Uses uv for dependency management
- Strict mypy type checking

## Development Practices

### Code Style

- **Imports**: At top-level, grouped: std -> external crates -> internal crates
- **Rust formatting**: Use `cargo fmt`, configured in `.rustfmt.toml`
- **Clippy**: Zero warnings required, configured in `clippy.toml`
- **Disallowed types**: HashMap/HashSet (use BTreeMap/BTreeSet for determinism)
- **Disallowed methods**: `OffsetDateTime::now_utc` (inject time for testability)
- **Async**: Never block Tokio runtime; use async patterns
- **Error handling**: Use proper error types, avoid unwrap in production code

### Roadmap

[ROADMAP.md](ROADMAP.md) is the source of truth for planned work. Every PR that starts, advances, finishes or defers a
roadmap item updates that item's row (status and PR link) in the same PR. Change only the rows you own, to keep merges
conflict-free. Product decisions recorded there (no SAML, no AuthZEN/general PDP) are not reopened without the owner.

### Pull Requests

Prefer few, larger pull requests. Each one costs a full CI round, and another one on master after the merge, and open
pull requests that change the same files wait for each other.

- Bundle related work of one area in one pull request, with at least one commit per topic, so that each topic can be
  reviewed and reverted on its own.
- Put small fixes, docs and follow-ups into the open pull request of the same area. Don't open one for each.
- Push when the work is complete, not after each step.
- Keep separate: release pull requests, urgent fixes, and risky changes (stored data, replication, sign-in) that would
  hold up other work or be hard to spot in it.
- If one part of a bundle gets stuck, take it out and merge the rest.

### Testing Strategy

- **Unit tests**: In-module tests with `#[cfg(test)]`
- **Integration tests**: Use `server/testkit` framework
- **Python tests**: pytest with async support, mypy strict mode

### Docker Builds

- Multi-arch: amd64, arm64. CI builds each arch on a native runner (`ubuntu-24.04-arm` for arm64, no QEMU) in
  `reusable_container_build.yml`, then merges them into one image index
- `kanidm-image-swap.yml` builds each image once per architecture, for pull requests, the merge queue, manual runs and
  pushes to master. That run has the `Build <image> Docker image` checks and runs the drop-in and upgrade tests on its
  own amd64 images (`scripts/ci-load-test-image.sh` refuses an image built from another commit). On a push to master it
  also publishes them as `devel`. The `kubidm` image is the same build as `kubidm-tools`, so pull requests build it only
  once
- Release tags build and publish in `docker_build_*.yml`, and so does the `kubidm` image on a push to master. Change a
  build there and in `kanidm-image-swap.yml` together: `scripts/test-container-builds.py` fails otherwise
- A master run that is started again publishes `devel` only if its commit is still the newest on master. Otherwise the
  push job shows a warning and publishes nothing. To publish `devel` again, re-run the newest master run
- Registry: `ghcr.io/pando85` (see [Container Registry](#container-registry))
- Build profile: `container_generic`
- Use `CONTAINER_IMAGE_ARCH` for cross-compilation

### Release Workflow

**Rolling releases.** There is no release schedule. Only the newest release gets fixes, including security fixes: no
backports, no release branches, no maintained old series. The policy for users is in
[the book](book/src/support.md#releases): don't write dates or support periods for Kubidm releases anywhere.

1. Update version in Cargo.toml
2. Run `make prep` to check outdated/audit
3. Update RELEASE_NOTES.md and CHANGELOG.md (Kubidm changes only; upstream history stays upstream)
4. Build release binaries
5. Build and push Docker images with version tags
6. Set `OLD_VERSION` and `OLD_LEVEL` in `scripts/upgrade-test-lib.sh` to the new release. After the stable 1.13.0, also
   remove the `workflow_dispatch` condition of the job `upgrade-from-release` in `kanidm-image-swap.yml`

**Extension level rule.** Within a stable `MAJOR.MINOR` series, a patch release never raises
`KUBIDM_EXTENSION_TGT_LEVEL` and never adds stored data that an earlier patch release of the series can't read: no fork
attribute, class or value variant, and none from an upstream sync either. Such changes wait for the next `MAJOR.MINOR`,
which follows Kanidm's series and where the domain level already stops replication between old and new nodes. On master,
any new fork attribute, class or stored value variant needs an extension level. Why: during a rolling upgrade nodes on
both versions replicate, an older node recycles entries it can't validate, and that can end up deleting them everywhere;
and a patch release must stay revertible. If the rule ever has to be broken, a version check between replicas has to
ship first.

The guard is `scripts/kubidm-extension-level.json`, compared with the code by `test_kubidm_extension_level_snapshot`
(which says how to update it) and with the base branch and the last stable tag of the series by
`scripts/check-extension-level.py`. That script also refuses stored data from an upstream sync in a patch release, and a
new `MAJOR.MINOR` without a higher domain level.

**Built-in access rules.** A patch release that changes a built-in access rule must list it in
`KUBIDM_CHANGED_BUILTIN_ACPS`, see [the design](book/src/developers/designs/builtin_access_rule_repair.md). The
definitions are recorded in `scripts/kubidm-builtin-acps.json` (`test_kubidm_builtin_acp_snapshot` says how to update
it), and `scripts/check-builtin-acp-list.py` compares them with the stable releases of the series.

## CI/CD

- **Linting**: clippy, rustfmt, codespell, ESLint, Prettier, ruff, mypy
- **Testing**: Rust tests, Python tests, Windows builds
- **Docker**: Multi-arch builds on PRs and pushes (see [Docker Builds](#docker-builds))
- **Helm**: `helm-lint` job in `.github/workflows/helm.yml` (lint, template, kubeconform, helm-unittest and
  `kubidmd configtest` on every rendered `server.toml`); non-required `helm-kind` job in
  `.github/workflows/helm-kind.yml`
- **Docs**: mdBook deployed to GitHub Pages at https://pando85.github.io/kubidm/: `master` under `/master/`, the newest
  stable release tag under `/stable/` (see the [release checklist](book/src/developers/release_checklist.md))
- **Triggers**: `push` starts checks only for `master` and release tags. Other branches are checked through their pull
  request, so a branch without one gets no checks
- **Docs-only pull requests** skip clippy, the Rust tests, image builds, compatibility and drop-in tests, Windows and
  browser jobs; the required checks still report. Docs are what `scripts/ci-docs-only.py` lists: `book/` and a few root
  `*.md`. Anything else, and every push, tag, merge group and manual run, runs everything. Never make a required check
  job depend on the `changes` job: a skipped job counts as passed
- **Release checks** (`release_checks.yml`): the workspace with beta and nightly Rust (`rust_build_next`) and a start of
  the release build (`run_release`). They run every week on master, by hand, and on the pull request of a release, not
  on other pull requests and pushes. `scripts/ci-release-checks.py` recognizes a release by the version in `Cargo.toml`:
  not `-dev`, and without a tag. They are not required checks: look at them before you merge a release

Required (merge-blocking) checks, do not rename: `rust_build`, `clippy`, `python_tests`, `cargo-deny`, `helm-lint`,
`Build kubidmd Docker image`, `Build kubidm Docker image`, `Build radius Docker image`, `compatibility-required`
(storage/UUID parity and upstream-generated database matrix, `kanidm-compatibility.yml`), `kanidm-image-swap-required`
(`kanidm-image-swap.yml`: Kanidm 1.12 containers swapped for the Kubidm images, two replicating Kanidm servers migrated
one after the other, plus the Debian unix package drop-in test `scripts/test-unix-drop-in.sh`) and `javascript_lint`
(`javascript_lint.yml`: ESLint, Prettier and the guide tests; it also gates Renovate automerge of JS tooling).

On release tags the three `Build ... Docker image` checks come from `docker_build_*.yml`, for every other event from
`kanidm-image-swap.yml`. The one exception is `Build kubidm Docker image` on a push to master, which comes from
`docker_build_kubidm.yml`: only that job in `kanidm-image-swap.yml` may exclude `push`. A required check that is skipped
counts as passed (`scripts/test-container-builds.py` checks it). Nothing is published except on a push.

`scripts/test-kanidm-two-nodes.sh` runs in the image swap job. It migrates two replicating servers of the latest Kanidm
release as the [migration guide](book/src/migrating-from-kanidm.md#replicated-deployments) says, with changes between
the two, and compares every entry, login, token and right before and after. It also covers a Kanidm server that goes on
running next to a migrated one. When Kanidm releases a version, change `OLD_VERSION` there together with the versions in
`test-kanidm-image-swap.sh`.

The "Upgrade from the previous Kubidm release" job of `kanidm-image-swap.yml` (`scripts/test-upgrade-from-release.sh`)
is not a required check. Until 1.13.0 is out it only runs when somebody starts the workflow by hand, because nobody has
to upgrade from a release candidate. It upgrades the previous release to the built server image, checks that the
previous release refuses the result, or starts on it and reads it when the extension level is the same, and goes back as
[the upgrade runbook](book/src/runbooks/upgrade_kubidm.md#roll-back) says: change both together.

The same job then runs `scripts/test-upgrade-two-nodes.sh`: two replicating nodes of the previous release are upgraded
one after the other, with changes, deletions and logouts in both directions while the versions differ, and a refresh
each way. Versions that must not replicate with each other (another `MAJOR.MINOR`, or a pre-release and a stable
release) have to refuse each other instead, and converge once both nodes are upgraded.

### Merge policy

- The required checks above are the default gate.
- A maintainer (repository admin) may bypass them and merge once the PR is verified locally: the exact PR head, merged
  with current master, passes `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo deny check`, `cargo test --workspace` and `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace`, plus
  `make test/pykubidm` when `pykubidm/` changes and the [Helm chart](#helm-chart) lint loop when `charts/` changes.
- Merge with `gh pr merge <N> --merge --admin --match-head-commit <verified-sha>` so a branch that changed after
  verification cannot be merged.
- This also covers PRs touching the Kanidm drop-in surface: do not wait for the Docker image-swap or compatibility CI.
  The post-merge CI runs on master are the safety net; any failure there is a release blocker and must be fixed forward
  immediately in a new PR.
- Never force-push master, and never create release tags without the owner's say-so.
- Never create or move a `v*` tag by hand, with `git push` or with the API. A `v*` tag publishes images and signed
  packages, and no approval comes after it. `auto-tag.yml` creates the tag when the release pull request is merged.
- Merge locally verified PRs one at a time; before each merge, re-check that the head still merges cleanly with current
  master.
- After a merge, delete the PR branch and any local worktree or build directory it used.
- The local verification also runs `scripts/check_rebrand.sh`, `scripts/check_forbidden_patterns.sh` and
  `scripts/check-extension-level.py --base origin/master` and `scripts/check-builtin-acp-list.py`.
- After a burst of admin merges, freeze merges until one master head has "Linux Build and Test" (`rust_build` with
  S3/OpenFGA), "Kanidm storage compatibility" and "Kanidm image swap" all green. Fix any failure forward first.

## Common Pitfalls

- Using `HashMap`/`HashSet` instead of `BtreeMap`/`BTreeSet`
- Calling `OffsetDateTime::now_utc` directly (breaks testability)
- Blocking calls in async code
- Forgetting to run `make precommit` before pushing
- Changing the fork's stored data without a new extension level, or in a patch release (see
  [Release Workflow](#release-workflow))
- Missing spell check fixes (run `make codespell`)
- Admin-merging without `--match-head-commit` (see [Merge policy](#merge-policy))
- Adding trimmed change IDs of a stored entry to the RUV, or storing replicated entries before the supplier's anchors
  are in the RUV (#767): a server that was away for over 7 days keeps deleted accounts and revoked sessions, and can
  bring them back elsewhere. The same goes for forgetting the last change ID of a server that a purge trimmed (`expired`
  in the RUV). An upstream sync can revert this in `repl/ruv.rs` or `repl/consumer.rs` without a conflict. See
  [Trimmed Change Identifiers](book/src/developers/designs/replication_design_and_notes.md#trimmed-change-identifiers)
- Calling `incremental_validate_expired` without what the supplier knows (`known`), or no longer sending `known`: a
  server that was cut off but kept running brings deleted entries back. Making that check stricter is as bad: it then
  refuses healthy servers. An upstream sync can revert this in `repl/ruv.rs`, `repl/consumer.rs` or `repl/supplier.rs`
  without a conflict. See
  [A Supplier That Was Cut Off](book/src/developers/designs/replication_design_and_notes.md#a-supplier-that-was-cut-off)
- Letting a replication merge that adds content keep a change ID that another replica has already seen: it silently
  loses logouts and key revocations (#708). An upstream sync can revert this in `entry.rs`, `repl/consumer.rs` or
  `valueset/session.rs` without a conflict. See
  [Merged Attributes and Change Identifiers](book/src/developers/designs/replication_design_and_notes.md#merged-attributes-and-change-identifiers)
- Accepting a session without `session_credential_exists`: replication can merge the removal of a credential with a live
  session of it, and nothing revokes that session until the account changes. An upstream sync can revert this in
  `idm/account.rs`, `idm/server.rs` or `idm/oauth2.rs` without a conflict. See
  [Sessions Without a Credential](book/src/developers/designs/replication_design_and_notes.md#sessions-without-a-credential)
- Dropping `end_sessions_of_old_client_secret` from `merge_state`: a session that a client started with its old secret
  on another server stays valid after the reset. An upstream sync can revert this in `entry.rs` without a conflict. See
  [Client Secrets and Sessions](book/src/developers/designs/replication_design_and_notes.md#client-secrets-and-sessions)
- Dropping `merge_newer_api_tokens` from `merge_state`: API tokens keep no state when they are deleted, so the merge
  must compare times. An upstream sync can revert this in `entry.rs` without a conflict. See
  [API Tokens](book/src/developers/designs/replication_design_and_notes.md#api-tokens)
- Using `internal_modify` in a migration that runs again on every start or server: use `kubidm_migrate_modify`. An
  unchanged value that gets a new change ID undoes what was changed on another replica, such as a member that was
  removed from a built-in group. An upstream sync can revert this in `server/migrations.rs` without a conflict.
  Extending `upgrade_keeps` to a migration that can run on one replica alone is as bad: the change never replicates. The
  members and classes that built-in groups ship with are frozen per domain level (`shipped_groups_guard.rs`). See
  [Migrations and Change Identifiers](book/src/developers/designs/replication_design_and_notes.md#migrations-and-change-identifiers)
- Reading or changing the database in `QueryServer::new` before `LongStop::new`, or dropping `long_stop` from there,
  from the commit of a refresh, the checked call from `apply_refresh`, or passing `None` instead of
  `after_long_stop.then_some(..)` in `repl_task` (no test covers that line): a server that was off for over 7 days then
  doesn't repair itself, or takes old content without the check, and deleted accounts come back. Calling
  `set_no_own_changes` in more places than start work, `purge_recycled` and applied replication loses changes: anything
  else must stop the repair. An upstream sync can revert this in `server/mod.rs`, `repl/consumer.rs` or
  `server/core/src/repl/mod.rs` without a conflict. See
  [Repair After a Long Stop](book/src/developers/designs/replication_design_and_notes.md#repair-after-a-long-stop)
- Letting a tombstone or a live entry win by another rule than `is_purged_at` in `merge_state`, dropping the check for
  missing entries in `consumer_apply_changes_v1`, or letting it start an automatic refresh (#766): deleted accounts come
  back, revocations are lost, or a server can't start again. An upstream sync can revert this in `entry.rs` or
  `repl/consumer.rs` without a conflict. See
  [An Entry Is Created Again](book/src/developers/designs/replication_design_and_notes.md#an-entry-is-created-again)
- Computing `memberof` after a pull from the stored entries alone: they arrive without it, and a group in a conflict
  looks live, so people keep access that was taken away. An upstream sync can revert this in `plugins/memberof.rs`
  without a conflict. See
  [Memberships After a Pull](book/src/developers/designs/replication_design_and_notes.md#memberships-after-a-pull)
- Storing a merged entry without `repair_merge`: the class of one server and the attributes of another don't fit
  together, so normal changes delete the entry. An upstream sync can revert this in `repl/consumer.rs` without a
  conflict. See
  [Changes That Don't Fit Together](book/src/developers/designs/replication_design_and_notes.md#changes-that-dont-fit-together)
- Changing how index keys are made (`idx_diff`, `generate_idx_*_keys`, the name indexes) in a patch release without one
  rebuild of all indexes at start up: the old keys stay, and searches and access checks are wrong without an error.
  `reindex_if_outdated` only compares the names of the tables, and a pull no longer rebuilds them. See
  [Indexes After a Pull](book/src/developers/designs/replication_design_and_notes.md#indexes-after-a-pull)

## Environment Variables

- `KUBIDM_BUILD_PROFILE`: Build profile (developer, container_generic, release)
- `KUBIDM_FEATURES`: Additional Cargo features
- `CONTAINER_IMAGE_ARCH`: Docker build architectures
- `BOOK_VERSION`: Documentation version for book builds

## Container Registry

- Images: `ghcr.io/pando85/kubidmd` (server), `ghcr.io/pando85/kubidm-tools` (tools), `ghcr.io/pando85/radius` (RADIUS).
  They replace `docker.io/kanidm/server`, `kanidm/tools` and `kanidm/radius`.
- Tags: `devel` (latest master), and for releases `X.Y.Z`, `X.Y` and `latest`. `MAJOR.MINOR` tracks the upstream Kanidm
  storage series; `PATCH` is Kubidm's own.

## Kanidm compatibility (mandatory for upstream syncs)

Follow [the storage compatibility contract](book/src/kanidm-compatibility.md). Preserve upstream UUIDs, domain/patch
levels and serialized storage formats. Allocate fork UUIDs only through the project registry. Never resolve a collision
by renumbering upstream. Run the UUID parity guard against the actual merged upstream revision and the
upstream-generated database compatibility matrix before merging a sync. Treat missing validation as a release blocker.

The drop-in contract is that a Kanidm 1.12.x operator migrates by changing only the container images (or swapping the
unix packages). Do not break it: data volume and `kanidm.db`, `/data/server.toml`, `KANIDM_*` env vars, the `kanidmd`
command, client config paths and Unix integration names must keep working. Operator-facing steps live in
[Migrating from Kanidm](book/src/migrating-from-kanidm.md); update it when the contract changes.
