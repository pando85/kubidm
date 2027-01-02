# Release Checklist

## Pre-Reqs

```bash
cargo install  --force \
      cargo-audit \
      cargo-outdated \
      cargo-udeps \
      cargo-machete
```

## Pre Release Check List

### Cargo Tasks

- [ ] Update MSRV if applicable
- [ ] `cargo update`
- [ ] `cargo +nightly udeps`
- [ ] `cargo machete --with-metadata`
- [ ] `cargo outdated -R`
- [ ] `cargo audit`
- [ ] `cargo test`

- [ ] setup a local instance and run orca (TBD)
- [ ] store a copy an an example db (TBD)

### Code Changes

- [ ] upgrade crypto policy values if required (see `libs/crypto/src/lib.rs` -> `CryptoPolicy`)
- [ ] check for breaking db entry changes.
- [ ] patch release: no new extension level and no new stored data (`scripts/check-extension-level.py`, rule in
      `AGENTS.md`).
- [ ] patch release: a changed built-in access rule is
      [on the list](designs/builtin_access_rule_repair.md#put-a-rule-on-the-list) and in the release notes.

### Release pull request

A release is a pull request to `master`. Merging it creates the signed tag (`auto-tag.yml`), and the tag publishes the
release. Don't create tags or release branches by hand.

- [ ] the owner agreed to this release
- [ ] `git checkout -b release/X.Y.Z origin/master` (`X.Y.Z-rc.N` for a release candidate)
- [ ] set the version in `Cargo.toml`, for the workspace and its pinned crates, in `Cargo.lock` and as `appVersion` in
      `charts/kubidm/Chart.yaml`
- [ ] `CHANGELOG.md`: move the entries of `[Unreleased]` to a section `[vX.Y.Z] - YYYY-MM-DD`
- [ ] update `RELEASE_NOTES.md`, `README.md`, `ROADMAP.md` and the versions that the book names
- [ ] stable release: follow the links of the book that name a version. The book is published as it is in the tag, and a
      later correction needs a patch release
- [ ] CI is green. The "Release checks" workflow saw the new version and also ran `rust_build_next` (beta and nightly)
      and `run_release`. They are not required checks, so look at them: a failure of `run_release` stops the release,
      one of a new toolchain only if our code causes it. If they didn't run:
      `gh workflow run release_checks.yml --ref release/X.Y.Z`
- [ ] merge

### After the merge

- [ ] the "Auto tag" workflow created the tag `vX.Y.Z`
- [ ] the "Release" workflow published the GitHub release with its archives
- [ ] the job "Sign the apt repository" of the "Release" workflow
      [passed](../packaging/debian_ubuntu_packaging.md#publishing-packages). The release has eight `.deb` files and
      `kubidm-apt.tar.gz`, and the version is in
      <https://pando85.github.io/kubidm/apt/dists/testing/main/binary-amd64/Packages>
- [ ] the "Container" workflows published the images. A stable release also moves the tags `X.Y` and `latest`
- [ ] stable release: [the book is published](#the-stable-book)

### The stable book

The "GitHub Pages" workflow publishes the book of `master` under `/master/`, and that of the newest stable release tag
under `/stable/` and `/X.Y.Z/`. A release candidate changes neither of the last two. After a stable release, the
"Release" workflow starts "GitHub Pages" with its job "Publish the stable book".

- [ ] <https://pando85.github.io/kubidm/stable/> shows the new release
- [ ] if it doesn't, start "GitHub Pages" by hand: `gh workflow run kubidm_book.yml --ref master`. When the book of the
      release can't be built, nothing is deployed, and the site stays as it was

### Follow up

- [ ] in a new pull request, set the version to the next one with `-dev` in the same files
- [ ] set `OLD_VERSION` and `OLD_LEVEL` in `scripts/upgrade-test-lib.sh` to the new release
- [ ] after a stable release that starts a new `MAJOR.MINOR` series on `master`: update `DOMAIN_*_LEVEL` in
      `server/lib/src/constants/mod.rs`, and add the new migrations

### Community

- [ ] Publish release announcement

### Cargo publish

- [ ] make publish

### Distro

- [ ] vendor and release to build.opensuse.org
