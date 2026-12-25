# Debian / Ubuntu Packaging

This page is for developers who change the packages, and for the maintainers who publish them. To install packages, see
[Debian and Ubuntu Packages](ppa_packages.md).

## Building packages

Build on the oldest Debian or Ubuntu version that you want to install the packages on, and on the same architecture. A
package that is built on a newer version may need a newer glibc than the host has.

1. Install [Rust](https://www.rust-lang.org/tools/install), the build dependencies, and `cargo-deb` 3 or later:

   ```bash
   sudo apt-get install -y build-essential clang lld libpam0g-dev libssl-dev libsystemd-dev \
     libudev-dev pkg-config
   cargo install --locked cargo-deb
   ```

2. In the root directory of the repository, build the programs and make the packages:

   ```bash
   ./scripts/build-debian-packages.sh
   ```

The packages `libnss-kubidm`, `libpam-kubidm`, `kubidm-unixd` and `kubidm` are in `target/debian/`. The version of a
release candidate is written with `~`, such as `1.13.0~rc.4-1`, so that the release replaces it.

## Testing packages

`scripts/test-unix-drop-in.sh` builds the three packages for sign-in, installs them in a container over the
configuration of an upstream Kanidm host, and checks that the host keeps working. It needs Docker, or Podman with
`CONTAINER_ENGINE=podman`, and takes the image as an argument:

```bash
./scripts/test-unix-drop-in.sh debian:trixie
```

`scripts/test-apt-repository.sh` makes an apt repository from these packages with a throwaway key. It installs and
upgrades them with apt, and checks that apt refuses a changed repository and another key. It needs `apt-utils`,
`dpkg-dev` and `gpg`:

```bash
./scripts/test-apt-repository.sh target/debian-drop-in debian:trixie
```

CI runs both on each pull request that changes more than documentation. They do not start systemd or a Kubidm server, so
test a real sign-in on a virtual machine when you change the services, PAM or the installation scripts. Keep a root
session open while you do.

## Adding or changing a package

- The definition of a package is the `[package.metadata.deb]` section in the `Cargo.toml` of its crate. For an example,
  see `unix_integration/resolver_kanidm/Cargo.toml`.
- The `debian` directory next to it holds the installation scripts, such as `postinst` and `prerm`, and the systemd
  units. The scripts must have the line `#DEBHELPER#` after your own steps. The names of the unit files matter, see the
  [cargo-deb documentation](https://github.com/kornelski/cargo-deb).
- The packages replace those of upstream Kanidm, so they must keep the files, the services and the command names of
  upstream working.
- Add a new package to `scripts/build-debian-packages.sh`. If hosts need it for sign-in, add it to
  `scripts/test-unix-drop-in.sh` too.

## Publishing packages

The packages go to `https://pando85.github.io/kubidm/apt/`, on the site of the book. This happens only when
`platform/debian/kubidm-archive-keyring.asc`, the public signing key, is in the release tag:

1. The "Release" workflow builds the packages on Debian 12, for amd64 and arm64, and adds them to the GitHub release.
   The GitHub release doesn't wait for them, so a failure here never stops it. Pull requests that change the packages
   run the same build.
2. Its job "Sign the apt repository" gets the signing key and starts without an approval. Merging the release pull
   request is the decision to publish: hosts trust as root what this job signs.
3. The job makes the repository and adds it to the GitHub release as `kubidm-apt.tar.gz`. The suite `testing` has the
   two newest releases and the two newest stable ones. The suite `stable` has only the stable ones. The job signs a
   package only when its build attestation shows that this workflow built it from the tag of its release.
4. The "GitHub Pages" workflow checks the attestation and the signature, and adds the repository to the site. Each
   deployment does this again, because it replaces the whole site. When the site has a repository and the workflow finds
   none to publish, it fails, and the site stays as it is.

When a package did not build, correct it, or run the failed jobs of the workflow again. The later jobs follow.

The package lists have no expiry date. apt refuses a list that is older than the one a host already has, but a new host
can't tell that a signed list is old.

### Protection of the signing key

The private key is the secret `APT_SIGNING_KEY` of the environment `apt-signing`. The fingerprint is
`E3EB 114F 6588 2DE8 5E6B B223 3293 8220 CE94 1C30`, and only the project owner has the offline copy. These settings of
the repository on GitHub protect it, and all of them are needed:

- Only tags that match `v*` can use the environment, and administrators can't bypass that.
- A ruleset lets only a deploy key create, move or delete tags that match `v*`. The repository has one deploy key with
  write access, "Release tags". It never expires.
- The private part of that key, `RELEASE_TAG_KEY`, and the key that signs the tags, `GPG_PRIVATE_KEY`, are secrets of
  the environment `release-tag`, which only `master` can use. They are not secrets of the repository, because a workflow
  on any branch could read them there and create a tag.

**Accepted risk:** the project owner decided on 2026-12-25 that signing needs no manual approval and no renewal, so that
a release is fully automatic. Anyone who can change `master`, or change these settings as an administrator, can
therefore get packages signed. The container images have the same risk. If one of the settings above can't be kept, add
a required reviewer to `apt-signing` first.

The workflows that can push a tag or lead to the key name their actions by commit. `auto-tag.yml` holds a key that can
push tags, so it runs no action of a third party.

### When no release tag can be created

Nobody can create a `v*` tag by hand, not even an administrator. If the "Auto tag" workflow can't push the tag, use one
of these ways. Never add a second deploy key with write access, because the ruleset lets every such key create tags.

**The deploy key is lost, or could be known to others:** replace it. The ruleset needs no change.

1. In the settings of the repository, under "Deploy keys", delete the key "Release tags".
2. Make a new one, as one script:

   ```bash
   set -euo pipefail
   dir="$(mktemp -d)"
   ssh-keygen -q -t ed25519 -N '' -C 'Kubidm release tags' -f "$dir/tag"
   gh api -X POST repos/pando85/kubidm/keys -f title='Release tags' -f key="$(cat "$dir/tag.pub")" -F read_only=false
   gh secret set RELEASE_TAG_KEY --repo pando85/kubidm --env release-tag < "$dir/tag"
   rm "$dir/tag" "$dir/tag.pub"
   ```

3. Start the "Auto tag" workflow by hand on `master`, while the version there is still the one of the release.

**The release is urgent and the workflow doesn't work:** the project owner creates the tag.

1. In the ruleset "Release tags", add "Repository admin" to the bypass list.
2. Create the signed tag `vX.Y.Z` on the release commit of `master`, and push it. The release and the signing run as
   usual.
3. Remove "Repository admin" from the bypass list again.

### Create a key

Use a trusted computer with `gpg` and `gh`. Don't set a passphrase, because the workflow can't type it. The directory
`kubidm-apt-key` is the offline copy: put it on an encrypted medium and delete it from the computer.

```bash
mkdir -m 700 kubidm-apt-key
gpg --homedir "$PWD/kubidm-apt-key" --batch --passphrase '' \
  --quick-gen-key 'Kubidm Packages <pando855@gmail.com>' ed25519 sign never
gpg --homedir "$PWD/kubidm-apt-key" --armor --export > new-key.asc
gpg --show-keys --with-fingerprint new-key.asc
```

Store the private key only when the steps below say so. Always name the directory and the fingerprint: without them,
`gpg` exports all the private keys of your own keyring.

```bash
fingerprint=E3EB114F65882DE85E6BB22332938220CE941C30   # the one of the new key, without spaces
key="$(gpg --homedir "$PWD/kubidm-apt-key" --batch --armor --export-secret-keys "$fingerprint")"
test "$(printf '%s\n' "$key" | gpg --show-keys --with-colons | grep -c '^sec')" = 1 &&
  printf '%s\n' "$key" | gh secret set APT_SIGNING_KEY --repo pando85/kubidm --env apt-signing
```

### Change the key

Hosts get the public keys from the package `kubidm-archive-keyring`, which is made with each repository. So a host has
to upgrade once before the new key signs anything. The first key in `platform/debian/kubidm-archive-keyring.asc` is the
one that signs, and the others are only trusted.

1. Add the new public key **after** the old one in the file, and publish a release. The old key still signs it.
2. Wait until the hosts are upgraded, for example three months. Say in the release notes that the key will change.
3. Move the new key **before** the old one in the file, store the new private key as the secret, and publish a release.
4. Remove the old key from the file in a later release.

`scripts/test-apt-repository.sh` runs these steps.

A host that missed the first step gets an error from `apt update`. It has to download the file again, as on the
[install page](ppa_packages.md).

If the private key leaks, don't wait: delete the secret, publish a release that has only the new key, and announce it as
a security problem, because every host has to replace the file by hand.
