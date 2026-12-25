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
2. Its job "Sign the apt repository" makes the repository and adds it to the GitHub release as `kubidm-apt.tar.gz`. The
   suite `testing` has the two newest releases and the two newest stable ones. The suite `stable` has only the stable
   ones. The job signs a package only when its build attestation shows that this workflow built it from the tag of its
   release.
3. The "GitHub Pages" workflow checks the attestation and the signature, and adds the repository to the site. Each
   deployment does this again, because it replaces the whole site.

### The signing key

The private key is the secret `APT_SIGNING_KEY` of the environment `apt-signing`, and only tags that match `v*` can use
this environment. Nobody else needs the key, and only the project owner has the offline copy.

The key was created on 2026-12-25. Its fingerprint is `E3EB 114F 6588 2DE8 5E6B B223 3293 8220 CE94 1C30`.

To create a new one, use a trusted computer with `gpg` and `gh`. Don't set a passphrase, because the workflow can't type
it. The directory `kubidm-apt-key` is the offline copy: put it on an encrypted medium and delete it from the computer.

```bash
mkdir -m 700 kubidm-apt-key
export GNUPGHOME="$PWD/kubidm-apt-key"
gpg --batch --passphrase '' --quick-gen-key 'Kubidm Packages <pando855@gmail.com>' ed25519 sign never
gpg --armor --export > kubidm-archive-keyring.asc

repo=repos/pando85/kubidm/environments/apt-signing
gh api -X PUT "$repo" -F 'deployment_branch_policy[protected_branches]=false' \
  -F 'deployment_branch_policy[custom_branch_policies]=true'
gh api -X POST "$repo/deployment-branch-policies" -f name='v*' -f type=tag
gpg --armor --export-secret-keys | gh secret set APT_SIGNING_KEY --repo pando85/kubidm --env apt-signing
```

Then add `kubidm-archive-keyring.asc` to `platform/debian/` with a pull request. It is public.

If the private key leaks, delete the secret, create a new key and publish a release with it. Hosts trust the old key
until somebody replaces `/etc/apt/keyrings/kubidm.asc` on them, so announce it as a security problem.
