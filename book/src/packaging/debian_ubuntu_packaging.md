# Debian / Ubuntu Packaging

Kubidm does not publish packages yet, see [Debian and Ubuntu Packages](ppa_packages.md). This page is for developers who
change the packages and want to build and test them.

> [!NOTE]
>
> The submodule `platform/debian/kanidm_ppa_automation` holds the build scripts of upstream Kanidm. They can't build the
> packages of Kubidm.

## Building packages

Build on the oldest Debian or Ubuntu version that you want to install the packages on, and on the same architecture. A
package that is built on a newer version may need a newer glibc than the host has.

1. Install [Rust](https://www.rust-lang.org/tools/install), the build dependencies, and `cargo-deb` 3 or later:

   ```bash
   sudo apt-get install -y build-essential clang lld libpam0g-dev libssl-dev libsystemd-dev \
     libtss2-dev libudev-dev pkg-config
   cargo install --locked cargo-deb
   ```

2. In the root directory of the repository, build the programs. The profile sets the default paths for Debian:

   ```bash
   KUBIDM_BUILD_PROFILE=release_debian cargo build --release \
     -p nss_kubidm -p pam_kubidm -p kubidm_unix_int -p kubidm_tools
   ```

3. Write the changelog that `cargo-deb` asks for:

   ```bash
   mkdir -p target/debian
   cat > target/debian/changelog <<'EOF'
   kubidm (0.0.0-1) unstable; urgency=medium

     * Local build.

    -- Kubidm <noreply@example.com>  Thu, 01 Jan 1970 00:00:00 +0000
   EOF
   ```

4. Make the packages:

   ```bash
   for package in nss_kubidm pam_kubidm kubidm_unix_int kubidm_tools; do
     cargo deb --no-build --strip --multiarch=foreign -p "$package" -o target/debian/
   done
   ```

The packages are `libnss-kubidm`, `libpam-kubidm`, `kubidm-unixd` and `kubidm`, in `target/debian/`.

## Testing packages

`scripts/test-unix-drop-in.sh` builds the three packages for sign-in, installs them in a container over the
configuration of an upstream Kanidm host, and checks that the host keeps working. It needs Docker, or Podman with
`CONTAINER_ENGINE=podman`, and takes the image as an argument:

```bash
./scripts/test-unix-drop-in.sh debian:trixie
```

CI runs it on each pull request that changes more than documentation. It does not start systemd or a Kubidm server, so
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
- Add a new package to the steps on this page. If hosts need it for sign-in, add it to `scripts/test-unix-drop-in.sh`
  too.
