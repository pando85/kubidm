# Installing Client Tools

> [!NOTE]
>
> Running different release versions will likely present incompatibilities. Ensure you're running matching release
> versions of client and server binaries. If you have any issues, check that you are running the latest version of
> Kubidm.

> [!WARNING]
>
> Kubidm has no packages in Linux distributions, Homebrew, FreeBSD ports, crates.io or PyPI yet. Don't install a package
> named `kubidm` from there: it doesn't come from this project. Our packages for Debian and Ubuntu come from
> [our own repository](packaging/ppa_packages.md), and those for Arch Linux are [in the AUR](#arch-linux): their names
> start with `kubidm-clients` and `kubidm-unixd-clients`.

## Debian and Ubuntu

Install the package `kubidm` from [our repository](packaging/ppa_packages.md).

## Arch Linux

The command line tool is in the AUR, for x86_64 and aarch64. Install one of the two packages:

- [`kubidm-clients-bin`](https://aur.archlinux.org/packages/kubidm-clients-bin) has the binary of the release.
- [`kubidm-clients`](https://aur.archlinux.org/packages/kubidm-clients) builds it from the source of the release.

```bash
git clone https://aur.archlinux.org/kubidm-clients-bin.git
cd kubidm-clients-bin
makepkg -si
```

While there is no stable release of Kubidm, the packages have the newest release candidate. After the first stable
release they have stable releases only.

Both also install the command `kanidm`, so they replace `kanidm-clients`, and pacman asks you to remove that. If you
changed `/etc/kanidm/config`, pacman keeps it as `/etc/kanidm/config.pacsave`. Move it to `/etc/kubidm/config`. A sample
configuration is in `/usr/share/kubidm/config`.

These two packages have the command line tool only. To sign in to the host with Kubidm accounts, install
`kubidm-unixd-clients-bin` or `kubidm-unixd-clients` too, which come with the next release. They have the daemon and the
PAM and NSS modules, see [PAM and nsswitch on Arch Linux](integrations/pam_and_nsswitch.md#arch-linux).

## From a release

Every [Kubidm release](https://github.com/pando85/kubidm/releases) has the `kubidm` command line tool for Linux on
x86_64 and aarch64. It needs glibc 2.38 or later, such as in Debian 13 or Ubuntu 24.04. This example is for x86_64:

```bash
VERSION=1.13.0-rc.6
NAME="kubidm-${VERSION}-x86_64-unknown-linux-gnu"
curl -fLO "https://github.com/pando85/kubidm/releases/download/v${VERSION}/${NAME}.tar.gz"
curl -fLO "https://github.com/pando85/kubidm/releases/download/v${VERSION}/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf "${NAME}.tar.gz"
sudo install -m 755 "${NAME}/kubidm" /usr/local/bin/kubidm
```

## Unix clients

To sign in to Debian and Ubuntu hosts with Kubidm accounts, install the package `kubidm-unixd` from
[our repository](packaging/ppa_packages.md). For Arch Linux, see
[PAM and nsswitch](integrations/pam_and_nsswitch.md#arch-linux). The packages of upstream Kanidm work with a Kubidm
server too.

## Tools Container

If the release does not run on your system, you can use the cli tools from a docker container instead.

This is a "last resort" and we don't really recommend this for day to day usage.

```bash
echo '{}' > ~/.cache/kubidm_tokens
chmod 666 ~/.cache/kubidm_tokens
docker pull ghcr.io/pando85/kubidm-tools:1.13.0-rc.6
docker run --rm -i -t \
    --network host \
    --mount "type=bind,src=/etc/kubidm/config,target=/data/config:ro" \
    --mount "type=bind,src=$HOME/.config/kubidm,target=/root/.config/kubidm" \
    --mount "type=bind,src=$HOME/.cache/kubidm_tokens,target=/root/.cache/kubidm_tokens" \
    ghcr.io/pando85/kubidm-tools:1.13.0-rc.6 \
    /sbin/kubidm --help
```

If you have a ca.pem you may need to bind mount this in as required as well.

> [!TIP]
>
> You can alias the docker run command to make the tools easier to access such as:

```bash
alias kubidm="docker run ..."
```

## Cargo

If you have a Rust toolchain, you can build the tools from the source of a release. To install Rust, follow the
documentation for [rustup](https://rustup.rs/). You will likely need additional development libraries, specified in the
[Developer Guide](developers/). The tools are installed into your home directory. To update them, run the command again
with a newer tag.

```bash
cargo install --locked --git https://github.com/pando85/kubidm --tag v1.13.0-rc.6 kubidm_tools
```
