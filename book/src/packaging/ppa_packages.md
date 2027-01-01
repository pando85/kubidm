# Debian and Ubuntu Packages

Kubidm has packages for Debian 12 and 13, Ubuntu 24.04 and 26.04, and the latest Ubuntu release, on amd64 and arm64:

| Package        | What it is                                                                                            |
| -------------- | ----------------------------------------------------------------------------------------------------- |
| `kubidm`       | The [command line tool](../client_tools.md)                                                           |
| `kubidm-unixd` | Sign-in to the host with Kubidm accounts, see [PAM and nsswitch](../integrations/pam_and_nsswitch.md) |

`kubidm-unixd` also installs `libpam-kubidm` and `libnss-kubidm`. There is no package for the server, because it runs
from [container images](../installing_the_server.md).

> [!WARNING]
>
> Earlier versions of this page told you to install a signing key and a package list from a `kubidm.github.io` address.
> That address does not belong to this project. If you followed those steps, remove the files:
>
> ```bash
> sudo rm -f /etc/apt/trusted.gpg.d/kubidm_ppa.asc /etc/apt/sources.list.d/kubidm_ppa.list
> ```

## Install

> [!NOTE]
>
> There is no stable release yet, so these steps give you the release candidates. From 1.13.0 on, use `kubidm.sources`
> instead of `kubidm-testing.sources` for stable releases only. Until then, it has no packages for you.

1. Add the signing key and the package list:

   ```bash
   sudo curl -fsSL -o /usr/share/keyrings/kubidm-archive-keyring.asc \
     https://pando85.github.io/kubidm/apt/kubidm-archive-keyring.asc
   sudo curl -fsSL -o /etc/apt/sources.list.d/kubidm.sources \
     https://pando85.github.io/kubidm/apt/kubidm-testing.sources
   ```

2. Check the key. The fingerprint must be `E3EB 114F 6588 2DE8 5E6B B223 3293 8220 CE94 1C30`, the one of
   [the key in the source repository](https://github.com/pando85/kubidm/blob/master/platform/debian/kubidm-archive-keyring.asc):

   ```bash
   gpg --show-keys --with-fingerprint /usr/share/keyrings/kubidm-archive-keyring.asc
   ```

3. Install what you need. `kubidm-archive-keyring` keeps the key up to date:

   ```bash
   sudo apt update
   sudo apt install kubidm-archive-keyring kubidm kubidm-unixd
   ```

New versions come with `sudo apt upgrade`. To change to stable releases later, download `kubidm.sources` to the same
local file. The host then keeps its release candidate until there is a newer stable release.

The repository also keeps the version before. `apt list -a kubidm` shows the versions. To go back, name the version for
each package:

```bash
VERSION=1.13.0~rc.5-1
sudo apt install --allow-downgrades kubidm-unixd=$VERSION libpam-kubidm=$VERSION libnss-kubidm=$VERSION
```

## Move from the packages of upstream Kanidm

Install the packages as above. They replace those of upstream Kanidm, and keep using the configuration and the offline
cache of the host, so people can sign in right after the change. Keep a root session open until you have tested a
sign-in.

You can then purge the old packages and remove the package list of upstream Kanidm.

> [!WARNING]
>
> Purge the old packages only while `kubidm-unixd` is installed and working. Without it, a purge of the old daemon
> package deletes the configuration that the host uses, and nobody can sign in with a Kubidm account.

## Go back to the packages of upstream Kanidm

They replace ours, and keep using the configuration of the host. Keep a root session open until you have tested a
sign-in.

1. Add the package list of upstream Kanidm again, if you removed it.
2. Install all four packages. All four are named because apt of Debian 12 and Ubuntu 24.04 does not replace our PAM and
   NSS packages otherwise. If apt asks about a configuration file, keep yours, which is the default.

   ```bash
   sudo apt-get update
   sudo apt-get install kanidm kanidm-unixd libpam-kanidm libnss-kanidm
   ```

3. You can then remove our key and package list:

   ```bash
   sudo apt-get purge kubidm-archive-keyring
   sudo rm /etc/apt/sources.list.d/kubidm.sources
   ```
