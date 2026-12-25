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

1. Add the signing key and the package list:

   ```bash
   sudo mkdir -p /etc/apt/keyrings
   sudo curl -fsSL -o /etc/apt/keyrings/kubidm.asc https://pando85.github.io/kubidm/apt/kubidm.asc
   sudo curl -fsSL -o /etc/apt/sources.list.d/kubidm.sources https://pando85.github.io/kubidm/apt/kubidm.sources
   ```

   For release candidates, use `kubidm-testing.sources` in the last address, and keep the name of the local file.

2. Check the key. The fingerprint must be `E3EB 114F 6588 2DE8 5E6B B223 3293 8220 CE94 1C30`:

   ```bash
   gpg --show-keys --with-fingerprint /etc/apt/keyrings/kubidm.asc
   ```

3. Install what you need:

   ```bash
   sudo apt update
   sudo apt install kubidm kubidm-unixd
   ```

New versions come with `sudo apt upgrade`. The repository also keeps the version before, for example for
`sudo apt install kubidm=<version>`.

## Move from the packages of upstream Kanidm

Install the packages as above. They replace those of upstream Kanidm, and keep using the configuration and the offline
cache of the host, so people can sign in right after the change. Keep a root session open until you have tested a
sign-in.

You can then purge the old packages and remove the package list of upstream Kanidm. To go back, install the packages of
upstream Kanidm again: they replace those of Kubidm.

> [!WARNING]
>
> Purge the old packages only while `kubidm-unixd` is installed and working. Without it, a purge of the old daemon
> package deletes the configuration that the host uses, and nobody can sign in with a Kubidm account.
