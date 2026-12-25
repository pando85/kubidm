# Debian and Ubuntu Packages

Kubidm does not publish Debian or Ubuntu packages yet.

> [!WARNING]
>
> Earlier versions of this page told you to install a signing key and a package list from a `kubidm.github.io` address.
> That address does not belong to this project. If you followed those steps, remove the files:
>
> ```bash
> sudo rm -f /etc/apt/trusted.gpg.d/kubidm_ppa.asc /etc/apt/sources.list.d/kubidm_ppa.list
> ```

To connect a Debian or Ubuntu host to a Kubidm server, use the packages of upstream Kanidm:

1. Install them as [their repository](https://github.com/kanidm/kanidm_ppa) describes. They are for current Debian and
   Ubuntu versions, on amd64 and arm64.
2. Configure them for your Kubidm server as in [PAM and nsswitch](../integrations/pam_and_nsswitch.md), but with the
   file, service and command names of upstream Kanidm. [Unix clients](../migrating-from-kanidm.md#unix-clients) lists
   these names.

The command line tool of upstream Kanidm works too, but warns that the version of the server is different and has no
commands for what only Kubidm has. See [Installing Client Tools](../installing_client_tools.md) for Kubidm's own.
