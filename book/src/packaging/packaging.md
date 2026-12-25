# Packages

This chapter describes which packages work with Kubidm and how to build your own.

To ease packaging for your distribution, the `Makefile` has targets for sets of binary outputs.

| Target                 | Description                 |
| ---------------------- | --------------------------- |
| `release/kubidm`       | Kubidm's CLI                |
| `release/kubidmd`      | The server daemon           |
| `release/kubidm-ssh`   | SSH-related utilities       |
| `release/kubidm-unixd` | UNIX tools, PAM/NSS modules |

## Community Packages

No distribution packages Kubidm yet. On Debian and Ubuntu, the packages of upstream Kanidm work with a Kubidm server,
see [Debian and Ubuntu Packages](ppa_packages.md).
