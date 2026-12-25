# Security Policy

Thanks for helping keep Kubidm and its users safe. We follow
[coordinated disclosure](https://en.wikipedia.org/wiki/Coordinated_vulnerability_disclosure) and aim to resolve reported
issues within 60 days.

## Reporting a Vulnerability

Report vulnerabilities privately through
[GitHub private vulnerability reporting](https://github.com/pando85/kubidm/security/advisories/new). This is the only
supported channel. Please do not open public issues, pull requests or discussions for security problems.

Please include:

- the affected version(s) or commit, and how Kubidm is deployed (container image, binary, Helm chart);
- the component involved (server, CLI, web UI, OAuth2/OIDC, LDAP, RADIUS, Unix integration, ...);
- steps to reproduce, a proof of concept if you have one, and the impact you expect.

If you are not sure whether something is a security bug, report it privately anyway. We can re-triage it as a regular
issue if it turns out to have no security impact.

We expect every report to have been verified by a human before it is submitted. We do not offer bounties, but we are
happy to credit reporters in the advisory if they wish.

## Supported Versions

Only the newest release gets security fixes. There are no backports: a fix comes in a new release, and to get it you
upgrade. If a newer `MAJOR.MINOR` series is out, the fix is only there.

| Version                                                                       | Supported                        |
| ----------------------------------------------------------------------------- | -------------------------------- |
| The newest stable release, or the newest release candidate until there is one | :white_check_mark:               |
| `devel` images / `master` branch                                              | Best effort, fixed on the branch |
| Everything older                                                              | :x: please upgrade               |

The [support page](book/src/support.md#releases) has the release policy, and says
[which versions can upgrade directly](book/src/support.md#upgrade-policy).

## Upstream Kanidm

Kubidm is a fork of [Kanidm](https://github.com/kanidm/kanidm) and shares much of its code. You are welcome to report
issues in shared code to both projects. Please mention it in your Kubidm report if you already did so.

## Verifying Releases

Release container images (`ghcr.io/pando85/kubidmd`, `kubidm`, `kubidm-tools` and `radius`) are signed with
[cosign](https://github.com/sigstore/cosign) keyless signing and carry SBOM and build provenance attestations. Release
binaries have GitHub build provenance attestations. See the release notes for the verification commands.
