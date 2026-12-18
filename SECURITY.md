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

Kubidm versions are `MAJOR.MINOR.PATCH`. `MAJOR.MINOR` follows the upstream Kanidm release series that Kubidm is
storage-compatible with, and `PATCH` is Kubidm's own release counter. Security fixes are released as a new `PATCH` of
the current series.

| Version                             | Supported                        |
| ----------------------------------- | -------------------------------- |
| 1.13.x (latest patch release)       | :white_check_mark:               |
| `devel` images / `master` branch    | Best effort, fixed on the branch |
| < 1.13 and pre-releases (alpha, rc) | :x: please upgrade               |

Only the latest patch release of the supported series receives fixes. When Kubidm moves to a new upstream series, the
previous series stops being supported.

## Upstream Kanidm

Kubidm is a fork of [Kanidm](https://github.com/kanidm/kanidm) and shares much of its code. If a vulnerability also
affects upstream Kanidm, we coordinate with the Kanidm project and report it upstream through their
[security policy](https://github.com/kanidm/kanidm/security/policy), and we follow their disclosure timeline. You are
welcome to report issues in shared code to both projects. Please mention it in your Kubidm report if you already did so.

## Verifying Releases

Release container images (`ghcr.io/pando85/kubidmd`, `kubidm`, `kubidm-tools` and `radius`) are signed with
[cosign](https://github.com/sigstore/cosign) keyless signing and carry SBOM and build provenance attestations. Release
binaries have GitHub build provenance attestations. See the release notes for the verification commands.
