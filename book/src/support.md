# Kubidm - Support and Release Processes

# Introduction

This document describes the Kubidm project teams support and release version processes.

While we have made every effort to ensure this document is complete, in the event that something is missing or if you
have a question, please [open a discussion](https://github.com/pando85/kubidm/discussions).

The version of this document found
[on the project page](https://github.com/pando85/kubidm/blob/master/book/src/support.md) is considered authoritative and
applies to all versions.

## Releases

Kubidm has rolling releases. There is no release schedule: a release comes out when there is something worth releasing.

**Only the newest release gets fixes, including security fixes.** Older releases are not maintained, and fixes are not
backported to them. To get a fix, upgrade to the newest release. That can mean moving to a new `MAJOR.MINOR` series.

Until the first stable release, the newest release is a release candidate. There is no date for the stable release. It
waits for an upstream Kanidm release that it has to be compatible with.

### Versions

- `X.Y.Z` is a stable release. `MAJOR.MINOR` follows the upstream Kanidm series that Kubidm is
  [storage-compatible](kanidm-compatibility.md) with. `PATCH` is Kubidm's own: it counts the releases of a series, and
  can bring new features as well as fixes. A feature that has to store new kinds of data in the database comes only with
  a new `MAJOR.MINOR` series, never with a `PATCH` release.
- `X.Y.Z-rc.N` is a release candidate, for testing before a stable release.
- `X.Y.Z-dev` is the `master` branch between releases. The `devel` images are built from it.

All releases are made from `master`. There are no release branches.

### Staying Up to Date

- Watch the [releases on GitHub](https://github.com/pando85/kubidm/releases) ("Watch", "Custom", "Releases"), and read
  the [Release Notes](https://github.com/pando85/kubidm/blob/master/RELEASE_NOTES.md) before you upgrade.
- The image tag `latest` is the newest stable release. A tag such as `1.13` stays on its series: once a newer series is
  out, it gets no more fixes.
- Distributions should package the newest stable release, and move to a new series when it comes out.

## Support

### Replication

All nodes must be the same version. They may differ while you upgrade them: see
[upgrading replicated servers](server_updates.md#replicated-servers). A topology may contain up to a maximum of 2 nodes.

### Upgrade Policy

You don't have to install every release. What counts is the series, `MAJOR.MINOR`:

| From                                | To the newest release                                                         |
| ----------------------------------- | ----------------------------------------------------------------------------- |
| Any stable release, same series     | Directly                                                                      |
| Any stable release, series before   | Directly                                                                      |
| A stable release of an older series | One series at a time, with the newest release of each series in between       |
| A release candidate                 | Not promised. Read the release notes, and try it on a copy of your data first |
| Upstream Kanidm                     | See the [migration guide](migrating-from-kanidm.md)                           |

> Example: A server running 1.13.0 may upgrade directly to 1.13.7 or 1.14.3. To get to 1.15.2, it first upgrades to the
> newest 1.14 release.

The server refuses to start on a database that is more than one series behind, and changes nothing in it. Old releases
stay available for these steps in between, but they get no fixes: don't stay on one.

Downgrades are not possible. See [Server Updates](server_updates.md) for how to upgrade and how to go back.

### Tool Versions

Command line tools (`kubidm`) and sync connectors (`kubidm-ipa-sync`, `kubidm-ldap-sync`) must be matched versions with
the server that they communicate with at all times.

### Unix Clients

The server supports unix clients of its own `MAJOR.MINOR` series and of the one before. Fixes for the clients are only
in the newest release too.

> Example: A server running 1.4.0 supports unix clients running 1.4.0 and 1.3.0 of the unix client tools. Unix client
> tools of 1.2.0 and lower would not be supported.

### API stability

Kubidm has a number of APIs with different stability guarantees. APIs that are stable will only receive breaking changes
in the case of an ethics, security or potential data corruption issue.

Stable APIs are:

- LDAP protocol operations
- JSON HTTP end points which use elements from
  [`proto/src/v1`](https://github.com/pando85/kubidm/blob/master/proto/src/v1)

All other APIs and interactions are not considered stable. Changes will be minimised if possible. This includes but is
not limited to:

- unix domain socket API of `kubidm_unixd` resolver
- unix admin domain socket for `kubidmd` server
- web user interface design and operations
- entry schema
- CLI interface of any command provided by kubidm unless otherwise noted above
- JSON HTTP end points which use elements from
  [`proto/src/internal.rs`](https://github.com/pando85/kubidm/blob/master/proto/src/internal.rs)
- SCIM operations from [`proto/src/scim_v1`](https://github.com/pando85/kubidm/blob/master/proto/src/scim_v1)

#### Operator-facing control interfaces

Kubidm's operational architecture is intended to support external reconcilers. Existing internal and Unix-admin
interfaces remain subject to the stability rules above unless explicitly documented otherwise; their presence alone does
not make them a stable operator API.

When an operator-facing control protocol is declared for external use, it should provide the compatibility properties
needed by a reconciler rather than relying on release-string assumptions or human-oriented output. In particular,
operator-facing capabilities should be versioned or discoverable, mutating operations should be idempotent or carry a
stable operation identity, and progress/failure state should be machine-readable.

External automation should depend on documented semantic interfaces. It should not treat log messages, CLI text, process
state, or timing as stable proofs of database or replication correctness.

Until a particular operator-facing interface is explicitly declared stable, controllers must perform capability/version
negotiation and should retain a conservative fallback or refuse an operation when the required semantic primitive is not
available.

See the [Operational Model](operational_model.md) and
[Orchestration Boundary](developers/designs/orchestration_boundary.md) for the architectural rationale.

### Deprecation Policy

Features or APIs may be removed with one `MAJOR.MINOR` series of notice: what is deprecated in 1.14 can be removed in
1.15 at the earliest. Deprecations are announced in the
[Release Notes](https://github.com/pando85/kubidm/blob/master/RELEASE_NOTES.md).

### Python module

The Python module will typically trail changes in functionality of the core Rust code, and has been developed as we have
needed it - please feel free to add functionality or improvements, or
[ask for them in a Github issue](http://github.com/pando85/kubidm/issues/new/choose)!

All code changes will include full type-casting wherever possible.

### Project Discretion

In the event of an unforeseen or extraordinary situation, the project team may make decisions contradictory to this
document at their discretion. In these situation, the project team will make every effort to communicate the reason for
the decision and will attempt to minimise disruption to users.
