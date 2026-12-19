# Policy Engine (2026)

Status: accepted. Implemented in three pull requests, each merged before the next:

1. This design, the removal of the Policy Information Point (PIP) framework, and Kubidm extension level 2.
2. Per-OAuth2-client sign-in policies.
3. Admin-managed rule-based (dynamic) groups.

Kubidm has no production users yet, so fork-only features may change incompatibly. Compatibility with upstream Kanidm
storage is not negotiable: upstream UUIDs, domain levels and serialised formats stay untouched, and every fork storage
change goes through the Kubidm extension migration marker (see
[Kanidm storage compatibility](../../kanidm-compatibility.md)).

## Goals and non-goals

Kubidm is an identity provider. Its policy features answer two questions:

- **May this person sign in to this application, now, from here, with this credential?** That is a sign-in policy.
- **Who is in this group?** Group membership drives everything else: ACPs, OAuth2 scope maps and claims, POSIX, LDAP,
  RADIUS. Rule-based groups make membership follow attributes.

Kubidm is **not** a general purpose Policy Decision Point (PDP) for applications. Application-level authorisation ("may
alice approve invoice 42?") belongs to dedicated engines such as OpenFGA, OPA or Cedar. Kubidm is their identity source:
through OIDC token claims (`sub`, `groups` and custom claims), and in the future through a change-event sync that pushes
identity and membership changes to them. Kubidm does not fetch external attributes to make its own decisions (the PIP is
removed below), and it does not answer for applications' resources.

## What is removed: the Policy Information Point

The PIP let an ACP depend on attributes fetched at request time from external HTTP or LDAP sources, with the condition
`acp_receiver_pip_condition: pip:<source>:<attribute>=<value>` and the server configuration section `pip_config`.

It is removed because:

- it made every access decision depend on the availability and latency of external systems, in the hot path of every
  search and modify, with caches, prefetch time budgets, fail-closed rules and health tracking to contain that;
- it put secrets for third-party systems (bearer tokens, bind passwords) in the server configuration;
- the same outcome is better modelled by syncing the attribute into Kubidm (the sync framework, SCIM) and using a group,
  which every consumer of Kubidm understands, rather than a condition only ACPs understand;
- it was fork-only state on the most security sensitive part of the server, which increases the cost of every upstream
  sync.

Removed: the `idm::pip` module (sources, cache, prefetch, health), the PIP fields of `Identity` and of the ACP
evaluation, `pip_config` (and the `ldap3_client` dependency of the server library), the PIP tests, and the book page.

`/v1/authorize` is **kept as it is**. It answers, for the authenticated caller only, whether the caller may `search`,
`modify` or `delete` a directory entry, from the ACPs alone. Its decisions no longer include PIP conditions, and its
request and response shapes do not change. It is not extended to other subjects or to application resources: see the
goals above. An earlier proposal to reshape it to the OpenID AuthZEN Authorization API was dropped for the same reason:
an AuthZEN endpoint invites applications to use Kubidm as their PDP.

### Behaviour of leftover PIP state

- A server configuration that still has a `[pip_config]` section fails to start: the configuration rejects unknown
  fields, and silently ignoring a security setting is worse than failing.
- The schema keeps the definition of `acp_receiver_pip_condition` (its UUID is retired, see below) so that the migration
  can find and remove its values, but no class allows it any more, so no entry can gain it.
- An ACP that still has the attribute is refused when it is loaded (`InvalidAcpState`), so a replicated or restored
  entry can not silently widen.
- Extension level 2 cleans up existing databases (next section).

### Extension level 2

`KUBIDM_EXTENSION_LEVEL_2` (`server/lib/src/server/migrations.rs`, `kubidm_migrate_extension_level_2`):

1. Every ACP with an `acp_receiver_pip_condition` is **disabled** (`acp_enable: false`) and its condition is purged. The
   names of the disabled profiles are logged with a warning. Removing only the condition would silently widen the
   profile to every receiver; disabling it keeps the access the PIP denied denied, and an administrator decides what to
   replace it with (usually a group synced from the external source) before re-enabling it.
2. The attribute is removed from the `acp_search_attr`, `acp_modify_presentattr`, `acp_modify_removedattr` and
   `acp_create_attr` grants of every ACP, including the fork's extension of the upstream `idm_acp_acp_manage`.

The migration is idempotent, and a no-op on a fresh database and on a database imported from upstream Kanidm. Extension
level 1 no longer adds the PIP grants to `idm_acp_acp_manage`; level 1 was never part of a Kubidm release, and the end
state after level 2 is the same whether a database passed through the old or the new level 1.

Tests (`qs_test_kubidm_*` in `server/lib/src/server/migrations.rs`): fresh database, upgrade from level 1 with
conditioned, plain and granting ACPs, upstream Kanidm 1.12 database, future level refused, and the refusal of a
conditioned ACP.

### Retired identifiers

`UUID_SCHEMA_ATTR_ACP_RECEIVER_PIP_CONDITION` stays in `scripts/kubidm-uuid-registry.json` as
`{"uuid": "...", "retired": "..."}`. The UUID guard (`scripts/check-kanidm-uuids.py`) accepts retired entries, and
refuses to change, drop or reactivate an entry that a previous registry retired. The UUID is never reused.

## Sign-in policies (PR 2)

A sign-in policy decides whether a person may sign in to an OAuth2 client, beyond what upstream already checks (the
account is valid, the person is in a scope map of the client).

### Model

A new fork class `sign_in_policy`. Its UUIDs are allocated in the registry, and it is installed by the next free
extension level when PR 2 lands. Policies reference clients; the upstream `oauth2_resource_server` class is not changed.

| Attribute                          | Syntax                                                    | Meaning                                                        |
| ---------------------------------- | --------------------------------------------------------- | -------------------------------------------------------------- |
| `name`, `description`              | upstream                                                  |                                                                |
| `sign_in_policy_client`            | reference, multi, required                                | The OAuth2 clients the policy applies to.                      |
| `sign_in_policy_group`             | reference, multi                                          | Applies only to members of these groups. Empty means everyone. |
| `credential_type_minimum`          | upstream (`any` < `mfa` < `passkey` < `attested_passkey`) | Required credential strength.                                  |
| `webauthn_attestation_ca_list`     | upstream                                                  | Allowed authenticators for `attested_passkey`.                 |
| `sign_in_policy_max_auth_age`      | uint32 (seconds)                                          | The maximum age of the authentication.                         |
| `sign_in_policy_source_cidr`       | string, multi                                             | Allowed client networks (any match).                           |
| `sign_in_policy_time_window`       | string, multi                                             | Allowed times, e.g. `mon-fri 08:00-18:00 +01:00` (any match).  |
| `sign_in_policy_allow_device_flow` | bool                                                      | Allows the device authorisation grant.                         |
| `sign_in_policy_report_only`       | bool                                                      | Evaluate and log, never enforce.                               |

The strength model reuses account policy (`server/lib/src/idm/accountpolicy.rs`): the same `CredentialType` order and
the same attestation lists, and the strength of a session is the `AuthType` it was created with. A policy can only make
sign-in stricter than the account policy of the person.

### Evaluation

- All enforced policies that apply (by client and, if set, by group) must pass: **deny wins**. There is no priority and
  no allow rule that overrides another policy's deny.
- The strictest requirement wins: the highest `credential_type_minimum`, the smallest `max_auth_age`, the intersection
  of attestation lists.
- Outcomes:
  - **allow**;
  - **step-up**: the credential is too weak or the authentication too old. The person is sent through authentication
    again, exactly as for `prompt=login` / `max_age`. If the fresh authentication is still too weak, the result is deny,
    so the flow can not loop;
  - **deny**: the network, the time window or the grant is not allowed, or step-up failed. The client receives
    `access_denied` with an `error_description` that names the failed condition (not the policy), and the person sees
    the same on the consent page.
- The source address is the one the server already trusts for the request (including `trust_x_forward_for`). Times use
  the server's clock, injected like everywhere else.
- **Report-only** policies are evaluated in full and logged, but never change the outcome.
- **Decision logging**: every evaluation with at least one applying policy emits one structured event with a stable
  field set: `client`, `account`, `policies` (each with name, result and report-only flag), `outcome`, `reasons`. If the
  structured audit event API has landed when PR 2 is implemented, the event goes through it; otherwise it is a `tracing`
  event with these fields and a TODO pointing to the audit module.

### Where it plugs in

To keep rebases against upstream cheap (see below), the policy store, evaluation and logging live in a new
self-contained module (`server/lib/src/idm/signin_policy.rs`). It is wired in with a single call at the
authorise/consent decision point in `server/lib/src/idm/oauth2.rs` (`check_oauth2_authorisation`), and a single call at
the user-approval step of the fork's device flow. The fork diff in `oauth2.rs` stays a few lines.

### OIDC step-up inputs

- `max_age` and `prompt=login` are already honoured upstream. A policy's `max_auth_age` is combined with them (the
  smallest wins).
- RFC 9470 `acr_values` is honoured as an input at authorise: the requested levels map to credential strengths
  (`urn:kubidm:acr:any`, `urn:kubidm:acr:mfa`, `urn:kubidm:acr:passkey`, `urn:kubidm:acr:attested_passkey`) and add to
  the policy's requirement. Only the authentication time and credential strength that the session already exposes are
  used.
- `acr` (and `amr`) in the ID token is emitted only if that is a small change to ID-token construction; otherwise it is
  deferred.

### Device authorisation grant

The device flow is behind the non-default `dev-oauth2-device-flow` feature. When at least one enforced sign-in policy
applies to the client and the person, the device flow is denied unless one of them sets
`sign_in_policy_allow_device_flow`. With no applying policy, upstream behaviour is unchanged, so an upstream database
behaves the same in Kubidm. The CIDR condition applies to the address that approves the request (the person's browser),
not to the device.

### Legacy endpoints (follow-up)

LDAP bind and RADIUS can not step up. The design extends `sign_in_policy` with a `sign_in_policy_endpoint` attribute
(`oauth2` by default, or `ldap` / `radius`). Only the group, CIDR and time window conditions apply there, with a plain
allow/deny. This is a documented follow-up, not part of PR 2.

### After the upstream token rework

Upstream Kanidm is replacing UATs, API tokens and OAuth2 access tokens (ES256 JWTs) with opaque AES-256-GCM tokens and
RFC 7662 introspection, deprecating RFC 9068 JWT access tokens, and adding token exchange later. ID tokens stay JWTs. To
avoid conflicting with that work, these parts are deferred until it has landed:

- re-evaluation of sign-in policies at refresh-token use and at the token endpoint (so a policy change or a network
  change takes effect before the refresh token expires);
- new access-token or UAT claims or fields, including `acr`, `amr` and `auth_time` on access tokens;
- any change to the token endpoint, refresh handling, or UAT and session structures;
- DPoP and other sender-constrained tokens.

Token signing, key objects, the JWS/JWE code and SSH key handling are not touched.

## Rule-based groups (PR 3)

### What upstream has

Upstream Kanidm already has rule-based groups: the class `dyngroup` with `dyngroup_filter`. The `dyngroup` plugin keeps
the plugin-maintained `dynmember` attribute in sync with the filter, and `memberof` treats `dynmember` as membership, so
a dynamic group works everywhere a group does (ACP receivers, OAuth2 scope maps and claim maps, account policy,
`memberof` in LDAP and in tokens). Upstream uses it for built-ins such as `idm_all_persons` and `idm_all_accounts`.

Upstream (1.12, and master at 1.13.0-dev) protects the class: `dyngroup` is in the protected entry classes, so no
administrator can create, delete, add or remove it, and only the account policy attributes of an existing dyngroup may
be changed.

### The fork change

Kubidm keeps the upstream class, attributes, UUIDs and serialised format unchanged, and relaxes only the protection and
ACP rules:

- A new built-in group `idm_dyngroup_admins` (fork UUID from the registry, high privilege) and an ACP that lets it
  create and delete groups with class `dyngroup`, and set `name`, `description`, `dyngroup_filter` and the usual group
  attributes. `dynmember` stays plugin-maintained, and `member` is refused on a dyngroup.
- The protection rules allow `dyngroup` on create, delete and class changes only for entries in the dynamic UUID range
  (`>= DYNAMIC_RANGE_MINIMUM_UUID`). Built-in dyngroups stay protected exactly as upstream.
- Who may set the rule: only `idm_dyngroup_admins`, through the ACP above. Delegated administration and group managers
  (`entry_managed_by`) do not get `dyngroup_filter`.

### Safety rules

- **No privileged targets.** A dynamic group may not be a member, directly or through nesting, of a built-in group, of
  any group in `idm_high_privilege`, or of a group that is a receiver of a built-in ACP. This is checked when a dyngroup
  is added to a group's `member` and when a group with dyngroup members becomes privileged. Otherwise a filter such as
  `(class=person)` would turn every person into an administrator.
- **Filter validation.** The filter must be valid against the schema, and may not reference credential, session or
  secret attributes (anything not readable by `idm_all_persons` through the built-in ACPs: password, passkeys, TOTP,
  sessions, OAuth2 secrets, API tokens). Membership is visible to readers of the group, so a filter on a hidden
  attribute would leak that attribute through membership.
- **Bounded cost.** Filters are evaluated by the existing plugin on every write that can affect them. The number of
  administrator-created dyngroups is limited (default 100). Indexed attributes are recommended in the documentation.
- **Interaction with other fork features.** Delegation already refuses a dyngroup as a delegated scope group. Temporary
  (time-bounded) membership and approval workflows act on `member` and do not apply to dynamic groups.

The next free extension level when PR 3 lands installs the admin group and ACP.

## Migration summary

Extension levels are allocated in merge order, never reserved in advance: other fork work (for example the outbound SCIM
agent) also needs levels. Each pull request takes the next free level when it lands, and never changes a level that has
already been merged.

| Level | Change                                                             | Pull request       |
| ----- | ------------------------------------------------------------------ | ------------------ |
| 1     | Initial fork built-ins and ACPs.                                   | before this design |
| 2     | Remove PIP: disable conditioned ACPs, purge conditions and grants. | 1                  |

**The next free level is 3.** Sign-in policies (PR 2) and dynamic groups (PR 3) take the next free level when they
merge.

Each level is tested on a fresh database, on an upgrade from the previous level, on an upstream Kanidm 1.12 database,
and against a future level, which is refused.
