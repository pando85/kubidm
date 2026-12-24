# Policy Engine (2026)

Status: accepted. Implemented in three pull requests, each merged before the next:

1. This design, the removal of the Policy Information Point (PIP) framework, and Kubidm extension level 2.
2. Per-OAuth2-client sign-in policies.
3. Admin-managed rule-based (dynamic) groups.

Kubidm has no production users yet, so fork-only features may change incompatibly. Compatibility with upstream Kanidm
storage is not negotiable: upstream UUIDs, domain levels and serialised formats stay untouched, and every fork storage
change goes through the Kubidm extension migration marker (see
[the storage compatibility contract](../../kanidm-compatibility.md)).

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
`{"uuid": "...", "retired": "..."}`. The UUID guard accepts retired entries, and refuses to change, drop or reactivate
an entry that a previous registry retired. The UUID is never reused.

## Sign-in policies (PR 2)

A sign-in policy decides whether a person may sign in to an OAuth2 client, beyond what upstream already checks (the
account is valid, the person is in a scope map of the client). The user documentation is
[Sign-in Policies](../../integrations/oauth2/sign_in_policies.md).

### Model

A new fork class `sign_in_policy`, managed by `idm_oauth2_admins` through the ACP `idm_acp_sign_in_policy_manage`.
Policies reference clients; the upstream `oauth2_resource_server` class is not changed. The schema is in memory like the
rest of the fork schema; extension level 4 installs the ACP. UUIDs come from the registry.

| Attribute                                | Syntax                                                           | Meaning                                                            |
| ---------------------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------ |
| `name`, `description`                    | upstream                                                         |                                                                    |
| `sign_in_policy_client`                  | reference, multi                                                 | The OAuth2 clients the policy applies to. Without one it is inert. |
| `sign_in_policy_group`                   | reference, multi                                                 | Applies only to members (direct or nested) of these groups.        |
| `sign_in_policy_credential_type_minimum` | credential type (`any` < `mfa` < `passkey` < `attested_passkey`) | Required credential strength.                                      |
| `sign_in_policy_max_auth_age`            | uint32 (seconds, not 0)                                          | The maximum age of the authentication.                             |
| `sign_in_policy_source_cidr`             | string, multi                                                    | Allowed client networks (any match).                               |
| `sign_in_policy_time_window`             | string, multi                                                    | Allowed UTC times, e.g. `mon-fri 08:00-18:00` (any match).         |
| `sign_in_policy_report_only`             | bool                                                             | Evaluate and log, never enforce.                                   |

The strength order is the account policy's `CredentialType` order, and the strength of a session is the `AuthType` it
was created with: password → `any`; password + TOTP, backup code or security key → `mfa`; passkey → `passkey`; attested
passkey → `attested_passkey`. A session from an upstream identity provider (OAuth2 federation) has the account policy's
`external` strength, between `any` and `mfa`, so it only meets `any`. The upstream `credential_type_minimum` attribute
is not reused: it belongs to the account policy class and its schema is installed by the domain migrations, while the
fork class is in memory before them.

A plugin (`server/lib/src/plugins/signin_policy.rs`) validates every create and modify: CIDRs and time windows must
parse, the minimum must be one of the four levels, `max_auth_age` must not be 0, clients must be OAuth2 clients and
groups must be groups. A stored value that still fails to parse (say, from replication) makes the policy deny.

### Evaluation

- All enforced policies that apply (by client and, if set, by group) must pass: **deny wins**. There is no priority and
  no allow rule that overrides another policy's deny.
- Outcomes, from weakest to strongest, the strongest of all policies wins:
  - **allow**;
  - **re-authenticate**: the authentication is too old. The person re-authenticates, exactly as for `max_age`;
  - **sign in**: the credential is too weak. Re-authentication reuses the session's credential, so the person is sent to
    sign in again instead (a new session, with the credential they choose);
  - **deny**: the network or the time window is not allowed, or a step-up was already asked for this request and the
    requirement still fails (the flow can not loop). The JSON API answers with HTTP 403 and no reason. The web UI shows
    the person a page with a general cause and the operation ID; the failed conditions are only in the server log and
    the audit events.
- **The cause for the person** (`SignInCause`): the one that the person can do least about, over all enforced policies
  that did not pass, whatever their order: broken policy, account state, time, network, credential, age of the
  authentication. Of several credentials, the strongest. It has no values of the policies except that credential, and
  only the web UI asks for it (`kubidm_explain_oauth2_authorisation`), for the page of the person who is signed in.
- The source address is the one the server already trusts for the request (including `trust_x_forward_for`). Times use
  the server's clock, injected like everywhere else.
- **Report-only** policies are evaluated in full and logged, but never change the outcome.
- **Decision logging**: every applying policy emits one `tracing` event `sign-in policy decision` with a stable field
  set (`sign_in_policy`, `policy_uuid`, `client`, `client_uuid`, `account_uuid`, `request`, `outcome`, `report_only`,
  `reasons`, `not_checked`), and the request's decision once more (`enforced_outcome`; `security_info` on deny). A
  policy that denies a request is also a `policy.decision` audit event.

### Where it plugs in

To keep rebases against upstream cheap (see below), the policy store, evaluation and logging live in a new
self-contained module (`server/lib/src/idm/signin_policy.rs`). It wraps the upstream decision:
`IdmServerProxyReadTransaction::kubidm_check_oauth2_authorisation` calls the unchanged `check_oauth2_authorisation` and,
when that would let the request proceed (to consent, or straight to the client), evaluates the policies. The JSON
authorise API (`server/core/src/actors/v1_read.rs`) calls the wrapper. The web UI
(`server/core/src/actors/signin_policy.rs`) calls `kubidm_explain_oauth2_authorisation`, which makes the same decision
and also returns the cause. The diff in `oauth2.rs` is a read-only accessor for the "resumed after sign-in" flag of the
request.

### At the token endpoint

`IdmServerProxyWriteTransaction::check_token_request_policies` evaluates the policies again when the client exchanges
the authorisation code and when it uses a refresh token. It only reads what is already there: the account entry, the
session the person signed in with (its credential and state) and the policies. The formats of the code and of the tokens
do not change, and nothing new is stored. Existing policies are enforced there without a setting: a requirement that
ends at the first renewal would be a surprise. With no policy for the client, the only cost is the indexed search that
finds none.

- **What is checked** depends on what the request can tell:
  - scope, account state and time window: as they are now. The account state includes the session or the API token used
    to sign in: once it has expired or was revoked, the request is denied (`account_state`);
  - credential strength: that of the session, which a renewal can't change. When this server doesn't know a person's
    session yet, because it has not replicated, a code is accepted: it is at most a minute old and was issued after the
    check at sign-in. A refresh token is denied. The exception is a sign-in with an API token, which the code shows by
    having no authentication time: an API token that this server doesn't know is denied (`account_state`), because a
    deleted one leaves no trace and can't be told from one that has not replicated;
  - source network: only for public clients. The address of a confidential client is its server's, never the person's.
    The token request has no trustworthy statement of the person's address, and the address at sign-in is not stored, so
    there is nothing to check;
  - authentication age: not checked. A renewal is not a sign-in, and no token request can make the authentication
    fresher, so checking it would turn "sign in with a fresh authentication" into a hard end of every session after
    `max_auth_age`. The account policy's session expiry sets that limit.
- **Nobody can step up** in a token request, so every unmet requirement denies, with `invalid_grant`. The reason stays a
  typed value (`SignInPolicyReason`) up to the log and the audit event.
- **A denial writes nothing.** The check runs after the reuse detection of the refresh token and before the rotation
  that would move the session's `issued_at`. The token that was denied is still the current one, so using it again is
  not reuse, while a rotated token still ends the session, whatever the policy says. This works the same on every
  replica.
- **Service accounts** that exchanged their API token are not evaluated, as before. Their OAuth2 session has no parent
  session, which tells them apart.

### OIDC step-up inputs

- `max_age` and `prompt=login` are already honoured upstream, before the policies; a policy's `max_auth_age` applies on
  top of them.
- RFC 9470 `acr_values` is honoured as an input at authorise: the requested levels map to credential strengths
  (`urn:kubidm:acr:any`, `urn:kubidm:acr:mfa`, `urn:kubidm:acr:passkey`, `urn:kubidm:acr:attested_passkey`). The weakest
  known requested value is the minimum, enforced like a policy's; unknown values are ignored. Only the credential
  strength that the session already exposes is used.
- `acr` and `amr` are in the ID token only (`SignInClaims`). The code does not carry the strength of the session, so
  they are read from the stored session, on the account entry that the token endpoint has loaded anyway. No token format
  changes and nothing new is stored.
  - `acr` is the strongest `acr_values` value that the session meets, decided by the same comparison as the policies.
    Discovery lists the values in `acr_values_supported`.
  - `amr` never claims what the server can't prove. A passkey or a security key without attestation is `pop` and not
    `hwk`, and a federated sign-in has no `amr`.
  - Both are left out for a session that this server doesn't know (not replicated yet, an API token, a client
    certificate) and for service accounts.
  - A session never changes its credential. Re-authentication uses the same one, and a stronger sign-in is a new session
    with its own OAuth2 sessions. A refresh reads the same session again.
  - A custom claim map with the same name wins, for the whole client. Otherwise the token would have the claim twice,
    and an application that trusts the administrator's values would get others.

### Attestation lists

Requiring specific authenticators (the account policy's `webauthn_attestation_ca_list`) is deferred: the session only
records that it signed in with an attested passkey, not with which authenticator. Use `attested_passkey` with the
account policy's attestation list.

### Device authorisation grant

The device authorisation grant is an upstream stub behind the non-default `dev-oauth2-device-flow` feature (it refuses
every request), and upstream already has a per-client switch (`oauth2_device_flow_enable`). The design for when it
works: when at least one enforced sign-in policy applies to the client, the device flow is denied unless one of them
allows it, through a new attribute added then; with no applying policy, upstream behaviour is unchanged. The CIDR
condition applies to the address that approves the request (the person's browser), not to the device. Nothing is
implemented or stored for it yet.

### Legacy endpoints (follow-up)

LDAP bind and RADIUS can not step up. The design extends `sign_in_policy` with a `sign_in_policy_endpoint` attribute
(`oauth2` by default, or `ldap` / `radius`). Only the group, CIDR and time window conditions apply there, with a plain
allow/deny. This is a documented follow-up, not part of PR 2.

### After the upstream token rework

Upstream Kanidm is replacing UATs, API tokens and OAuth2 access tokens (ES256 JWTs) with opaque AES-256-GCM tokens and
RFC 7662 introspection, deprecating RFC 9068 JWT access tokens, and adding token exchange later. ID tokens stay JWTs. To
avoid conflicting with that work, these parts are deferred until it has landed:

- new access-token or UAT claims or fields, including `acr`, `amr` and `auth_time` on access tokens;
- any change to UAT and session structures;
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

- Extension level 5 installs the built-in group `idm_dyngroup_admins` (`UUID_IDM_DYNGROUP_ADMINS`, a member of
  `idm_high_privilege`, managed by and containing `idm_admins`) and the ACP `idm_acp_dyngroup_manage`
  (`UUID_IDM_ACP_DYNGROUP_MANAGE`). The ACP targets `dyngroup` entries that are not `system`, high privilege, recycled
  or tombstoned. It lets its receivers create and delete them with the classes `object`, `group` and `dyngroup`, and set
  `name`, `description`, `dyngroup_filter` and `entry_managed_by`.
- The protection rules (`server::access::protected::is_admin_dyngroup`) treat an entry as an administrator-managed
  dynamic group when it has the class `dyngroup`, no other protected class, and a UUID in the dynamic range
  (`>= DYNAMIC_RANGE_MINIMUM_UUID`, or none yet on create). Such an entry may be created, deleted and changed under the
  usual ACPs. Built-in dyngroups stay protected exactly as upstream. The class itself can't be added or removed, so an
  ordinary group never becomes dynamic and a dynamic group never becomes ordinary.
- Who may set the rule: only `idm_dyngroup_admins`, through the ACP above. Group administrators, delegated
  administration and group managers (`entry_managed_by`) may rename, describe or delete a dynamic group like any
  non-privileged group, but no ACP grants them `dyngroup_filter`.

### Safety rules

The `dyngroup_admin` plugin enforces these on changes made by a user or sync account. Internal operations (migrations)
are trusted, and replication does not run the hooks.

- **No privileged targets.** An administrator-managed dynamic group may not be a member, directly or through nesting, of
  any built-in group (a UUID below the dynamic range). That covers `idm_high_privilege`, every built-in ACP receiver,
  and any custom group nested into them. The check runs after `memberof` is updated, on every user change that touches a
  group, so it holds whichever order the nesting is built in. Otherwise a rule such as `(class=person)` could turn every
  person into an administrator.
- **Rule validation.** The upstream plugin checks the rule against the schema. On top of that a rule may only use an
  allow-list of attributes that hold no secrets (`class`, `name`, `spn`, `uuid`, `displayname`, `description`, `mail`,
  `memberof`, `directmemberof`, `gidnumber`, `loginshell`, `account_expire`, `account_valid_from`, `entry_managed_by`)
  or administrator-defined schema attributes. The rule is evaluated with internal rights and membership is visible to
  readers of the group, so a rule on a credential, session or secret attribute would leak it.
- **Membership comes from the rule only.** `member` can't be added to an administrator-managed dynamic group.
- **Bounded cost.** Rules are evaluated by the existing plugin on every write that can affect them. A domain may hold at
  most 100 administrator-managed dynamic groups. The documentation recommends indexed attributes.
- **Interaction with other fork features.** Delegation already refuses a dyngroup as a delegated scope group. Temporary
  (time-bounded) membership and approval workflows act on `member` and do not apply to dynamic groups.

## Migration summary

Extension levels are allocated in merge order, never reserved in advance: other fork work (for example the outbound SCIM
agent) also needs levels. Each pull request takes the next free level when it lands, and never changes a level that has
already been merged.

| Level | Change                                                             | Pull request       |
| ----- | ------------------------------------------------------------------ | ------------------ |
| 1     | Initial fork built-ins and ACPs.                                   | before this design |
| 2     | Remove PIP: disable conditioned ACPs, purge conditions and grants. | 1                  |
| 3     | Outbound SCIM provisioning (not part of this design).              | #669               |
| 4     | Sign-in policies: install `idm_acp_sign_in_policy_manage`.         | 2                  |
| 5     | Dynamic groups: install `idm_dyngroup_admins` and its ACP.         | 3                  |
| 6     | Access reviews: install `idm_access_review_admins`.                | access reviews     |
| 7     | Just-in-time access: an ACP for the maximum grant duration.        | #714               |
| 8     | Guide choice, and the issuer of a credential reset link.           | #742               |

**The next free level is 9.**

Each level is tested on a fresh database, on an upgrade from the previous level, on an upstream Kanidm 1.12 database,
and against a future level, which is refused.
