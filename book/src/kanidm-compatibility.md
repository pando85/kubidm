# Kanidm storage compatibility contract

Kubidm is a downstream extension of Kanidm. Importing an upstream database is a one-way conversion, not a promise of
mixed-vendor replication or downgrade. There are no deployed Kubidm databases at the time of this pre-release namespace
reset. Discard experimental Kubidm databases and backups created before this change. Never apply a blind UUID
replacement to a live database or a user reference.

Operators migrating a Kanidm deployment should follow [Migrating from Kanidm](migrating-from-kanidm.md).

## UUID ownership

All upstream UUID constants retain their exact upstream values, including retired identifiers. New fork identifiers use
project-allocated static ranges below DYNAMIC_RANGE_MINIMUM_UUID (not an upstream-reserved namespace):

| Kind                          | Prefix in final UUID segment |
| ----------------------------- | ---------------------------- |
| System objects                | 00004b55                     |
| Schema attributes and classes | ffff4b55                     |
| Access controls               | ffffff4b55                   |

The allocation registry is scripts/kubidm-uuid-registry.json. Add entries when allocating identifiers; never recycle or
change an existing value after release. When a fork identifier is retired, keep its entry and replace the value with
`{"uuid": "...", "retired": "<why and when>"}`; the guard refuses to change, drop or reactivate an entry that was
retired. An upstream collision is a release blocker, not permission to renumber upstream. The CI compares against the
actual merged upstream commit and fails on duplicate, missing, reassigned or unregistered constants. Preserve the
upstream merge parent. Do not bypass the guard by changing upstream constants, the comparator or the registry. The
historical reset registry records every retired literal; CI scans all tracked text files for retired IDs and hard-coded
fork IDs, allowing only unchanged upstream occurrences outside the canonical registry and constants file. Require the
aggregate `compatibility-required` check in branch protection.

## Persisted syntax IDs

Upstream SyntaxType discriminants are canonical. Restore UuidN through UrlN to 47 through 51. Fork-only syntax IDs use
the high half of u16 (32768 and above); TimeBoundedMember is 32768. CI checks the numeric IDs alongside UUIDs. Do not
renumber upstream persisted enums to accommodate extensions.

The serialized declarations in `dbentry.rs`, `dbvalue.rs`, `dbrepl.rs` and `keystorage.rs` must match the merged
upstream source, except explicitly registered extension variants. The fork-only time-bounded membership wire tag is
`KUBIDM_TB`. The guard compares field names, types, order and serde annotations, plus the numeric enums `IndexType`,
`CredentialType` and `UiHint`, and requires explicit review when either distribution changes the persisted contract.

The same guard compares the persisted version constants in `server/lib/src/constants/mod.rs` with the merged upstream
source: every `DOMAIN_*` and `PATCH_LEVEL_*` constant (including its `cfg` variant) and `SYSTEM_INDEX_VERSION`. It also
compares the on-disk SQLite layout in `server/lib/src/be/idl_sqlite.rs` (the `DBV_*` version keys, the `dbv_id2entry`
upgrade steps and minimum, and every table definition) and the index table names from `IndexType::as_idx_str`. Fork
extension levels (`KUBIDM_EXTENSION_*`) are not upstream constants and are versioned separately.

## Database migration

Raw restore and WAL replay must advance the backend ID allocator past all restored entries before any migration can
create new objects. The regression suite restores into an empty backend, creates an entry without reopening the backend,
and verifies that none of the restored entries were overwritten.

- Keep Kanidm domain and patch levels, DB value variants and on-disk semantics.
- Do not widen supported skip upgrades or bypass backup version checks. Restore must reject unsupported backup series
  and domain levels before deleting existing entries or changing the destination identity. Direct database startup
  rejects unsupported domain levels before schema reload.
- For older Kanidm databases, first follow official Kanidm intermediate upgrades and retain a backup at each stage.
  Restore a backup with its matching series before moving the database to a compatible Kubidm release.
- Never point both distributions at the same live database. Stop all writers, copy the database and keys, keep the
  original and test on the copy. Preserve the configured domain/origin (WebAuthn relies on them). Do not promise
  rollback by opening a converted database with upstream.
- Same-level conversion must initialise fork-only built-ins and required ACPs even if upstream does not run a domain
  migration. Do not use upstream patch levels as extension versions.
- Fork-only persistent state is versioned by the independent Kubidm extension migration marker (see below), never by the
  upstream domain or patch level.
- Do not add persistent schema or database variants solely to support CIMD.

### Kubidm extension migration marker

The system entry `UUID_KUBIDM_EXTENSION_INFO` (class `kubidm_extension_info`) stores the single-value
`kubidm_extension_level` attribute. Its UUID and its schema UUIDs (`UUID_SCHEMA_ATTR_KUBIDM_EXTENSION_LEVEL`,
`UUID_SCHEMA_CLASS_KUBIDM_EXTENSION_INFO`) are allocated in the registry. The compiled target is
`KUBIDM_EXTENSION_TGT_LEVEL` in `server/lib/src/constants/mod.rs`.

- A missing marker means level 0: an upstream database, or one converted by a Kubidm build that predates the marker.
  Level 1 installs the initial fork built-ins and ACPs and extends the upstream ACPs that the fork depends on. Level 2
  lets `idm_acp_acp_manage` also manage the fork's step-up and time restriction attributes of access control profiles
  (`acp_require_reauth`, `acp_reauth_max_age`, `acp_time_restriction_start`, `acp_time_restriction_end`). Both rewrite
  `idm_acp_acp_manage` from the current built-in definition, so a database raised from level 0 to 2 applies that rewrite
  twice, which is idempotent.
- At startup, once the domain is at `DOMAIN_TGT_LEVEL`, every extension migration above the stored level runs in order
  in the startup transaction, and the marker advances after each one. Each migration is idempotent and must preserve
  existing members and user changes. At the target level nothing runs.
- A stored level above the compiled target is refused (`MG0010DowngradeNotAllowed`) before any migration, like a future
  domain level.
- Level 8 adds data only. A person may hold `ui_guide_hidden`, and a credential reset link is stored with its issuer:
  the variant `KUBIDM_ISSUED` of `DbValueIntentTokenStateV1` wraps the unchanged upstream value. A link without an
  issuer is read and written as upstream does.
- A change of what a built-in access rule grants stores nothing new and needs no level: it is
  [repaired at start up](developers/designs/builtin_access_rule_repair.md). The upstream rule
  `idm_acp_people_credential_reset` also grants reading and removing `user_auth_token_session` in Kubidm.
- To add persistent fork state, add a new `KUBIDM_EXTENSION_LEVEL_N`, a matching migration and its tests, and raise the
  target. Never change what a released level does, and never reuse or lower a level.

## Release / sync gate

UUID and SyntaxType parity are automated on every PR, comparing against the merged upstream revision. It does not prove
binary or semantic storage compatibility. In addition, before promoting this PR or claiming compatibility, run the
following against databases generated by **unmodified upstream binaries**, not only fork fixtures:

1. Same-level upstream stable database (no development taint) -> Kubidm startup; verify every fork-only built-in in the
   registry, the extension marker level, the upstream account signup entry, and ACPs.
2. Previous supported level -> Kubidm (both copied DB and matching-series backup restored before migration); check
   domain and patch levels, UUIDs, references, user/group membership, passwords, WebAuthn, OAuth2 secrets, JWKS and
   scopes.
3. Restart twice, ensure no changes to the existing identities or grants; verify backend consistency, restore a new
   Kubidm backup and recheck.
4. Unknown newer versions, unsupported skip upgrades and incompatible backups must fail closed; verify the untouched
   source and existing target survive.
5. Keep pinned upstream release fixtures or reproducible binaries and a published tested migration path for historical
   versions. Re-run the matrix at every upstream sync and release, and retain results.

The `Kanidm storage compatibility` workflow builds the actual merged upstream revision, the pinned previous stable
release v1.12.4, and the latest 1.11.x release, which upstream v1.12.4 upgrades before Kubidm. It creates a fixture with
upstream tools, and exercises copied storage and restored backups, password authentication, UUIDs, group memberships,
OAuth client secret and JWKS, and restart and restore. A persistent virtual authenticator registers a passkey on the
source server and signs fresh challenges on each converted instance. The probe also validates the original user session
and OAuth access/refresh tokens. A mismatched backup series must be rejected and the existing destination must remain
functional. Every leg checks that future and skipped domain levels are refused, and that the converted backup keeps
every upstream entry with its UUID and name, the account signup entry, the domain target and patch levels, every fork
built-in and the extension level. A second backup taken after a restart must hold the same entries and values. Each leg
uploads its generated databases, backups and logs as the `storage-compatibility-<leg>` artifact (test credentials only).

The fixture also has the data of a site that is in use: people with passkeys, or with a password, TOTP and backup codes;
POSIX accounts and groups, SSH keys and RADIUS; service accounts with a password and API tokens; confidential, public
and legacy OAuth2 clients with scope and claim maps; nested groups and a loop of groups; account policies; application
passwords and LDAP; a synchronisation agreement; expired and deleted people; and built-in groups with other members and
settings. The probe uses each of them on the source server and again after each migration, and compares the answers. It
also changes something each time, for example it takes somebody out of a loop of groups, continues the synchronisation,
and brings a deleted person back. Custom access rules are not in the fixture, because Kanidm lets nobody create them.

The version of the Kubidm build matters. A pre-release (`-dev`, `-rc.N`) marks the database with the development taint
and repeats the domain migration at every start. A stable release repeats it only once, on a database that a pre-release
used, and never on one that comes straight from Kanidm. So a mistake that a later start repairs stays there. All legs
that start from a Kanidm release therefore migrate with a build that has the version of the stable release
(`scripts/compat-release-shape.py` removes the pre-release suffix and changes nothing else), and the test fails if the
build is not a stable one. The `merged-stable` leg does the same to both sides, which gives an untainted database at the
target level without changing its replication change state. The pre-release path is covered by the `merged` leg and by
the drop-in test, which swaps the images of Kanidm 1.12.4.

Each leg names its Kanidm version in the matrix of `kanidm-compatibility.yml`: to test another release, add a leg. When
the supported domain level advances, update the pinned previous release there, in the drop-in tests
(`scripts/test-kanidm-image-swap.sh`, `scripts/test-helm-chart-kind.sh`) and in
[Migrating from Kanidm](migrating-from-kanidm.md).

Jobs (on pull requests, pushes to master, merge queues and manual runs, without path filters):

- `uuid-parity`: static UUID, syntax, persisted declaration, version constant and SQLite layout guards, and their
  self-tests.
- `database-migration (merged)`, `database-migration (merged-stable)`, `database-migration (v1.12.4)` and
  `database-migration (v1.11-via-v1.12.4)`.
- `compatibility-required`: fails unless all of the above succeeded (a failed, cancelled or skipped leg fails it).
  Require only this check in branch protection.

### Historical upgrade path

For the 1.13 series, use the following supported sequence (each arrow is one upstream-supported series upgrade, with
offline backup before each step):

- 1.12.x → Kubidm 1.13.x.
- 1.11.x → upstream 1.12.4 → Kubidm 1.13.x.
- 1.10.x → upstream 1.11.3 → upstream 1.12.4 → Kubidm 1.13.x.
- For older versions, consult the upstream upgrade policy and retain the original images and backups. Never infer that a
  direct skip is supported.

The automated matrix exercises the 1.12.4 → Kubidm and the latest 1.11.x → upstream 1.12.4 → Kubidm paths. Earlier hops
are upstream's documented policy, not independently tested by Kubidm. Do not claim compatibility until CI passes.
