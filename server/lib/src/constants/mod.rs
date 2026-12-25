// Re-export as needed

pub mod entries;
pub mod uuids;
pub mod values;

pub use self::{entries::*, uuids::*, values::*};

use std::time::Duration;

// This value no longer requires incrementing during releases. It only
// serves as a "once off" marker so that we know when the initial db
// index is performed on first-run.
//
// It's also useful if we need to force a reindex due to a bug though :)
pub const SYSTEM_INDEX_VERSION: i64 = 32;

/*
 * domain functional levels
 *
 * The idea here is to allow topology wide upgrades to be performed. We have to
 * assume that across multiple kubidm instances there may be cases where we have version
 * N and version N minus 1 as upgrades are rolled out.
 *
 * Imagine we set up a new cluster. Machine A and B both have level 1 support.
 * We upgrade machine A. It has support up to level 2, but machine B does not.
 * So the overall functional level is level 1. Then we upgrade B, which supports
 * up to level 2. We still don't do the upgrade! The topology is still level 1
 * unless an admin at this point *intervenes* and forces the update. OR what
 * happens we we update machine A again and it now supports up to level 3, with
 * a target level of 2. So we update machine A now to level 2, and that can
 * still replicate to machine B since it also supports level 2.
 *
 * effectively it means that "some features" may be a "release behind" for users
 * who don't muck with the levels, but it means that we can do mixed version
 * upgrades.
 */
pub type DomainVersion = u32;

/// Domain level 0 - this indicates that this instance
/// is a new install and has never had a domain level
/// previously.
pub const DOMAIN_LEVEL_0: DomainVersion = 0;

/// The domain's patch level - this is used for emergency migrations
/// within a release cycle, and should not be changed otherwise.
pub const PATCH_LEVEL_2: u32 = 2;

/// The domain's patch level - this is used for emergency migrations
/// within a release cycle, and should not be changed otherwise.
pub const PATCH_LEVEL_3: u32 = 3;

/// Domain Level introduced with 1.6.0.
/// Deprecated as of 1.8.0
pub const DOMAIN_LEVEL_10: DomainVersion = 10;

/// Domain Level introduced with 1.7.0.
/// Deprecated as of 1.9.0
pub const DOMAIN_LEVEL_11: DomainVersion = 11;

/// Domain Level introduced with 1.8.0.
/// Deprecated as of 1.10.0
pub const DOMAIN_LEVEL_12: DomainVersion = 12;

/// Domain Level introduced with 1.9.0.
/// Deprecated as of 1.11.0
pub const DOMAIN_LEVEL_13: DomainVersion = 13;

/// Domain Level introduced with 1.10.0.
/// Deprecated as of 1.12.0
pub const DOMAIN_LEVEL_14: DomainVersion = 14;

/// Domain Level introduced with 1.11.0.
/// Deprecated as of 1.13.0
pub const DOMAIN_LEVEL_1_11: DomainVersion = 15;

/// Domain Level introduced with 1.12.0.
/// Deprecated as of 1.14.0
pub const DOMAIN_LEVEL_1_12: DomainVersion = 16;

/// Domain Level introduced with 1.13.0.
/// Deprecated as of 1.15.0
pub const DOMAIN_LEVEL_1_13: DomainVersion = 17;

/// Domain Level introduced with 1.14.0.
/// Deprecated as of 1.16.0
pub const DOMAIN_LEVEL_1_14: DomainVersion = 18;

// The target supported domain functional level. During development this is
// the NEXT level that users will upgrade too. In other words if we are
// developing 1.6.0-dev, then we need to set TGT_LEVEL to 10 which is
// the corresponding level.
pub const DOMAIN_TGT_LEVEL: DomainVersion = DOMAIN_LEVEL_1_13;
// The current patch level if any out of band fixes are required.
pub const DOMAIN_TGT_PATCH_LEVEL: u32 = PATCH_LEVEL_3;

// The maximum supported domain functional level. This generally
// represents a *future* version of the server which doesn't exist
// yet.
pub const DOMAIN_MAX_LEVEL: DomainVersion = DOMAIN_LEVEL_1_14;

// This is the LOWEST level of database we can recreate. This is important for testing,
// but we don't actually expect it to be used.
pub const DOMAIN_MIN_CREATION_LEVEL: DomainVersion = DOMAIN_LEVEL_12;

// The previous releases domain functional level
pub const DOMAIN_PREVIOUS_TGT_LEVEL: DomainVersion = DOMAIN_TGT_LEVEL - 1;
// The target domain functional level for the SUBSEQUENT release/dev cycle.
pub const DOMAIN_TGT_NEXT_LEVEL: DomainVersion = DOMAIN_TGT_LEVEL + 1;

// What domain level is the "one before" we could do a valid upgrade. We need to be able
// to create this database, then attempt (and fail) to upgrade from it during tests. So
// that technically means we have to keep one-extra migration level.
pub const DOMAIN_MIGRATION_FROM_INVALID: DomainVersion = DOMAIN_MIN_CREATION_LEVEL;

// What is the MINIMUM domain level we *could* allow migration from? This has to be
// one greater than our minimum so we can test this, and in releases it's one version prior.
#[cfg(test)]
pub const DOMAIN_MIGRATION_FROM_MIN: DomainVersion = DOMAIN_MIN_CREATION_LEVEL + 1;
#[cfg(not(test))]
pub const DOMAIN_MIGRATION_FROM_MIN: DomainVersion = DOMAIN_PREVIOUS_TGT_LEVEL;

// The minimum level that we can re-migrate from. Remember, this
// means we should be able to move from min level to the next level. It doesn't mean
// we have to be able to *create* this level. Generally this means it's "off by one"
// to migration-from-min.
#[cfg(test)]
pub const DOMAIN_MIN_REMIGRATION_LEVEL: DomainVersion = DOMAIN_MIN_CREATION_LEVEL;
#[cfg(not(test))]
pub const DOMAIN_MIN_REMIGRATION_LEVEL: DomainVersion = DOMAIN_PREVIOUS_TGT_LEVEL - 1;

/*
 * Kubidm extension levels
 *
 * The fork's persistent additions (built-in entries, built-in access controls and
 * changes to upstream built-ins) are versioned independently of the upstream domain
 * and patch levels, which must keep their upstream values. The level applied to a
 * database is stored in the `kubidm_extension_level` attribute of the
 * `UUID_KUBIDM_EXTENSION_INFO` entry. A database without that entry (fresh, converted
 * from upstream, or converted before the marker existed) is at level 0. Every level
 * above the stored one runs in order at start up, after the domain migrations. A
 * stored level above `KUBIDM_EXTENSION_TGT_LEVEL` is refused like a domain downgrade.
 *
 * Never change what a released level does: add a new level instead, and make every
 * level idempotent, since a database may have run any part of it through a domain
 * migration already.
 *
 * Release rule: any new fork attribute, class or stored value variant needs a level, and a
 * patch release of a stable MAJOR.MINOR series never raises the level or adds stored data
 * an earlier patch release can't read. See "Release Workflow" in AGENTS.md for why; the
 * guard is `server::extension_level_guard`.
 */
pub type KubidmExtensionLevel = u32;

/// No extension migration has run on this database.
pub const KUBIDM_EXTENSION_LEVEL_0: KubidmExtensionLevel = 0;

/// The initial fork built-ins: delegated roles, `idm_approval_admins` (and its
/// `idm_high_privilege` membership), the fork access control profiles, and the fork's
/// extension of `idm_acp_acp_manage`.
pub const KUBIDM_EXTENSION_LEVEL_1: KubidmExtensionLevel = 1;

/// The policy engine rework: retire the Policy Information Point framework. Disables and
/// clears every profile with an `acp_receiver_pip_condition`, and drops the attribute's
/// grants from every profile, including the fork's extension of `idm_acp_acp_manage`.
/// `idm_acp_acp_manage` also manages the step-up and time restriction attributes of
/// access control profiles: `acp_require_reauth`, `acp_reauth_max_age`,
/// `acp_time_restriction_start` and `acp_time_restriction_end`.
pub const KUBIDM_EXTENSION_LEVEL_2: KubidmExtensionLevel = 2;

/// Outbound SCIM provisioning: the `idm_scim_provisioning_admins` group (and its
/// `idm_high_privilege` membership) and `idm_acp_scim_provisioning_target_manage`.
pub const KUBIDM_EXTENSION_LEVEL_3: KubidmExtensionLevel = 3;

/// Per-OAuth2-client sign-in policies (`idm::signin_policy`): installs the access control
/// profile that lets `idm_oauth2_admins` manage them. Their schema is in memory.
pub const KUBIDM_EXTENSION_LEVEL_4: KubidmExtensionLevel = 4;

/// Administrator-managed rule-based (dynamic) groups: installs `idm_dyngroup_admins` (a
/// member of `idm_high_privilege`) and the access control profile that lets it manage them.
pub const KUBIDM_EXTENSION_LEVEL_5: KubidmExtensionLevel = 5;

/// Access reviews (`server::access_review`): installs `idm_access_review_admins`, a member of
/// `idm_high_privilege`. Their schema is in memory.
pub const KUBIDM_EXTENSION_LEVEL_6: KubidmExtensionLevel = 6;

/// Just-in-time privileged access (`server::approval::jit`): installs the access control
/// profile that lets the entry managers of a high privilege group set its maximum grant
/// duration. The schema is in memory.
pub const KUBIDM_EXTENSION_LEVEL_7: KubidmExtensionLevel = 7;

/// The choice of a person not to see the guide of the web interface (`server::ui_guide`): the
/// class `person` may hold `ui_guide_hidden`. And who made a credential reset link
/// (`idm::credupdate_issuer`), stored with the link. The schema is in memory, no built-in entry
/// changes, and links without this are read as before, so there is nothing to install. The level
/// keeps a build that doesn't know these from opening a database that may hold them.
pub const KUBIDM_EXTENSION_LEVEL_8: KubidmExtensionLevel = 8;

/// The extension level this build migrates databases to.
pub const KUBIDM_EXTENSION_TGT_LEVEL: KubidmExtensionLevel = KUBIDM_EXTENSION_LEVEL_8;

// The minimum supported domain functional level (for replication)
pub const DOMAIN_MINIMUM_REPLICATION_LEVEL: DomainVersion = DOMAIN_TGT_LEVEL;
// The minimum supported domain functional level (for replication)
pub const DOMAIN_MAXIMUM_REPLICATION_LEVEL: DomainVersion = DOMAIN_TGT_LEVEL;

// On test builds define to 60 seconds
#[cfg(test)]
pub const PURGE_FREQUENCY: u64 = 60;
// For production 10 minutes.
#[cfg(not(test))]
pub const PURGE_FREQUENCY: u64 = 600;

/// Kubidm: how often, in seconds, the server checks whether a time-bounded grant started
/// or expired, and refreshes memberof when one did. This bounds how long an expired grant
/// keeps granting membership. The check is a read transaction; a write only happens when
/// a grant boundary actually passed.
pub const TIME_BOUNDED_REFRESH_FREQUENCY: u64 = 1;

/// Kubidm: how often, in seconds, the server checks that the built-in groups that protect
/// others are there. The check is a read transaction; a write only happens to restore one.
pub const PROTECTING_GROUPS_CHECK_FREQUENCY: u64 = 60;

/// Kubidm: how long, in seconds, a missing group is not restored because one of several
/// replication suppliers doesn't answer.
pub const PROTECTING_GROUPS_SUPPLIER_WAIT: u64 = 600;

/// The duration for which messages will be retained after their send_after time. Defaults to
/// 7 days
pub const DEFAULT_MESSAGE_RETENTION: Duration = Duration::from_secs(86400 * 7);

/// The duration for an account signup request to be processed before it is removed. Defaults
/// to 1 day
pub const DEFAULT_ACCOUNT_SIGNUP_RETENTION: Duration = Duration::from_secs(86400);

/// The number of delayed actions to consider per write transaction. Higher
/// values allow more coalescing to occur, but may consume more ram and cause
/// some latency while dequeuing and writing those operations.
pub const DELAYED_ACTION_BATCH_SIZE: usize = 256;

/// The amount of time to wait to acquire a database ticket before timing out.
/// Higher values allow greater operation queuing but can cause feedback
/// loops where operations will stall for long periods.
pub const DB_LOCK_ACQUIRE_TIMEOUT_MILLIS: u64 = 5000;

#[cfg(test)]
/// In test, we limit the changelog to 10 minutes.
pub const CHANGELOG_MAX_AGE: u64 = 600;
#[cfg(not(test))]
/// A replica may be up to 7 days out of sync before being denied updates.
pub const CHANGELOG_MAX_AGE: u64 = 7 * 86400;

#[cfg(test)]
/// In test, we limit the recyclebin to 5 minutes.
pub const RECYCLEBIN_MAX_AGE: u64 = 300;
#[cfg(not(test))]
/// In production we allow 1 week
pub const RECYCLEBIN_MAX_AGE: u64 = 7 * 86400;

// 5 minute auth session window.
pub const AUTH_SESSION_TIMEOUT: u64 = 300;
// 5 minute mfa reg window
pub const MFAREG_SESSION_TIMEOUT: u64 = 300;

// Maximum - Sessions have no upper bound.
pub const MAXIMUM_AUTH_SESSION_EXPIRY: u32 = u32::MAX;
// Default - sessions last for 1 day
pub const DEFAULT_AUTH_SESSION_EXPIRY: u32 = 86400;
// Maximum - privileges last for 1 hour.
pub const MAXIMUM_AUTH_PRIVILEGE_EXPIRY: u32 = 3600;
// Default - privileges last for 10 minutes.
pub const DEFAULT_AUTH_PRIVILEGE_EXPIRY: u32 = 600;
// Default - directly privileged sessions only last 1 hour.
pub const DEFAULT_AUTH_SESSION_LIMITED_EXPIRY: u32 = 3600;
// Default - oauth refresh tokens last for 16 hours.
pub const OAUTH_REFRESH_TOKEN_EXPIRY: u32 = 3600 * 16;

/// How long access tokens should last. This is NOT the length
/// of the refresh token, which is bound to the issuing session.
pub const OAUTH2_ACCESS_TOKEN_EXPIRY: u32 = 15 * 60;

/// The absolute maximum that can be requested for max-age requests in OIDC.
pub const OAUTH2_OIDC_MAX_AGE_CLAMP: i64 = 86400;

/// The amount of time a suppliers clock can be "ahead" before
/// we warn about possible clock synchronisation issues.
pub const REPL_SUPPLIER_ADVANCE_WINDOW: Duration = Duration::from_secs(600);

/// Kubidm: how far a pull can move our change ids ahead of our clock, if the clock of another
/// server is ahead. See `QueryServerWriteTransaction::advance_cid`.
#[cfg(not(test))]
pub const REPL_MAX_CID_ADVANCE: Duration = REPL_SUPPLIER_ADVANCE_WINDOW;
/// In test, this is less than the short changelog age, so that a clock can be further ahead.
#[cfg(test)]
pub const REPL_MAX_CID_ADVANCE: Duration = Duration::from_secs(300);

/// The number of days that the default replication MTLS cert lasts for when
/// configured manually. Defaults to 4 years (including 1 day for the leap year).
pub const REPL_MTLS_CERTIFICATE_EXPIRY: u64 = 1461 * 86400;

/// The default number of entries that a user may retrieve in a search
pub const DEFAULT_LIMIT_SEARCH_MAX_RESULTS: u64 = 1024;
/// The default number of entries than an api token may retrieve in a search;
pub const DEFAULT_LIMIT_API_SEARCH_MAX_RESULTS: u64 = u64::MAX >> 1;
/// the default number of entries that may be examined in a partially indexed
/// query.
pub const DEFAULT_LIMIT_SEARCH_MAX_FILTER_TEST: u64 = 2048;
/// the default number of entries that may be examined in a partially indexed
/// query by an api token.
pub const DEFAULT_LIMIT_API_SEARCH_MAX_FILTER_TEST: u64 = 16384;
/// The maximum number of items in a filter, regardless of nesting level.
pub const DEFAULT_LIMIT_FILTER_MAX_ELEMENTS: u64 = 32;

/// The maximum amount of recursion allowed in a filter.
pub const DEFAULT_LIMIT_FILTER_DEPTH_MAX: u64 = 12;

/// The maximum number of sessions allowed on a single entry.
pub(crate) const SESSION_MAXIMUM: usize = 48;

#[cfg(test)]
// Test only certificate. This is a self-signed server cert.
pub(crate) const TEST_X509_CERT_DATA: &str = r#"-----BEGIN CERTIFICATE-----
MIICeDCCAh6gAwIBAgIBAjAKBggqhkjOPQQDAjCBhDELMAkGA1UEBhMCQVUxDDAK
BgNVBAgMA1FMRDEPMA0GA1UECgwGS2FuaWRtMRwwGgYDVQQDDBNLYW5pZG0gR2Vu
ZXJhdGVkIENBMTgwNgYDVQQLDC9EZXZlbG9wbWVudCBhbmQgRXZhbHVhdGlvbiAt
IE5PVCBGT1IgUFJPRFVDVElPTjAeFw0yNTA3MjkwMzMxMDNaFw0yNTA4MDMwMzMx
MDNaMHoxCzAJBgNVBAYTAkFVMQwwCgYDVQQIDANRTEQxDzANBgNVBAoMBkthbmlk
bTESMBAGA1UEAwwJbG9jYWxob3N0MTgwNgYDVQQLDC9EZXZlbG9wbWVudCBhbmQg
RXZhbHVhdGlvbiAtIE5PVCBGT1IgUFJPRFVDVElPTjBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABPFkpVzFH+feItm9JFFm/noge+BlZLpdGWOuSUvfoivAzCgPr7Kr
nGd8kUzIyJermePzu2SVQLaEt/7GY8Ha+2ujgYkwgYYwCQYDVR0TBAIwADAOBgNV
HQ8BAf8EBAMCBaAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHQYDVR0OBBYEFOjucEtX
mj/wQ7npVaMOyDtLU6dUMB8GA1UdIwQYMBaAFNo5o+5ea0sNMlW/75VgGJCv2AcJ
MBQGA1UdEQQNMAuCCWxvY2FsaG9zdDAKBggqhkjOPQQDAgNIADBFAiEA1TACf4eS
g07LRiKhlMgA+6xxztxiZCuV6LakRp7FZdECIFp0rFSiFJdkLEO9IyqYc+zPW770
ta41VMU3u9UQfHxF
-----END CERTIFICATE-----
"#;
