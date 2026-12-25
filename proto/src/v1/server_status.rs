//! Kubidm: the state of one server as that server sees it, for the people who operate it:
//! backups, audit sinks and replication.
//!
//! Nothing here names an address, a path or a token. Every state has a value for what the
//! server can't tell, so that an unknown is never shown as healthy.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

/// Which server answered, and when. Behind a load balancer the next answer can come from
/// another server.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct ServerStatusSource {
    pub server_uuid: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub as_of: OffsetDateTime,
}

/// Where the scheduled backups of a server are stored.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackupDestinationKind {
    /// The backup directory of the server.
    Local,
    /// The S3 location.
    S3,
    /// A replication region of the S3 location.
    S3Region,
    /// A kind this client does not know, sent by a newer server.
    #[serde(other)]
    Unknown,
}

/// What is known of the backups in a place, or of the WAL archive.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackupState {
    /// The last one succeeded, and none has been missed since.
    Ok,
    /// The last one failed.
    Failed,
    /// The last one succeeded, or none is known, but another one should have been there by now.
    Overdue,
    /// The server knows of none, neither successful nor failed.
    NoneKnown,
    /// The server can't tell: the last one lies in the future, because a clock was wrong, or it
    /// can be another server's. Also a state this client does not know, sent by a newer server.
    #[serde(other)]
    Unknown,
}

/// The result of the scheduled full verification of the newest backup in a place.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackupVerificationState {
    /// The last verified backup can be restored.
    Passed,
    /// The last verified backup can not be restored.
    Failed,
    /// The last verification could not run. It says nothing about the backup.
    CouldNotRun,
    /// The last verification passed, or none is known, but another one should have run by now.
    Overdue,
    /// The server knows of no verification.
    NoneKnown,
    /// The last one lies in the future, because a clock was wrong. Also a state this client does not know, sent by a newer server.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct BackupVerificationStatus {
    pub state: BackupVerificationState,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_success: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_failure: Option<OffsetDateTime>,
    /// When a verification last could not run.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_error: Option<OffsetDateTime>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct BackupDestinationStatus {
    pub kind: BackupDestinationKind,
    /// The configured name of a replication region.
    #[serde(default)]
    pub region: Option<String>,
    pub state: BackupState,
    /// The server knows of none that it made itself. The last success is the newest backup that
    /// it found there when it started, and another server can have made it.
    #[serde(default)]
    pub maybe_of_another_server: bool,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_success: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_failure: Option<OffsetDateTime>,
    /// Absent if no verification is scheduled for this place. A replication region holds a
    /// copy of what is verified in the S3 location.
    #[serde(default)]
    pub verification: Option<BackupVerificationStatus>,
}

/// The archive of the changes between two backups, for recovery to a point in time.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct WalArchiveStatus {
    pub state: BackupState,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_success: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_failure: Option<OffsetDateTime>,
}

/// The backups that a server makes on its own. It does not know of backups made by other
/// tools, or with `kubidmd database backup`.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct ServerBackupStatus {
    pub source: ServerStatusSource,
    /// Whether this server makes backups on a schedule.
    pub scheduled: bool,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub next_run: Option<OffsetDateTime>,
    /// When the newest backup is next verified. Absent if that is not scheduled.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub next_verification: Option<OffsetDateTime>,
    pub destinations: Vec<BackupDestinationStatus>,
    /// Absent if the archive is not enabled.
    #[serde(default)]
    pub wal_archive: Option<WalArchiveStatus>,
}

/// Where a server sends its audit events.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditSinkKind {
    /// The log of the server.
    Log,
    /// Lines of JSON, in a file or on the standard output.
    Json,
    /// An OpenTelemetry collector.
    Otlp,
    /// An HTTP endpoint.
    Webhook,
    /// A kind this client does not know, sent by a newer server.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuditSinkState {
    /// The last events were delivered.
    Delivering,
    /// The last events were handed over, but the server is not told whether they arrived.
    HandedOver,
    /// The last events were lost.
    Losing,
    /// There were no events since the server started, so nothing is known yet.
    NoEventsYet,
    /// A state this client does not know, sent by a newer server.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct AuditSinkStatus {
    pub kind: AuditSinkKind,
    pub state: AuditSinkState,
    /// The events delivered, or handed over, since the server started.
    pub delivered: u64,
    /// The events lost since the server started, because the sink was too slow.
    pub dropped: u64,
    /// The events lost since the server started, because the sink refused them or could not
    /// be reached.
    pub failed: u64,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_delivered: Option<OffsetDateTime>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_lost: Option<OffsetDateTime>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct ServerAuditStatus {
    pub source: ServerStatusSource,
    /// When the server started. The counts start at 0 then.
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub since: OffsetDateTime,
    /// The events lost before they reached any sink, because there were too many at once.
    pub queue_dropped: u64,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub queue_last_dropped: Option<OffsetDateTime>,
    /// Empty if the audit events go nowhere.
    pub sinks: Vec<AuditSinkStatus>,
}

/// The replication state of a server.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServerReplicationState {
    /// Replication is not configured.
    NotConfigured,
    /// The server has the recent changes of every partner that it pulls from, or started so
    /// recently that this is not known yet, see the partners.
    Healthy,
    /// The server never had the content of the domain and waits for it.
    CatchingUp,
    /// The server misses recent changes of at least one partner.
    Degraded,
    /// The content of this server must be replaced with that of a partner.
    RefreshRequired,
    /// The content of this server is being replaced with that of a partner.
    Refreshing,
    /// The server gets changes and can't apply them.
    Failed,
    /// The server can't tell, or is newer than this client.
    #[serde(other)]
    Unknown,
}

/// What a server knows about a partner that it pulls changes from.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReplicationPartnerState {
    /// The server has the recent changes of the partner.
    InSync,
    /// The server started a short time ago and did not hear from the partner yet.
    Waiting,
    /// The partner answers, but does not hand over its changes.
    Behind,
    /// The partner can't be reached.
    Unreachable,
    /// The partner can be reached, but no exchange with it succeeds.
    Failing,
    /// The partner sends its changes, but this server can't apply them.
    NotApplied,
    /// The partner asks for this server to be refreshed.
    RefreshRequired,
    /// The partner belongs to another domain. This never ends on its own.
    OtherDomain,
    /// A state this client does not know, sent by a newer server.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct ReplicationPartnerStatus {
    /// Tells the partners of this server apart. The log of the server says when it starts
    /// which address each number stands for.
    pub number: u32,
    pub state: ReplicationPartnerState,
    /// When this server last had all changes of the partner. Absent if that did not happen
    /// since this server started.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_in_sync: Option<OffsetDateTime>,
}

/// Replication as one server sees it. It only knows the partners that it pulls from, and not
/// whether others get its changes: they report that on their own.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct ServerReplicationStatus {
    pub source: ServerStatusSource,
    pub state: ServerReplicationState,
    /// The partners that this server pulls from. Absent if the server can't tell.
    #[serde(default)]
    pub partners: Option<Vec<ReplicationPartnerStatus>>,
}
