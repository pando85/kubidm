//! Kubidm: the state of this server for the people who operate it, from what its tasks already
//! record in memory. It opens no transaction and asks no other system.
//!
//! The caller checks who may see it, see `QueryServerReadV1::handle_operated_server`.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use cron::Schedule;
use kubidm_proto::v1::{
    BackupDestinationKind, BackupDestinationStatus, BackupState, BackupVerificationState,
    BackupVerificationStatus, ReplicationPartnerState, ReplicationPartnerStatus, ServerAuditStatus,
    ServerBackupStatus, ServerReplicationState, ServerReplicationStatus, ServerStatusSource,
    WalArchiveStatus,
};
use kubidmd_lib::prelude::Uuid;
use kubidmd_lib::status::{ReplicationState, ReplicationStateTracker};
use time::OffsetDateTime;

use crate::audit::metrics::AuditDispatchMetrics;
use crate::backup::metrics::{
    BackupDestination, BackupMetrics, DestinationSnapshot, VerificationSnapshot,
};
use crate::config::Configuration;
use crate::interval::{next_after, parse_backup_schedule};

/// How long after its scheduled time a backup or a verification may end before it is overdue.
const SCHEDULE_GRACE: Duration = Duration::from_secs(60 * 60);
/// A timer can fire a little early, so a backup made just before its time is the one of that
/// time.
const SCHEDULE_TOLERANCE: Duration = Duration::from_secs(60);
/// The WAL archive is overdue after this many intervals without a synchronisation, but not
/// earlier than [`WAL_GRACE`].
const WAL_OVERDUE_INTERVALS: u32 = 3;
const WAL_GRACE: Duration = Duration::from_secs(10 * 60);
/// A time that is this much ahead shows that a clock was wrong.
const CLOCK_TOLERANCE: Duration = Duration::from_secs(5 * 60);

/// A Unix time.
pub(crate) fn to_time(unix: Duration) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + unix
}

fn to_chrono(unix: Duration) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(i64::try_from(unix.as_secs()).ok()?, unix.subsec_nanos())
}

/// The first time of `schedule` after `unix`, None if there is no other.
fn next_run(schedule: &Schedule, unix: Duration) -> Option<Duration> {
    let next = next_after(schedule, to_chrono(unix)?)?;
    u64::try_from(next.timestamp())
        .ok()
        .map(Duration::from_secs)
}

/// Whether a run of `schedule` that followed the one at `last` should have ended by `now`.
fn missed_a_run(schedule: &Schedule, last: Duration, now: Duration) -> bool {
    next_run(schedule, last + SCHEDULE_TOLERANCE).is_some_and(|due| due + SCHEDULE_GRACE < now)
}

/// Whether the clock was wrong when this was recorded, or is wrong now.
fn is_in_the_future(time: Duration, now: Duration) -> bool {
    time > now + CLOCK_TOLERANCE
}

/// `is_overdue` tells whether another one should have ended if the last one was at this time. If
/// none is known, the start of the server counts.
fn backup_state(
    last_success: Option<Duration>,
    last_failure: Option<Duration>,
    started: Duration,
    now: Duration,
    is_overdue: impl Fn(Duration) -> bool,
) -> BackupState {
    match (last_success, last_failure) {
        (None, None) if is_overdue(started) => BackupState::Overdue,
        (None, None) => BackupState::NoneKnown,
        (None, Some(_)) => BackupState::Failed,
        (Some(success), Some(failure)) if failure >= success => BackupState::Failed,
        // Whether anything happened since then can't be told.
        (Some(success), _) if is_in_the_future(success, now) => BackupState::Unknown,
        (Some(success), _) if is_overdue(success) => BackupState::Overdue,
        (Some(_), _) => BackupState::Ok,
    }
}

fn verification_status(
    seen: VerificationSnapshot,
    schedule: Option<&Schedule>,
    started: Duration,
    now: Duration,
) -> BackupVerificationStatus {
    let is_overdue = |last| schedule.is_some_and(|schedule| missed_a_run(schedule, last, now));
    // Of two at the same time, the worse one counts.
    let last = [
        (seen.last_success, BackupVerificationState::Passed),
        (seen.last_error, BackupVerificationState::CouldNotRun),
        (seen.last_failure, BackupVerificationState::Failed),
    ]
    .into_iter()
    .filter_map(|(time, state)| Some((time?, state)))
    .max_by_key(|(time, _)| *time);
    let state = match last {
        None if is_overdue(started) => BackupVerificationState::Overdue,
        None => BackupVerificationState::NoneKnown,
        Some((time, BackupVerificationState::Passed)) if is_in_the_future(time, now) => {
            BackupVerificationState::Unknown
        }
        Some((time, BackupVerificationState::Passed)) if is_overdue(time) => {
            BackupVerificationState::Overdue
        }
        Some((_, state)) => state,
    };
    BackupVerificationStatus {
        state,
        last_success: seen.last_success.map(to_time),
        last_failure: seen.last_failure.map(to_time),
        last_error: seen.last_error.map(to_time),
    }
}

/// When the backups of this server run.
struct BackupPlan {
    schedule: Schedule,
    verify_schedule: Option<Schedule>,
    wal_interval: Option<Duration>,
}

impl BackupPlan {
    /// None if the server makes no backups. The start of the server fails on a schedule that
    /// can not be parsed, so that is not reported again.
    fn new(config: &Configuration) -> Option<Self> {
        let online_backup = config.online_backup.as_ref().filter(|b| b.enabled)?;
        Some(BackupPlan {
            schedule: parse_backup_schedule(&online_backup.schedule).ok()?,
            verify_schedule: online_backup
                .verify_schedule
                .as_deref()
                .and_then(|schedule| parse_backup_schedule(schedule).ok()),
            wal_interval: online_backup
                .wal_archive
                .as_ref()
                .filter(|wal| wal.enabled)
                .map(|wal| Duration::from_secs(wal.segment_interval_seconds)),
        })
    }

    fn destination(
        &self,
        seen: DestinationSnapshot,
        started: Duration,
        now: Duration,
    ) -> BackupDestinationStatus {
        let (kind, region) = match seen.destination {
            BackupDestination::Local => (BackupDestinationKind::Local, None),
            BackupDestination::S3 => (BackupDestinationKind::S3, None),
            BackupDestination::S3Region(name) => (BackupDestinationKind::S3Region, Some(name)),
        };
        let is_overdue = |last| missed_a_run(&self.schedule, last, now);
        let state = match backup_state(
            seen.last_success,
            seen.last_failure,
            started,
            now,
            is_overdue,
        ) {
            BackupState::Ok if seen.is_found => BackupState::Unknown,
            state => state,
        };
        BackupDestinationStatus {
            kind,
            region,
            state,
            maybe_of_another_server: seen.is_found,
            last_success: seen.last_success.map(to_time),
            last_failure: seen.last_failure.map(to_time),
            verification: seen
                .verification
                .map(|seen| verification_status(seen, self.verify_schedule.as_ref(), started, now)),
        }
    }
}

/// What the state of this server is read from.
pub(crate) struct ServerStatus {
    started: Duration,
    backup_plan: Option<BackupPlan>,
    backups: Arc<BackupMetrics>,
    audit: Arc<AuditDispatchMetrics>,
    replication: ReplicationStateTracker,
}

impl ServerStatus {
    pub(crate) fn new(
        config: &Configuration,
        backups: Arc<BackupMetrics>,
        audit: Arc<AuditDispatchMetrics>,
        replication: ReplicationStateTracker,
        started: Duration,
    ) -> Self {
        ServerStatus {
            started,
            backup_plan: BackupPlan::new(config),
            backups,
            audit,
            replication,
        }
    }

    pub(crate) fn backup(&self, server_uuid: Uuid, now: Duration) -> ServerBackupStatus {
        let source = ServerStatusSource {
            server_uuid,
            as_of: to_time(now),
        };
        let Some(plan) = &self.backup_plan else {
            return ServerBackupStatus {
                source,
                scheduled: false,
                next_run: None,
                next_verification: None,
                destinations: Vec::with_capacity(0),
                wal_archive: None,
            };
        };
        let seen = self.backups.snapshot();
        ServerBackupStatus {
            source,
            scheduled: true,
            next_run: next_run(&plan.schedule, now).map(to_time),
            next_verification: plan
                .verify_schedule
                .as_ref()
                .and_then(|schedule| next_run(schedule, now))
                .map(to_time),
            destinations: seen
                .destinations
                .into_iter()
                .map(|seen| plan.destination(seen, self.started, now))
                .collect(),
            wal_archive: seen.wal_archive.map(|seen| WalArchiveStatus {
                state: backup_state(
                    seen.last_success,
                    seen.last_failure,
                    self.started,
                    now,
                    |last| {
                        let allowed = plan.wal_interval.unwrap_or_default() * WAL_OVERDUE_INTERVALS;
                        last + allowed.max(WAL_GRACE) < now
                    },
                ),
                last_success: seen.last_success.map(to_time),
                last_failure: seen.last_failure.map(to_time),
            }),
        }
    }

    pub(crate) fn audit(&self, server_uuid: Uuid, now: Duration) -> ServerAuditStatus {
        let (queue_dropped, queue_last_dropped) = self.audit.queue_drops();
        ServerAuditStatus {
            source: ServerStatusSource {
                server_uuid,
                as_of: to_time(now),
            },
            since: to_time(self.started),
            queue_dropped,
            queue_last_dropped: queue_last_dropped.map(to_time),
            sinks: self.audit.sink_status(),
        }
    }

    /// `now` is the time, and `tracker_now` the same moment on the clock of the tracker.
    pub(crate) fn replication(
        &self,
        server_uuid: Uuid,
        now: Duration,
        tracker_now: u64,
    ) -> ServerReplicationStatus {
        let partners = self.replication.get_partners(tracker_now);
        let state = match (
            self.replication.get_replication_state(tracker_now),
            &partners,
        ) {
            // The tracker can not be read.
            (ReplicationState::Failed, None) => ServerReplicationState::Unknown,
            (_, None) => ServerReplicationState::NotConfigured,
            // The tracker waits until such a partner is stale, but it never ends on its own.
            (ReplicationState::Healthy, Some(partners))
                if partners
                    .iter()
                    .any(|partner| partner.state == ReplicationPartnerState::Behind) =>
            {
                ServerReplicationState::Degraded
            }
            (ReplicationState::Healthy, _) => ServerReplicationState::Healthy,
            (ReplicationState::CatchingUp, _) => ServerReplicationState::CatchingUp,
            (ReplicationState::Degraded, _) => ServerReplicationState::Degraded,
            (ReplicationState::RefreshRequired, _) => ServerReplicationState::RefreshRequired,
            (ReplicationState::Refreshing, _) => ServerReplicationState::Refreshing,
            (ReplicationState::Failed, _) => ServerReplicationState::Failed,
        };
        ServerReplicationStatus {
            source: ServerStatusSource {
                server_uuid,
                as_of: to_time(now),
            },
            state,
            partners: partners.map(|partners| {
                (1..)
                    .zip(partners)
                    .map(|(number, partner)| ReplicationPartnerStatus {
                        number,
                        state: partner.state,
                        last_in_sync: partner
                            .in_sync_secs_ago
                            .map(|ago| to_time(now.saturating_sub(Duration::from_secs(ago)))),
                    })
                    .collect()
            }),
        }
    }
}

#[cfg(test)]
mod tests;
