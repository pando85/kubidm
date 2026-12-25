use super::*;
use crate::audit::{SINK_JSON, SINK_LOG, SINK_OTLP, SINK_WEBHOOK};
use crate::config::OnlineBackup;
use kubidm_proto::backup::WalArchiveConfig;
use kubidm_proto::v1::{AuditSinkKind, AuditSinkState};
use kubidmd_lib::status::ReplicationStartup;
use std::path::PathBuf;

const SERVER: Uuid = Uuid::from_u128(1);
const HOUR: u64 = 60 * 60;
const DAY: u64 = 24 * HOUR;
/// Midnight, many days after the epoch.
const MIDNIGHT: u64 = 20_000 * DAY;
const PEER_1: &str = "repl://peer1.example.com:8444";
const PEER_2: &str = "repl://peer2.example.com:8444";

fn at(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

/// Backups run every day at 22:00, and are verified every day at 03:00.
fn daily() -> OnlineBackup {
    OnlineBackup {
        path: Some(PathBuf::from("/a/secret/path")),
        schedule: "00 22 * * *".to_string(),
        enabled: true,
        verify_schedule: Some("00 03 * * *".to_string()),
        wal_archive: Some(
            serde_json::from_value::<WalArchiveConfig>(serde_json::json!({
                "enabled": true,
                "segment_interval_seconds": 300,
            }))
            .expect("a WAL archive"),
        ),
        ..OnlineBackup::default()
    }
}

fn status(online_backup: Option<OnlineBackup>) -> ServerStatus {
    let config = Configuration {
        online_backup,
        ..Configuration::new_for_test()
    };
    ServerStatus::new(
        &config,
        Arc::new(BackupMetrics::new(config.online_backup.as_ref())),
        Arc::new(AuditDispatchMetrics::default()),
        ReplicationStateTracker::new(),
        at(MIDNIGHT),
    )
}

fn local(status: &ServerStatus, now: u64) -> BackupDestinationStatus {
    let mut backup = status.backup(SERVER, at(now));
    assert_eq!(backup.destinations.len(), 1);
    backup.destinations.remove(0)
}

#[test]
fn a_server_without_scheduled_backups_says_so() {
    let off = OnlineBackup {
        enabled: false,
        ..daily()
    };
    for online_backup in [None, Some(off)] {
        let backup = status(online_backup).backup(SERVER, at(MIDNIGHT));
        assert!(!backup.scheduled);
        assert_eq!(backup.next_run, None);
        assert!(backup.destinations.is_empty());
        assert_eq!(backup.wal_archive, None);
    }
}

#[test]
fn the_next_runs_follow_the_schedules() {
    let backup = status(Some(daily())).backup(SERVER, at(MIDNIGHT));
    assert!(backup.scheduled);
    assert_eq!(backup.next_run, Some(to_time(at(MIDNIGHT + 22 * HOUR))));
    assert_eq!(
        backup.next_verification,
        Some(to_time(at(MIDNIGHT + 3 * HOUR)))
    );
}

#[test]
fn a_backup_is_overdue_once_the_next_one_should_have_ended() {
    let status = status(Some(daily()));
    assert_eq!(local(&status, MIDNIGHT).state, BackupState::NoneKnown);
    // The server runs since midnight, and the first backup never ended.
    let ended = MIDNIGHT + 23 * HOUR;
    assert_eq!(local(&status, ended).state, BackupState::NoneKnown);
    assert_eq!(local(&status, ended + 1).state, BackupState::Overdue);

    // The timer fired a second early.
    let first = MIDNIGHT + 22 * HOUR - 1;
    status
        .backups
        .backup_succeeded(&BackupDestination::Local, at(first));
    let state = |now| local(&status, now).state;
    assert_eq!(state(first + 2), BackupState::Ok);
    assert_eq!(state(first + 1 + DAY + HOUR), BackupState::Ok);
    assert_eq!(state(first + 2 + DAY + HOUR), BackupState::Overdue);

    status
        .backups
        .backup_failed(&BackupDestination::Local, at(first + DAY));
    assert_eq!(state(first + DAY + 1), BackupState::Failed);
    // The failure is not forgotten because time passes.
    assert_eq!(state(first + 9 * DAY), BackupState::Failed);
    status
        .backups
        .backup_succeeded(&BackupDestination::Local, at(first + 9 * DAY));
    assert_eq!(state(first + 9 * DAY), BackupState::Ok);
}

#[test]
fn a_verification_tells_a_bad_backup_from_one_that_was_not_checked() {
    let status = status(Some(daily()));
    let state = |now| {
        local(&status, now)
            .verification
            .expect("a scheduled verification")
            .state
    };
    let start = MIDNIGHT + 3 * HOUR;
    assert_eq!(state(start), BackupVerificationState::NoneKnown);
    assert_eq!(state(start + DAY), BackupVerificationState::Overdue);
    let place = BackupDestination::Local;
    status.backups.verification_succeeded(&place, at(start));
    assert_eq!(state(start), BackupVerificationState::Passed);
    assert_eq!(state(start + 2 * DAY), BackupVerificationState::Overdue);
    status.backups.verification_errored(&place, at(start + DAY));
    assert_eq!(state(start + DAY), BackupVerificationState::CouldNotRun);
    status.backups.verification_failed(&place, at(start + DAY));
    assert_eq!(state(start + DAY), BackupVerificationState::Failed);

    // Not scheduled, and never run.
    let config = OnlineBackup {
        verify_schedule: None,
        ..daily()
    };
    let other = super::tests::status(Some(config));
    assert_eq!(local(&other, start).verification, None);
    assert_eq!(other.backup(SERVER, at(start)).next_verification, None);
}

#[test]
fn the_wal_archive_is_overdue_without_a_synchronisation() {
    let status = status(Some(daily()));
    let state = |now| {
        status
            .backup(SERVER, at(now))
            .wal_archive
            .expect("a WAL archive")
            .state
    };
    assert_eq!(state(MIDNIGHT), BackupState::NoneKnown);
    status.backups.pitr_sync_succeeded(at(MIDNIGHT));
    assert_eq!(state(MIDNIGHT + 900), BackupState::Ok);
    assert_eq!(state(MIDNIGHT + 901), BackupState::Overdue);
    status.backups.pitr_sync_failed(at(MIDNIGHT + 300));
    assert_eq!(state(MIDNIGHT + 301), BackupState::Failed);
}

#[test]
fn a_place_is_not_told() {
    let status = status(Some(daily()));
    let text = serde_json::to_string(&status.backup(SERVER, at(MIDNIGHT))).expect("JSON");
    assert!(!text.contains("secret"), "{text}");
}

#[test]
fn an_audit_sink_only_delivers_if_it_says_so() {
    let mut audit = AuditDispatchMetrics::default();
    let sinks: Vec<_> = [SINK_LOG, SINK_JSON, SINK_OTLP, SINK_WEBHOOK]
        .into_iter()
        .map(|name| audit.add_sink(name))
        .collect();
    let states = || -> Vec<_> { audit.sink_status().iter().map(|sink| sink.state).collect() };
    assert_eq!(states(), [AuditSinkState::NoEventsYet; 4]);

    for sink in &sinks {
        sink.emitted(2);
    }
    assert_eq!(
        states(),
        [
            AuditSinkState::HandedOver,
            AuditSinkState::Delivering,
            AuditSinkState::HandedOver,
            AuditSinkState::Delivering,
        ]
    );

    // A full disk is only noticed after the events were counted.
    sinks[1].lost_some();
    sinks[3].dropped(1);
    sinks[3].failed(3);
    let after = audit.sink_status();
    assert_eq!(after[1].state, AuditSinkState::Losing);
    assert_eq!((after[1].delivered, after[1].failed), (2, 0));
    assert_eq!(after[3].kind, AuditSinkKind::Webhook);
    assert_eq!(after[3].state, AuditSinkState::Losing);
    assert_eq!(
        (after[3].delivered, after[3].dropped, after[3].failed),
        (2, 1, 3)
    );
    assert!(after[3].last_lost >= after[3].last_delivered);
}

#[test]
fn replication_is_not_healthy_with_a_partner_that_does_not_supply() {
    const T0: u64 = 1_000;
    let status = status(None);
    let read = |now: u64| status.replication(SERVER, at(MIDNIGHT + now), now);
    assert_eq!(read(T0).state, ServerReplicationState::NotConfigured);
    assert_eq!(read(T0).partners, None);

    let tracker = &status.replication;
    tracker.mark_startup_complete(
        Some(ReplicationStartup {
            supplier_peers: vec![PEER_2.to_string(), PEER_1.to_string()],
            automatic_refresh: false,
            poll_interval: at(10),
            has_synced: true,
            sync_evidence: true,
        }),
        T0,
    );
    for peer in [PEER_1, PEER_2] {
        tracker.notify_replication_incremental_success(peer, T0);
        tracker.notify_replication_caught_up(peer, T0);
    }
    let healthy = read(T0 + 5);
    assert_eq!(healthy.state, ServerReplicationState::Healthy);
    let partners = healthy.partners.expect("partners");
    assert_eq!(
        partners.iter().map(|p| p.number).collect::<Vec<_>>(),
        [1, 2]
    );
    assert_eq!(partners[0].last_in_sync, Some(to_time(at(MIDNIGHT + T0))));

    // Partner 2 still answers, but is unwilling to supply.
    for peer in [PEER_1, PEER_2] {
        tracker.notify_replication_incremental_success(peer, T0 + 40);
    }
    tracker.notify_replication_caught_up(PEER_1, T0 + 40);
    assert_eq!(
        tracker.get_replication_state(T0 + 40),
        ReplicationState::Healthy
    );
    let behind = read(T0 + 40);
    assert_eq!(behind.state, ServerReplicationState::Degraded);
    assert_eq!(
        behind
            .partners
            .iter()
            .flatten()
            .map(|partner| partner.state)
            .collect::<Vec<_>>(),
        [
            ReplicationPartnerState::InSync,
            ReplicationPartnerState::Behind
        ]
    );
    let text = serde_json::to_string(&behind).expect("JSON");
    assert!(!text.contains("example.com"), "{text}");
}

/// The clock was wrong when it was recorded, and was corrected.
#[test]
fn a_time_in_the_future_is_not_good() {
    let status = status(Some(daily()));
    let now = MIDNIGHT + 4 * HOUR;
    let state = |now| {
        let backup = status.backup(SERVER, at(now));
        let place = &backup.destinations[0];
        (
            place.state,
            place.verification.as_ref().expect("a verification").state,
            backup.wal_archive.expect("an archive").state,
        )
    };
    let succeed = |time| {
        let local = BackupDestination::Local;
        status.backups.backup_succeeded(&local, at(time));
        status.backups.verification_succeeded(&local, at(time));
        status.backups.pitr_sync_succeeded(at(time));
    };
    let unknown = (
        BackupState::Unknown,
        BackupVerificationState::Unknown,
        BackupState::Unknown,
    );
    let good = (
        BackupState::Ok,
        BackupVerificationState::Passed,
        BackupState::Ok,
    );
    // Clocks are never exactly the same.
    succeed(now + 5 * 60);
    assert_eq!(state(now), good);
    succeed(now + 30 * DAY);
    assert_eq!(state(now), unknown);
    // The next one ends it.
    succeed(now + 1);
    assert_eq!(state(now + 1), good);
}

#[test]
fn a_backup_that_was_found_can_be_of_another_server() {
    let status = status(Some(daily()));
    let now = MIDNIGHT + 1;
    status
        .backups
        .seed_last_success(&BackupDestination::Local, at(MIDNIGHT - HOUR));
    let found = local(&status, now);
    assert_eq!(found.state, BackupState::Unknown);
    assert!(found.maybe_of_another_server && found.last_success.is_some());
    // Whoever made it, one is missing.
    assert_eq!(local(&status, now + 3 * DAY).state, BackupState::Overdue);
    status
        .backups
        .backup_succeeded(&BackupDestination::Local, at(now));
    let own = local(&status, now);
    assert_eq!(own.state, BackupState::Ok);
    assert!(!own.maybe_of_another_server);
}
