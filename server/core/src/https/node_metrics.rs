//! Kubidm: the gauges of the state of this node on `/metrics`, for alerting: replication,
//! maintenance, the check of the time-bounded memberships and the built-in groups that protect
//! others. What each value means is in
//! `book/src/runbooks/health_and_metrics.md`.
//!
//! The endpoint may be open to anyone who reaches the listener, so the only label is
//! `state`, with a fixed set of values, and replication peers are only counted.
//!
//! A scrape reads what the server already tracks in memory: it opens no database
//! transaction.

use std::fmt::{Display, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use kubidmd_lib::maintenance::{maintenance_state, MaintenanceState};
use kubidmd_lib::prelude::OperationError;
use kubidmd_lib::status::{tracker_now, PeerSummary, ReplicationState, ReplicationStateTracker};

use crate::actors::internal::ProtectingGroupsCheck;
use crate::backup::metrics::timestamp_value;

const REPLICATION_STATE: &str = "kubidm_replication_state";
const REPLICATION_PEERS: &str = "kubidm_replication_peers";
const REPLICATION_PEERS_STALE: &str = "kubidm_replication_peers_stale";
const REPLICATION_PEERS_FOREIGN: &str = "kubidm_replication_peers_foreign";
const REPLICATION_PEERS_REFUSING: &str = "kubidm_replication_peers_refusing";
const REPLICATION_PEERS_REJECTED: &str = "kubidm_replication_peers_rejected";
const MAINTENANCE_STATE: &str = "kubidm_maintenance_state";
const TIME_BOUNDED_CHECK_LAST_SUCCESS: &str =
    "kubidm_time_bounded_check_last_success_timestamp_seconds";
const PROTECTING_GROUPS_MISSING: &str = "kubidm_protecting_groups_missing";
const PROTECTING_GROUPS_LAST_RESTORE: &str =
    "kubidm_protecting_groups_last_restore_timestamp_seconds";
const BUILTIN_GROUPS_IN_CONFLICT: &str = "kubidm_builtin_groups_in_conflict";

/// The value of [`NodeMetrics::protecting_groups_missing`] before the first check.
const NOT_CHECKED: u64 = u64::MAX;

const REPLICATION_STATES: [ReplicationState; 6] = [
    ReplicationState::Healthy,
    ReplicationState::CatchingUp,
    ReplicationState::Degraded,
    ReplicationState::RefreshRequired,
    ReplicationState::Refreshing,
    ReplicationState::Failed,
];

const MAINTENANCE_STATES: [MaintenanceState; 6] = [
    MaintenanceState::Serving,
    MaintenanceState::Draining,
    MaintenanceState::Fenced,
    MaintenanceState::Maintenance,
    MaintenanceState::Recovering,
    MaintenanceState::Failed,
];

/// The label of a maintenance state, as `GET /maintenance` names it.
fn maintenance_label(state: MaintenanceState) -> &'static str {
    match state {
        MaintenanceState::Serving => "serving",
        MaintenanceState::Draining => "draining",
        MaintenanceState::Fenced => "fenced",
        MaintenanceState::Maintenance => "maintenance",
        MaintenanceState::Recovering => "recovering",
        MaintenanceState::Failed => "failed",
    }
}

/// What the node gauges are read from.
#[derive(Debug)]
pub struct NodeMetrics {
    /// The health tracker that `/readyz` answers from.
    tracker: ReplicationStateTracker,
    /// Unix time in milliseconds of the last successful check of the time-bounded
    /// memberships, 0 before the first one.
    time_bounded_check_last_success_ms: AtomicU64,
    /// How many of the built-in groups that protect others are missing, or [`NOT_CHECKED`].
    protecting_groups_missing: AtomicU64,
    /// When this process last restored one of them, in milliseconds since the epoch, 0 before
    /// the first time.
    protecting_groups_last_restore_ms: AtomicU64,
    /// How many built-in groups are in the recycle bin because of a conflict. Only known if
    /// `protecting_groups_missing` is.
    builtin_groups_in_conflict: AtomicU64,
}

impl NodeMetrics {
    pub fn new(tracker: ReplicationStateTracker) -> Self {
        Self {
            tracker,
            time_bounded_check_last_success_ms: AtomicU64::new(0),
            protecting_groups_missing: AtomicU64::new(NOT_CHECKED),
            protecting_groups_last_restore_ms: AtomicU64::new(0),
            builtin_groups_in_conflict: AtomicU64::new(0),
        }
    }

    /// Record the outcome of a check of the time-bounded memberships that ended at `ct`.
    /// Only a success moves the timestamp.
    pub fn record_time_bounded_check(&self, outcome: &Result<(), OperationError>, ct: Duration) {
        if outcome.is_ok() {
            let millis = u64::try_from(ct.as_millis()).unwrap_or(u64::MAX);
            self.time_bounded_check_last_success_ms
                .store(millis, Ordering::Relaxed);
        }
    }

    /// Record a check of the protecting groups at `ct`. One that failed keeps the last values.
    pub fn record_protecting_groups(
        &self,
        outcome: &Result<ProtectingGroupsCheck, OperationError>,
        ct: Duration,
    ) {
        if let Ok(check) = outcome {
            self.protecting_groups_missing
                .store(check.missing as u64, Ordering::Relaxed);
            self.builtin_groups_in_conflict
                .store(check.in_conflict as u64, Ordering::Relaxed);
            if check.restored > 0 {
                let millis = u64::try_from(ct.as_millis()).unwrap_or(u64::MAX);
                self.protecting_groups_last_restore_ms
                    .store(millis, Ordering::Relaxed);
            }
        }
    }

    /// The gauges in the Prometheus text exposition format.
    pub fn render(&self) -> String {
        self.render_at(tracker_now(), maintenance_state())
    }

    /// The gauges at `now` on the clock of the tracker, with the node in the maintenance
    /// state `maintenance`.
    fn render_at(&self, now: u64, maintenance: MaintenanceState) -> String {
        let status = self.tracker.build_readiness_status(now);
        // Without replication there is no peer summary, and no peers. It is also missing
        // when the tracker can not be read, which shows as `failed`: the peers are then
        // unknown, and left out.
        let peers = status.peers.or_else(|| {
            (status.replication_state != ReplicationState::Failed).then(PeerSummary::default)
        });

        let mut out = String::new();
        write_states(
            &mut out,
            REPLICATION_STATE,
            "1 for the replication state of this node, 0 for the others.",
            REPLICATION_STATES
                .iter()
                .map(|state| (state, *state == status.replication_state)),
        );
        if let Some(peers) = peers {
            write_value(
                &mut out,
                REPLICATION_PEERS,
                "Replication supplier peers this node pulls from.",
                &peers.total,
            );
            write_value(
                &mut out,
                REPLICATION_PEERS_STALE,
                "Supplier peers without a successful sync within the stale window.",
                &peers.stale,
            );
            write_value(
                &mut out,
                REPLICATION_PEERS_FOREIGN,
                "Supplier peers that answered from another domain and need an operator.",
                &peers.foreign,
            );
            write_value(
                &mut out,
                REPLICATION_PEERS_REFUSING,
                "Supplier peers that refuse to send their changes and need an operator.",
                &peers.refusing,
            );
            write_value(
                &mut out,
                REPLICATION_PEERS_REJECTED,
                "Supplier peers whose changes this node refuses, because one of the two missed changes for too long.",
                &peers.rejected,
            );
        }
        write_states(
            &mut out,
            MAINTENANCE_STATE,
            "1 for the maintenance state of this node, 0 for the others.",
            MAINTENANCE_STATES
                .iter()
                .map(|state| (maintenance_label(*state), *state == maintenance)),
        );
        let last_success = self
            .time_bounded_check_last_success_ms
            .load(Ordering::Relaxed);
        write_value(
            &mut out,
            TIME_BOUNDED_CHECK_LAST_SUCCESS,
            "Unix time of the last successful check of the time-bounded memberships, 0 before the first one.",
            &timestamp_value((last_success != 0).then(|| Duration::from_millis(last_success))),
        );
        // Left out while unknown, as 0 would say that all is well.
        let missing = self.protecting_groups_missing.load(Ordering::Relaxed);
        if missing != NOT_CHECKED {
            write_value(
                &mut out,
                PROTECTING_GROUPS_MISSING,
                "Built-in groups that protect others and are missing. The log names them.",
                &missing,
            );
            let last_restore = self
                .protecting_groups_last_restore_ms
                .load(Ordering::Relaxed);
            write_value(
                &mut out,
                PROTECTING_GROUPS_LAST_RESTORE,
                "Unix time when this process last restored a built-in group that protects others, 0 if it never did.",
                &timestamp_value((last_restore != 0).then(|| Duration::from_millis(last_restore))),
            );
            write_value(
                &mut out,
                BUILTIN_GROUPS_IN_CONFLICT,
                "Built-in groups that are in the recycle bin because of a conflict between servers.",
                &self.builtin_groups_in_conflict.load(Ordering::Relaxed),
            );
        }
        out
    }
}

/// The `# HELP` and `# TYPE` lines of the gauge `name`.
fn write_header(out: &mut String, name: &str, help: &str) {
    // Writing to a String never fails.
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} gauge");
}

fn write_value(out: &mut String, name: &str, help: &str, value: &dyn Display) {
    write_header(out, name, help);
    let _ = writeln!(out, "{name} {value}");
}

/// A gauge with one sample per state: 1 for the current one.
fn write_states<L: Display>(
    out: &mut String,
    name: &str,
    help: &str,
    states: impl Iterator<Item = (L, bool)>,
) {
    write_header(out, name, help);
    for (state, current) in states {
        let _ = writeln!(out, "{name}{{state=\"{state}\"}} {}", u8::from(current));
    }
}

#[cfg(test)]
mod tests {
    use kubidmd_lib::status::ReplicationStartup;

    use super::*;

    const PEER_1: &str = "repl://peer1.example.com:8444";
    const PEER_2: &str = "repl://peer2.example.com:8444";
    const T0: u64 = 1_000;
    // A 10 second poll interval: stale after 40 seconds, failed after 200 seconds.
    const INTERVAL: Duration = Duration::from_secs(10);
    const STALE: u64 = 40;
    const FAILED: u64 = 200;

    /// A node that pulls from two supplier peers.
    fn replica(automatic_refresh: bool, has_synced: bool) -> NodeMetrics {
        let tracker = ReplicationStateTracker::new();
        tracker.mark_startup_complete(
            Some(ReplicationStartup {
                supplier_peers: vec![PEER_1.to_string(), PEER_2.to_string()],
                automatic_refresh,
                poll_interval: INTERVAL,
                has_synced,
                sync_evidence: has_synced,
            }),
            T0,
        );
        NodeMetrics::new(tracker)
    }

    fn unreplicated() -> NodeMetrics {
        let tracker = ReplicationStateTracker::new();
        tracker.mark_startup_complete(None, T0);
        NodeMetrics::new(tracker)
    }

    /// The value of the sample `series` of `text`, None when it is missing.
    fn sample<'a>(text: &'a str, series: &str) -> Option<&'a str> {
        text.lines()
            .filter_map(|line| line.strip_prefix(series))
            .find_map(|rest| rest.strip_prefix(' '))
    }

    /// The states of the gauge `name` that are 1, after checking that it has all six.
    fn current_states<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
        let prefix = format!("{name}{{state=\"");
        let samples: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix))
            .collect();
        assert_eq!(samples.len(), 6, "{text}");
        samples
            .into_iter()
            .filter_map(|sample| sample.strip_suffix("\"} 1"))
            .collect()
    }

    fn assert_replication_state(metrics: &NodeMetrics, now: u64, state: &str) {
        let text = metrics.render_at(now, MaintenanceState::Serving);
        assert_eq!(current_states(&text, REPLICATION_STATE), [state], "{text}");
    }

    #[test]
    fn the_text_of_a_node_without_replication() {
        let text = unreplicated().render_at(T0, MaintenanceState::Serving);
        assert_eq!(
            text,
            "\
# HELP kubidm_replication_state 1 for the replication state of this node, 0 for the others.
# TYPE kubidm_replication_state gauge
kubidm_replication_state{state=\"healthy\"} 1
kubidm_replication_state{state=\"catching_up\"} 0
kubidm_replication_state{state=\"degraded\"} 0
kubidm_replication_state{state=\"refresh_required\"} 0
kubidm_replication_state{state=\"refreshing\"} 0
kubidm_replication_state{state=\"failed\"} 0
# HELP kubidm_replication_peers Replication supplier peers this node pulls from.
# TYPE kubidm_replication_peers gauge
kubidm_replication_peers 0
# HELP kubidm_replication_peers_stale Supplier peers without a successful sync within the stale window.
# TYPE kubidm_replication_peers_stale gauge
kubidm_replication_peers_stale 0
# HELP kubidm_replication_peers_foreign Supplier peers that answered from another domain and need an operator.
# TYPE kubidm_replication_peers_foreign gauge
kubidm_replication_peers_foreign 0
# HELP kubidm_replication_peers_refusing Supplier peers that refuse to send their changes and need an operator.
# TYPE kubidm_replication_peers_refusing gauge
kubidm_replication_peers_refusing 0
# HELP kubidm_replication_peers_rejected Supplier peers whose changes this node refuses, because one of the two missed changes for too long.
# TYPE kubidm_replication_peers_rejected gauge
kubidm_replication_peers_rejected 0
# HELP kubidm_maintenance_state 1 for the maintenance state of this node, 0 for the others.
# TYPE kubidm_maintenance_state gauge
kubidm_maintenance_state{state=\"serving\"} 1
kubidm_maintenance_state{state=\"draining\"} 0
kubidm_maintenance_state{state=\"fenced\"} 0
kubidm_maintenance_state{state=\"maintenance\"} 0
kubidm_maintenance_state{state=\"recovering\"} 0
kubidm_maintenance_state{state=\"failed\"} 0
# HELP kubidm_time_bounded_check_last_success_timestamp_seconds Unix time of the last successful check of the time-bounded memberships, 0 before the first one.
# TYPE kubidm_time_bounded_check_last_success_timestamp_seconds gauge
kubidm_time_bounded_check_last_success_timestamp_seconds 0
"
        );
    }

    #[test]
    fn every_replication_state_is_reported() {
        assert_replication_state(&replica(false, true), T0, "healthy");
        assert_replication_state(&replica(true, false), T0, "catching_up");
        assert_replication_state(&replica(true, true), T0 + STALE, "degraded");

        let metrics = replica(true, true);
        metrics.tracker.notify_replication_refresh_required(PEER_1);
        assert_replication_state(&metrics, T0, "refresh_required");
        metrics.tracker.notify_replication_refresh_started();
        assert_replication_state(&metrics, T0, "refreshing");

        let metrics = replica(true, true);
        for now in (T0..=T0 + FAILED).step_by(20) {
            metrics
                .tracker
                .notify_replication_apply_failure(PEER_1, now);
        }
        assert_replication_state(&metrics, T0 + FAILED, "failed");

        // A supplier that refuses to send its changes is no success.
        let metrics = replica(true, true);
        metrics
            .tracker
            .notify_replication_refused(PEER_1, T0 + STALE);
        assert_replication_state(&metrics, T0 + STALE, "degraded");

        // Nor is one whose changes are refused.
        for err in [
            OperationError::ReplSupplierOutdated,
            OperationError::ReplChangesMissed,
        ] {
            let metrics = replica(true, true);
            for now in (T0..=T0 + 2 * FAILED).step_by(20) {
                metrics
                    .tracker
                    .notify_replication_not_applied(PEER_1, &err, now);
            }
            assert_replication_state(&metrics, T0 + 2 * FAILED, "degraded");
        }
    }

    #[test]
    fn every_maintenance_state_is_reported() {
        let metrics = unreplicated();
        for state in MAINTENANCE_STATES {
            let text = metrics.render_at(T0, state);
            assert_eq!(
                current_states(&text, MAINTENANCE_STATE),
                [maintenance_label(state)],
                "{text}"
            );
        }
    }

    #[test]
    fn the_peers_are_counted_and_never_named() {
        let metrics = replica(true, true);
        let count = |text: &str| {
            [
                REPLICATION_PEERS,
                REPLICATION_PEERS_STALE,
                REPLICATION_PEERS_FOREIGN,
                REPLICATION_PEERS_REFUSING,
                REPLICATION_PEERS_REJECTED,
            ]
            .map(|name| sample(text, name).map(str::to_string))
        };
        let expect = |values: [&str; 5]| values.map(|value| Some(value.to_string()));

        let text = metrics.render_at(T0, MaintenanceState::Serving);
        assert_eq!(count(&text), expect(["2", "0", "0", "0", "0"]), "{text}");

        // One peer synced, the other went stale.
        metrics
            .tracker
            .notify_replication_incremental_success(PEER_1, T0 + STALE);
        let text = metrics.render_at(T0 + STALE, MaintenanceState::Serving);
        assert_eq!(count(&text), expect(["2", "1", "0", "0", "0"]), "{text}");

        // It answers from another domain: it is foreign, and still stale.
        metrics
            .tracker
            .notify_replication_domain_mismatch(PEER_2, T0 + STALE);
        let text = metrics.render_at(T0 + STALE, MaintenanceState::Serving);
        assert_eq!(count(&text), expect(["2", "1", "1", "0", "0"]), "{text}");

        // Both are stale by now. It refuses, which replaces the other domain: one of two,
        // then both.
        let later = T0 + 2 * STALE;
        metrics.tracker.notify_replication_refused(PEER_2, later);
        let text = metrics.render_at(later, MaintenanceState::Serving);
        assert_eq!(count(&text), expect(["2", "2", "0", "1", "0"]), "{text}");
        metrics.tracker.notify_replication_refused(PEER_1, later);
        let text = metrics.render_at(later, MaintenanceState::Serving);
        assert_eq!(count(&text), expect(["2", "2", "0", "2", "0"]), "{text}");

        // This node refuses the changes of one of them: that one no longer counts as refusing.
        metrics.tracker.notify_replication_not_applied(
            PEER_1,
            &OperationError::ReplSupplierOutdated,
            later,
        );
        let text = metrics.render_at(later, MaintenanceState::Serving);
        assert_eq!(count(&text), expect(["2", "2", "0", "1", "1"]), "{text}");

        // A good pull from it clears it.
        metrics
            .tracker
            .notify_replication_incremental_success(PEER_1, later);
        let text = metrics.render_at(later, MaintenanceState::Serving);
        assert_eq!(count(&text), expect(["2", "1", "0", "1", "0"]), "{text}");

        assert!(!text.contains("example.com"), "{text}");
        assert!(!text.contains("repl://"), "{text}");
    }

    #[test]
    fn a_failed_time_bounded_check_does_not_move_the_timestamp() {
        let metrics = unreplicated();
        let timestamp = || {
            let text = metrics.render_at(T0, MaintenanceState::Serving);
            sample(&text, TIME_BOUNDED_CHECK_LAST_SUCCESS).map(str::to_string)
        };

        metrics.record_time_bounded_check(
            &Err(OperationError::DatabaseLockAcquisitionTimeout),
            Duration::from_secs(50),
        );
        assert_eq!(timestamp().as_deref(), Some("0"));

        metrics.record_time_bounded_check(&Ok(()), Duration::from_millis(100_250));
        assert_eq!(timestamp().as_deref(), Some("100.250"));

        metrics.record_time_bounded_check(
            &Err(OperationError::MT0001NodeInMaintenance),
            Duration::from_secs(200),
        );
        assert_eq!(timestamp().as_deref(), Some("100.250"));
    }

    #[test]
    fn the_missing_protecting_groups_are_counted_once_known() {
        let metrics = unreplicated();
        let values = || {
            let text = metrics.render_at(T0, MaintenanceState::Serving);
            [
                PROTECTING_GROUPS_MISSING,
                PROTECTING_GROUPS_LAST_RESTORE,
                BUILTIN_GROUPS_IN_CONFLICT,
            ]
            .map(|name| sample(&text, name).map(str::to_string))
        };
        let expect = |values: [&str; 3]| values.map(|value| Some(value.to_string()));
        let check = |missing, restored| {
            Ok(ProtectingGroupsCheck {
                missing,
                restored,
                in_conflict: 1,
            })
        };
        let failed = Err(OperationError::DatabaseLockAcquisitionTimeout);

        let time = Duration::from_secs;

        metrics.record_protecting_groups(&failed, time(50));
        assert_eq!(values(), [None, None, None]);
        metrics.record_protecting_groups(&check(2, 0), time(60));
        assert_eq!(values(), expect(["2", "0", "1"]));
        metrics.record_protecting_groups(&failed, time(70));
        assert_eq!(values(), expect(["2", "0", "1"]));
        metrics.record_protecting_groups(&check(0, 2), time(80));
        metrics.record_protecting_groups(&check(0, 0), time(90));
        assert_eq!(values(), expect(["0", "80.000", "1"]));
    }
}
