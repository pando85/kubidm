//! This contains scheduled tasks/interval tasks that are run inside of the server on a schedule
//! as background operations.

use std::{fs, future::Future, path::Path, str::FromStr, sync::Arc};

use chrono::{DateTime, Utc};
use cron::Schedule;
use jiff::{tz::TimeZone, Timestamp};

use tokio::{
    sync::broadcast,
    task::JoinHandle,
    time::{interval, interval_at, sleep, Duration, Instant, MissedTickBehavior},
};

use crate::backup::metrics::{seed_from_backups, BackupDestination, BackupMetrics};
use crate::backup::online::OnlineBackupJob;
use crate::backup::pitr::PitrArchive;
use crate::backup::verify::BackupVerifyJob;
use crate::backup::{region_is_healthy, RegionSyncOutcome, S3BackupError, S3ClientWrapper};
use crate::config::{Configuration, OnlineBackup, ServerRole};
use crate::https::node_metrics::NodeMetrics;
use crate::{CoreAction, TaskName};

use crate::actors::{QueryServerReadV1, QueryServerWriteV1};
use kubidm_proto::backup::{ReplicationConfig, S3Config};
use kubidmd_lib::constants::{
    PROTECTING_GROUPS_CHECK_FREQUENCY, PROTECTING_GROUPS_SUPPLIER_WAIT, PURGE_FREQUENCY,
    TIME_BOUNDED_REFRESH_FREQUENCY,
};
use kubidmd_lib::event::{
    ApprovalSweepEvent, PurgeDeleteAfterEvent, PurgeRecycledEvent, PurgeTombstoneEvent,
    RefreshTimeBoundedMembershipEvent,
};
use kubidmd_lib::prelude::duration_from_epoch_now;
use kubidmd_lib::server::builtin_missing::{ProtectionRestore, ProtectionWatch};
use kubidmd_lib::status::{tracker_now, ReplicationStateTracker};

/// Kubidm: whether this server may restore the built-in groups that protect others.
#[derive(Debug, Clone)]
pub(crate) struct ProtectionGate {
    is_read_only: bool,
    has_suppliers: bool,
    tracker: ReplicationStateTracker,
}

impl ProtectionGate {
    pub fn new(config: &Configuration, tracker: ReplicationStateTracker) -> Self {
        Self {
            is_read_only: config.role == ServerRole::ReadOnlyReplica,
            has_suppliers: config
                .repl_config
                .as_ref()
                .is_some_and(crate::repl::has_suppliers),
            tracker,
        }
    }

    pub fn current(&self) -> ProtectionRestore {
        if self.is_read_only {
            ProtectionRestore::ReadOnlyReplica
        } else if self.has_suppliers
            && !self
                .tracker
                .has_recent_changes(PROTECTING_GROUPS_SUPPLIER_WAIT, tracker_now())
        {
            ProtectionRestore::NotReplicated
        } else {
            ProtectionRestore::Allowed
        }
    }
}

pub(crate) struct IntervalActor;

impl IntervalActor {
    pub fn start(
        server: &'static QueryServerWriteV1,
        mut rx: broadcast::Receiver<CoreAction>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut inter = interval(Duration::from_secs(PURGE_FREQUENCY));
            inter.set_missed_tick_behavior(MissedTickBehavior::Skip);

            loop {
                server
                    .handle_purgetombstoneevent(PurgeTombstoneEvent::new())
                    .await;
                server
                    .handle_purgerecycledevent(PurgeRecycledEvent::new())
                    .await;
                server
                    .handle_purge_delete_after_event(PurgeDeleteAfterEvent::new())
                    .await;
                // A failure is logged by the handler, and the next run retries.
                let _ = server
                    .handle_refresh_time_bounded_membership_event(
                        RefreshTimeBoundedMembershipEvent::new(),
                    )
                    .await;
                server
                    .handle_approval_sweep_event(ApprovalSweepEvent::new())
                    .await;
                if let Err(err) = server
                    .handle_access_review_sweep_at(duration_from_epoch_now())
                    .await
                {
                    warn!(
                        ?err,
                        "Unable to run the access review tasks, will retry later"
                    );
                }

                tokio::select! {
                    Ok(action) = rx.recv() => {
                        match action {
                            CoreAction::Shutdown => break,
                            CoreAction::Reload => continue,
                        }
                    }
                    _ = inter.tick() => {
                        // Next iter.
                        continue
                    }
                }
            }

            info!("Stopped {}", super::TaskName::IntervalActor);
        })
    }

    /// Kubidm: apply time-bounded grants that start or expire as soon as they do. Every
    /// second this checks in a read transaction whether a grant boundary has passed, and
    /// only then opens a write transaction to refresh memberof, so that an expired grant
    /// stops granting membership within about a second instead of at the next purge
    /// interval. The purge interval still runs the refresh as a safety net.
    ///
    /// `metrics` records when this check last succeeded. The safety net does not, so that it
    /// can't hide that this task stopped working.
    pub fn start_time_bounded_refresh(
        server: &'static QueryServerWriteV1,
        metrics: Arc<NodeMetrics>,
        mut rx: broadcast::Receiver<CoreAction>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut inter = interval(Duration::from_secs(TIME_BOUNDED_REFRESH_FREQUENCY));
            inter.set_missed_tick_behavior(MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    Ok(action) = rx.recv() => {
                        match action {
                            CoreAction::Shutdown => break,
                            CoreAction::Reload => continue,
                        }
                    }
                    _ = inter.tick() => {
                        let outcome = server.handle_time_bounded_refresh_tick().await;
                        metrics.record_time_bounded_check(&outcome, duration_from_epoch_now());
                    }
                }
            }

            info!("Stopped {}", super::TaskName::TimeBoundedRefresh);
        })
    }

    /// Kubidm: check the built-in groups that protect others, restore them from the recycle
    /// bin if `gate` allows it, and record the result in `metrics`. The first check ends before
    /// this returns. On a server without replication suppliers it already restores them, so
    /// that it accepts no connections before that was tried.
    pub async fn start_protecting_groups_check(
        server: &'static QueryServerWriteV1,
        metrics: Arc<NodeMetrics>,
        gate: ProtectionGate,
        mut rx: broadcast::Receiver<CoreAction>,
    ) -> tokio::task::JoinHandle<()> {
        let mut watch = ProtectionWatch::default();
        check_protecting_groups(server, &metrics, &mut watch, &gate).await;

        tokio::spawn(async move {
            let period = Duration::from_secs(PROTECTING_GROUPS_CHECK_FREQUENCY);
            let mut inter = interval_at(Instant::now() + period, period);
            inter.set_missed_tick_behavior(MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    Ok(action) = rx.recv() => {
                        match action {
                            CoreAction::Shutdown => break,
                            CoreAction::Reload => continue,
                        }
                    }
                    _ = inter.tick() => {
                        check_protecting_groups(server, &metrics, &mut watch, &gate).await;
                    }
                }
            }

            info!("Stopped {}", super::TaskName::ProtectingGroupsCheck);
        })
    }

    /// Start the scheduled online backup and, when the S3 configuration enables
    /// cross-region replication, the replication health monitor next to it. Returns the
    /// handles of the started tasks.
    // Allow this because result is the only way to map and ? to bubble up, but we aren't
    // returning an op-error here because this is in early start up.
    #[allow(clippy::result_unit_err)]
    pub fn start_online_backup(
        server: &'static QueryServerReadV1,
        online_backup_config: &OnlineBackup,
        pitr_archive: Option<Arc<PitrArchive>>,
        metrics: Arc<BackupMetrics>,
        backup_lock: Arc<tokio::sync::Mutex<()>>,
        rx: broadcast::Receiver<CoreAction>,
    ) -> Result<Vec<(TaskName, JoinHandle<()>)>, ()> {
        let outpath = online_backup_config.path.to_owned();
        let has_local_path = outpath.is_some();
        let has_s3_config = online_backup_config.s3.is_some();

        if !has_local_path && !has_s3_config {
            error!("Online backup output path is not set and S3 is not configured.");
            return Err(());
        }

        let cron_expr =
            parse_backup_schedule(&online_backup_config.schedule).map_err(|reason| {
                error!("Online backup schedule error: {reason}");
            })?;
        info!("Online backup schedule parsed as: {}", cron_expr);

        // Output path handling - only for local backups
        if let Some(ref path) = outpath {
            let op = Path::new(path);

            // does the path exist and is a directory?
            if !op.exists() {
                info!(
                    "Online backup output folder '{}' does not exist, trying to create it.",
                    path.display()
                );
                fs::create_dir_all(path).map_err(|e| {
                    error!(
                        "Online backup failed to create output directory '{}': {}",
                        path.display(),
                        e
                    )
                })?;
            }

            if !op.is_dir() {
                error!("Online backup output '{}' is not a directory or we are missing permissions to access it.", path.display());
                return Err(());
            }
        }

        let job = OnlineBackupJob::from_config(
            online_backup_config,
            pitr_archive,
            metrics.clone(),
            backup_lock,
        );
        let s3_config = online_backup_config.s3.clone();

        let mut handles = Vec::with_capacity(2);

        // The replication monitor is a separate task with its own shutdown receiver. It is
        // the only place that retries the copies to a region: the backup run makes a single
        // attempt per region and never waits for one.
        if let Some(replication) = s3_config
            .as_ref()
            .and_then(|s3| s3.replication.clone())
            .filter(|replication| replication.enabled)
        {
            if let Some(s3_cfg) = &s3_config {
                handles.push((
                    TaskName::BackupReplicationMonitor,
                    Self::start_replication_monitor(
                        s3_cfg.clone(),
                        replication,
                        metrics,
                        rx.resubscribe(),
                    ),
                ));
            }
        }

        let job = Arc::new(job);
        let handle = spawn_scheduled(TaskName::BackupActor, cron_expr, rx, move || {
            let job = job.clone();
            async move {
                if let Err(err) = job.run(server).await {
                    error!(?err, "An online backup error occurred.");
                }
            }
        });
        handles.push((TaskName::BackupActor, handle));

        Ok(handles)
    }

    /// Every `sync_interval_seconds`, copy to every region the primary backups it misses
    /// or holds a differing copy of, then check the replication health and log a warning
    /// for every region that is still behind or can not be reached. The first run happens
    /// one interval after start up. A run in progress is abandoned on shutdown.
    fn start_replication_monitor(
        s3_config: S3Config,
        replication: ReplicationConfig,
        metrics: Arc<BackupMetrics>,
        mut rx: broadcast::Receiver<CoreAction>,
    ) -> JoinHandle<()> {
        let period = replication_monitor_period(&replication);
        tokio::spawn(async move {
            let mut ticks = interval_at(Instant::now() + period, period);
            ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);

            info!(
                "Backup replication monitor syncs and checks {} region(s) every {}s",
                replication.regions.len(),
                period.as_secs()
            );

            loop {
                tokio::select! {
                    Ok(action) = rx.recv() => {
                        match action {
                            CoreAction::Shutdown => break,
                            CoreAction::Reload => continue,
                        }
                    }
                    _ = ticks.tick() => {
                        let run = sync_and_report_replication(&s3_config, &replication, &metrics);
                        if run_until_shutdown(run, &mut rx).await.is_none() {
                            break;
                        }
                    }
                }
            }
            info!("Stopped {}", TaskName::BackupReplicationMonitor);
        })
    }

    /// Start the task that keeps the backup metrics across restarts: it first takes the
    /// last success of every destination of `online_backup` from the newest backup found
    /// in it (abandoned on shutdown), then writes the state file whenever a timestamp
    /// changes, and once more when the server shuts down.
    pub fn start_backup_metrics(
        metrics: Arc<BackupMetrics>,
        online_backup: OnlineBackup,
        mut rx: broadcast::Receiver<CoreAction>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let seeded = seed_from_backups(&metrics, &online_backup);
            if run_until_shutdown(seeded, &mut rx).await.is_some() {
                loop {
                    tokio::select! {
                        action = rx.recv() => match action {
                            Ok(CoreAction::Shutdown) | Err(broadcast::error::RecvError::Closed) => {
                                break
                            }
                            Ok(CoreAction::Reload) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        },
                        _ = metrics.changed() => metrics.save_state_file().await,
                    }
                }
            }
            metrics.save_state_file().await;
            info!("Stopped {}", TaskName::BackupMetrics);
        })
    }

    /// Start the scheduled full verification of the newest backup, `verify_schedule`. It
    /// is a task of its own, and never runs at the same time as an online backup: the one
    /// that starts second waits for the other. A run that outlasts the gap to the next
    /// scheduled time skips the times that are already past, so runs never overlap. On
    /// shutdown a run in progress is abandoned: the blocking work it handed off stops
    /// before its next step (restore, reindex, boot, consistency checks) and removes its
    /// scratch directories; a process killed before then leaves them for the next start
    /// to remove.
    pub fn start_backup_verification(
        job: Arc<BackupVerifyJob>,
        schedule: Schedule,
        rx: broadcast::Receiver<CoreAction>,
    ) -> JoinHandle<()> {
        info!(
            "Scheduled backup verification schedule parsed as: {}",
            schedule
        );
        spawn_scheduled(TaskName::BackupVerification, schedule, rx, move || {
            let job = job.clone();
            async move {
                job.run().await;
            }
        })
    }
}

async fn check_protecting_groups(
    server: &QueryServerWriteV1,
    metrics: &NodeMetrics,
    watch: &mut ProtectionWatch,
    gate: &ProtectionGate,
) {
    let ct = duration_from_epoch_now();
    let outcome = server
        .handle_protecting_groups_check(watch, gate.current(), ct)
        .await
        .inspect_err(|err| {
            error!(
                ?err,
                "Unable to check the built-in groups that protect others, will retry"
            );
        });
    metrics.record_protecting_groups(&outcome, ct);
}

/// Start the task that runs `run` at every time of `schedule`, until the schedule has no
/// further times or the server shuts down. A run that outlasts the gap to the next
/// scheduled time skips the times that are already past, so runs never overlap. On
/// shutdown a run in progress is abandoned, see [`run_until_shutdown`].
fn spawn_scheduled<F, Fut>(
    task: TaskName,
    schedule: Schedule,
    rx: broadcast::Receiver<CoreAction>,
    run: F,
) -> JoinHandle<()>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    spawn_scheduled_with_clock(task, schedule, rx, Utc::now, run)
}

/// [`spawn_scheduled`], reading the wall clock from `clock`.
fn spawn_scheduled_with_clock<C, F, Fut>(
    task: TaskName,
    schedule: Schedule,
    mut rx: broadcast::Receiver<CoreAction>,
    clock: C,
    mut run: F,
) -> JoinHandle<()>
where
    C: Fn() -> DateTime<Utc> + Send + 'static,
    F: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    tokio::spawn(async move {
        let mut last_run = None;
        loop {
            let now = clock();
            let Some(next_time) = next_backup_time(&schedule, now, last_run) else {
                info!("{task} schedule '{schedule}' has no further runs");
                break;
            };
            let wait = wait_until(next_time, now);
            info!(
                "{task} next run on {}, wait_time = {}s",
                next_time,
                wait.as_secs()
            );

            tokio::select! {
                action = rx.recv() => match action {
                    Ok(CoreAction::Shutdown) | Err(broadcast::error::RecvError::Closed) => {
                        break
                    }
                    // The schedule does not change on a reload: wait for the same run.
                    Ok(CoreAction::Reload) | Err(broadcast::error::RecvError::Lagged(_)) => {
                        continue
                    }
                },
                _ = sleep(wait) => {}
            }

            last_run = Some(next_time);
            if run_until_shutdown(run(), &mut rx).await.is_none() {
                warn!("{task} run abandoned: the server is shutting down");
                break;
            }
        }
        info!("Stopped {task}");
    })
}

/// A cron expression of the `[online_backup]` section in the seven field syntax of the
/// cron crate: a standard five field expression runs at second 0 of any year.
fn normalize_cron_expression(expr: &str) -> String {
    let mut values = expr.split_ascii_whitespace().collect::<Vec<&str>>();
    if values.len() == 5 {
        // we add a 0 element at the beginning to simulate the standard crono syntax which always runs
        // commands at seconds 00
        values.insert(0, "0");
        values.push("*");
    }
    values.join(" ")
}

/// Parse a schedule of the `[online_backup]` section, in the syntax `schedule` documents.
/// Fails when it does not parse or will never run.
pub(crate) fn parse_backup_schedule(expr: &str) -> Result<Schedule, String> {
    let schedule = Schedule::from_str(&normalize_cron_expression(expr)).map_err(|err| {
        format!(
            "'{expr}' is not a valid schedule ({err}); valid formats are \
             `min hour day-of-month month day-of-week`, \
             `sec min hour day-of-month month day-of-week [year]` and @hourly, @daily, \
             @weekly, @monthly or @yearly"
        )
    })?;
    if schedule.upcoming(TimeZone::UTC).next().is_none() {
        return Err(format!("'{expr}' will not match any date"));
    }
    Ok(schedule)
}

/// Drive `run` to completion unless the server shuts down first, in which case `run` is
/// dropped and None is returned. A reload does not interrupt it.
///
/// The backup actor and the replication monitor run their work through this so that a
/// shutdown never waits for a backup, an upload or a region copy in progress: the
/// shutdown has to reach the final WAL archive synchronisation before the service
/// manager's stop timeout. Blocking work already handed to the blocking thread pool
/// finishes on its own.
async fn run_until_shutdown<F: Future>(
    run: F,
    rx: &mut broadcast::Receiver<CoreAction>,
) -> Option<F::Output> {
    tokio::pin!(run);
    loop {
        tokio::select! {
            output = &mut run => return Some(output),
            action = rx.recv() => match action {
                Ok(CoreAction::Shutdown) | Err(broadcast::error::RecvError::Closed) => {
                    return None
                }
                Ok(CoreAction::Reload) | Err(broadcast::error::RecvError::Lagged(_)) => {}
            },
        }
    }
}

/// The next scheduled backup: the first time of `schedule` after `now`, and after
/// `last_run`, the time of the previous run, when there was one.
///
/// It is computed from the current time on every iteration rather than taken from an
/// iterator built once, so a run that outlasted the gap to the next scheduled time skips
/// the times that are already past instead of falling behind for good. Starting after
/// `last_run` as well means a wall clock that lags the timer slightly can never run the
/// same scheduled time twice.
fn next_backup_time(
    schedule: &Schedule,
    now: DateTime<Utc>,
    last_run: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    let from = last_run.map_or(now, |last_run| last_run.max(now));
    next_after(schedule, from)
}

/// The first time of `schedule` after `after`, in UTC. The cron crate works with jiff times,
/// the server with chrono ones.
pub(crate) fn next_after(schedule: &Schedule, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
    // Schedules run on whole seconds, so the fraction of `after` changes nothing.
    let after = Timestamp::from_second(after.timestamp()).ok()?;
    let next = schedule
        .after(after.to_zoned_datetime(TimeZone::UTC))
        .next()?;
    DateTime::from_timestamp(next.timestamp().as_second(), 0)
}

/// How long to wait from `now` until `next_time`: zero when it is already past.
fn wait_until(next_time: DateTime<Utc>, now: DateTime<Utc>) -> Duration {
    (next_time - now).to_std().unwrap_or(Duration::ZERO)
}

/// The period of the replication health monitor. The configuration rejects a zero
/// interval, but a zero period would panic in `interval_at`, so it is clamped here too.
fn replication_monitor_period(replication: &ReplicationConfig) -> Duration {
    Duration::from_secs(replication.sync_interval_seconds.max(1))
}

/// One run of the replication monitor: copy what every region misses and report the
/// resulting health, a warning per unhealthy region and an info line per healthy one.
/// Never fails; a primary that can not be listed is a warning too.
async fn sync_and_report_replication(
    s3_config: &S3Config,
    replication: &ReplicationConfig,
    metrics: &BackupMetrics,
) {
    let client = match S3ClientWrapper::new(s3_config.clone()).await {
        Ok(client) => client,
        Err(err) => {
            warn!(
                "Backup replication sync skipped: unable to create the S3 client: {}",
                err
            );
            return;
        }
    };

    // One comparison per region serves both the copies and the health report, and every
    // region client is built once per run.
    let now = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let report = match client
        .sync_and_check_replication(replication, Some(&now))
        .await
    {
        Ok(report) => report,
        Err(err) => {
            warn!(
                "Backup replication sync skipped: unable to list the primary backups in {}: {}",
                client.location(),
                err
            );
            return;
        }
    };

    record_region_syncs(metrics, &report.synced, duration_from_epoch_now());

    for (region, result) in &report.synced {
        match result {
            Ok(outcome) => {
                if !outcome.copied.is_empty() {
                    info!(
                        "Backup replication sync copied {} backup(s) to region {}: {}",
                        outcome.copied.len(),
                        region,
                        outcome.copied.join(", ")
                    );
                }
                for (key, err) in &outcome.failed {
                    warn!(
                        "Backup replication sync failed to copy {} to region {}: {}",
                        key, region, err
                    );
                }
            }
            Err(err) => warn!(
                "Backup replication sync skipped region {}: unable to list it: {}",
                region, err
            ),
        }
    }

    let health = report.health;
    for region in &health.regions {
        if region_is_healthy(region) {
            info!(
                "Backup replication to region {} (bucket {}) is healthy: {} backups replicated, \
                 newest {}",
                region.region,
                region.bucket,
                region.backups_replicated,
                region.last_sync_backup_id.as_deref().unwrap_or("none")
            );
        } else {
            warn!(
                "Backup replication to region {} (bucket {}) is unhealthy: {}; {} backups \
                 pending, lag {}",
                region.region,
                region.bucket,
                region.status,
                region.pending_backups,
                region
                    .lag_seconds
                    .map(|lag| format!("{lag}s"))
                    .unwrap_or_else(|| "unknown".to_string())
            );
        }
    }

    if health.unhealthy_regions > 0 {
        warn!(
            "Backup replication health: {} ({} regions healthy, {} unhealthy, max lag {}s)",
            health.overall_status,
            health.healthy_regions,
            health.unhealthy_regions,
            health.max_lag_seconds
        );
    } else {
        info!(
            "Backup replication health: {} ({} regions healthy, max lag {}s)",
            health.overall_status, health.healthy_regions, health.max_lag_seconds
        );
    }
}

/// Record in `metrics` what a replication sync did in every region at `now`. A copy is a
/// backup stored in the region, as the copy of the backup run is; a copy that failed, or a
/// region that could not be listed, is a failed one. A region that missed nothing is left
/// as it is.
fn record_region_syncs(
    metrics: &BackupMetrics,
    synced: &[(String, Result<RegionSyncOutcome, S3BackupError>)],
    now: Duration,
) {
    for (region, result) in synced {
        let destination = BackupDestination::S3Region(region.clone());
        match result {
            Ok(outcome) if !outcome.failed.is_empty() => metrics.backup_failed(&destination, now),
            Ok(outcome) if !outcome.copied.is_empty() => {
                metrics.backup_succeeded(&destination, now)
            }
            Ok(_) => {}
            Err(_) => metrics.backup_failed(&destination, now),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(hour: u32, minute: u32, second: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, hour, minute, second)
            .single()
            .expect("valid time")
    }

    #[test]
    fn next_backup_time_skips_times_a_long_run_overran() {
        // Every five minutes.
        let schedule = Schedule::from_str("0 */5 * * * * *").expect("schedule");

        // The run scheduled at 10:00 took seven minutes, so 10:05 is already past. The
        // next run is 10:10, three minutes away, not 10:05 with a negative wait.
        let next = next_backup_time(&schedule, at(10, 7, 0), Some(at(10, 0, 0)));
        assert_eq!(next, Some(at(10, 10, 0)));
        assert_eq!(
            wait_until(at(10, 10, 0), at(10, 7, 0)),
            Duration::from_secs(180)
        );
    }

    #[test]
    fn next_backup_time_never_repeats_the_last_run() {
        let schedule = Schedule::from_str("0 */5 * * * * *").expect("schedule");

        // The timer fired a little before the wall clock reached 10:05.
        let next = next_backup_time(&schedule, at(10, 4, 59), Some(at(10, 5, 0)));
        assert_eq!(next, Some(at(10, 10, 0)));

        // Without a previous run the next time after now is taken.
        assert_eq!(
            next_backup_time(&schedule, at(10, 4, 59), None),
            Some(at(10, 5, 0))
        );
    }

    #[test]
    fn next_backup_time_is_stable_across_a_reload() {
        // A reload re-enters the wait: the same pending run must still be the next one.
        let schedule = Schedule::from_str("0 0 22 * * * *").expect("schedule");
        let before = next_backup_time(&schedule, at(9, 0, 0), Some(at(8, 0, 0)));
        let after_reload = next_backup_time(&schedule, at(9, 30, 0), Some(at(8, 0, 0)));
        assert_eq!(before, Some(at(22, 0, 0)));
        assert_eq!(after_reload, before);
    }

    #[tokio::test]
    async fn run_until_shutdown_abandons_the_run_on_shutdown() {
        let (tx, mut rx) = broadcast::channel(4);
        let run = async {
            // A backup stuck on an unreachable region.
            std::future::pending::<()>().await;
            "finished"
        };
        let sender = tokio::spawn(async move {
            tx.send(CoreAction::Reload).expect("send reload");
            tx.send(CoreAction::Shutdown).expect("send shutdown");
            tx
        });
        let outcome =
            tokio::time::timeout(Duration::from_secs(10), run_until_shutdown(run, &mut rx))
                .await
                .expect("a shutdown must not wait for the run");
        assert_eq!(outcome, None);
        drop(sender.await.expect("sender"));
    }

    #[tokio::test]
    async fn run_until_shutdown_completes_the_run_across_a_reload() {
        let (tx, mut rx) = broadcast::channel(4);
        tx.send(CoreAction::Reload).expect("send reload");
        let run = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            "finished"
        };
        assert_eq!(run_until_shutdown(run, &mut rx).await, Some("finished"));

        // A closed channel means the server is gone.
        drop(tx);
        let run = std::future::pending::<()>();
        assert_eq!(run_until_shutdown(run, &mut rx).await, None);
    }

    #[test]
    fn backup_schedules_accept_the_standard_and_the_extended_syntax() {
        assert_eq!(
            normalize_cron_expression("00 22 * * *"),
            "0 00 22 * * * *".to_string()
        );
        assert_eq!(normalize_cron_expression("@daily"), "@daily");
        assert_eq!(
            normalize_cron_expression("1 2 3 * * Mon *"),
            "1 2 3 * * Mon *"
        );
        assert_eq!(
            normalize_cron_expression(" 1  2 3 * * Mon * "),
            "1 2 3 * * Mon *"
        );

        let standard = parse_backup_schedule("30 3 * * *").expect("standard syntax");
        assert_eq!(
            next_backup_time(&standard, at(1, 0, 0), None),
            Some(at(3, 30, 0))
        );
        assert!(parse_backup_schedule("@hourly").is_ok());
        assert!(parse_backup_schedule("* * * * * * *").is_ok());

        let err = parse_backup_schedule("now and then").expect_err("not a schedule");
        assert!(err.contains("valid formats"), "{err}");
        let err = parse_backup_schedule("0 0 0 1 1 * 2001").expect_err("in the past");
        assert!(err.contains("will not match any date"), "{err}");
    }

    /// The next run of every kind of expression an operator may have in `server.toml`.
    #[test]
    fn backup_schedules_run_at_the_expected_times() {
        let utc = |year, month, day, hour, minute, second| {
            Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
                .single()
                .expect("valid time")
        };
        // A Thursday.
        let now = utc(2026, 1, 1, 10, 0, 0);

        for (expr, expected) in [
            ("@hourly", utc(2026, 1, 1, 11, 0, 0)),
            ("@daily", utc(2026, 1, 2, 0, 0, 0)),
            ("@weekly", utc(2026, 1, 4, 0, 0, 0)),
            ("@monthly", utc(2026, 2, 1, 0, 0, 0)),
            ("@yearly", utc(2027, 1, 1, 0, 0, 0)),
            // Five fields: minute, hour, day of month, month, day of week.
            ("00 22 * * *", utc(2026, 1, 1, 22, 0, 0)),
            ("03 */6 * * *", utc(2026, 1, 1, 12, 3, 0)),
            ("0 0 29 2 *", utc(2028, 2, 29, 0, 0, 0)),
            // The day of week counts from 1, which is Sunday, to 7.
            ("0 3 * * 1", utc(2026, 1, 4, 3, 0, 0)),
            ("0 3 * * 7", utc(2026, 1, 3, 3, 0, 0)),
            ("0 3 * * Mon", utc(2026, 1, 5, 3, 0, 0)),
            ("0 3 * * Mon-Fri", utc(2026, 1, 2, 3, 0, 0)),
            ("0 3 * * Sat,Sun", utc(2026, 1, 3, 3, 0, 0)),
            // A day of month and a day of week must both match.
            ("0 3 4 * Mon", utc(2026, 5, 4, 3, 0, 0)),
            // Six fields start with the second, a seventh is the year.
            ("30 15 4 * * *", utc(2026, 1, 2, 4, 15, 30)),
            ("3 2 1 * * Mon *", utc(2026, 1, 5, 1, 2, 3)),
            ("1 2 3 5 12 * 2027", utc(2027, 12, 5, 3, 2, 1)),
        ] {
            let schedule = parse_backup_schedule(expr).expect(expr);
            assert_eq!(
                next_backup_time(&schedule, now, None),
                Some(expected),
                "{expr}"
            );
        }

        // Sunday is not 0.
        for expr in ["0 3 * * 0", "0 3 * * 8", "*/0 * * * *", "0 3 * *"] {
            assert!(parse_backup_schedule(expr).is_err(), "{expr}");
        }

        // A time is after `now` by any fraction of a second, never equal to it.
        let schedule = parse_backup_schedule("00 22 * * *").expect("schedule");
        let half = chrono::Duration::milliseconds(500);
        let due = utc(2026, 1, 1, 22, 0, 0);
        assert_eq!(next_after(&schedule, due - half), Some(due));
        let tomorrow = utc(2026, 1, 2, 22, 0, 0);
        assert_eq!(next_after(&schedule, due), Some(tomorrow));
        assert_eq!(next_after(&schedule, due + half), Some(tomorrow));
    }

    #[test]
    fn replication_syncs_record_the_regions_they_copied_to() {
        let metrics = BackupMetrics::new(None);
        let outcome = |copied: &[&str], failed: &[&str]| RegionSyncOutcome {
            copied: copied.iter().map(|key| key.to_string()).collect(),
            failed: failed
                .iter()
                .map(|key| (key.to_string(), "denied".to_string()))
                .collect(),
        };
        let synced = vec![
            ("copied".to_string(), Ok(outcome(&["backup-a"], &[]))),
            (
                "partial".to_string(),
                Ok(outcome(&["backup-a"], &["backup-b"])),
            ),
            ("current".to_string(), Ok(outcome(&[], &[]))),
            (
                "unreachable".to_string(),
                Err(S3BackupError::SdkError("timeout".to_string())),
            ),
        ];
        record_region_syncs(&metrics, &synced, Duration::from_secs(42));

        let text = metrics.render();
        let success = |region: &str| {
            format!(
                "kubidm_backup_last_success_timestamp_seconds{{destination=\"s3_region\",region=\"{region}\"}}"
            )
        };
        let failures = |region: &str| {
            format!("kubidm_backup_failures_total{{destination=\"s3_region\",region=\"{region}\"}}")
        };
        assert!(
            text.contains(&format!("{} 42.000", success("copied"))),
            "{text}"
        );
        assert!(text.contains(&format!("{} 0", failures("copied"))));
        assert!(text.contains(&format!("{} 0\n", success("partial"))));
        assert!(text.contains(&format!("{} 1", failures("partial"))));
        assert!(text.contains(&format!("{} 1", failures("unreachable"))));
        // A region that was already current saw no event.
        assert!(!text.contains("region=\"current\""));
    }

    /// A wall clock that starts at `start` and follows the tokio clock, so that a test
    /// with paused time drives both.
    fn paused_clock(start: DateTime<Utc>) -> impl Fn() -> DateTime<Utc> + Send + 'static {
        let origin = Instant::now();
        move || {
            start
                + chrono::Duration::from_std(Instant::now() - origin)
                    .expect("elapsed time fits a chrono duration")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn scheduled_runs_fire_on_the_cron_schedule() {
        // The schedule of the configuration, every five minutes, parsed as the backup
        // actor parses it.
        let schedule = parse_backup_schedule("*/5 * * * *").expect("schedule");
        let clock = paused_clock(at(10, 2, 30));
        let (tx, rx) = broadcast::channel(4);
        let runs = Arc::new(std::sync::Mutex::new(Vec::new()));

        let recorded = Arc::clone(&runs);
        let run_clock = paused_clock(at(10, 2, 30));
        let handle = spawn_scheduled_with_clock(TaskName::BackupActor, schedule, rx, clock, {
            move || {
                let recorded = Arc::clone(&recorded);
                let started = run_clock();
                async move {
                    let count = {
                        let mut runs = recorded.lock().expect("runs");
                        runs.push(started);
                        runs.len()
                    };
                    // The second run takes seven minutes: it overruns 10:15, which is
                    // skipped rather than run late.
                    if count == 2 {
                        sleep(Duration::from_secs(7 * 60)).await;
                    }
                }
            }
        });

        // A reload does not move the pending run.
        sleep(Duration::from_secs(60)).await;
        tx.send(CoreAction::Reload).expect("reload");

        // Until 10:31.
        sleep(Duration::from_secs(28 * 60 + 30 - 60)).await;
        assert_eq!(
            *runs.lock().expect("runs"),
            vec![
                at(10, 5, 0),
                at(10, 10, 0),
                at(10, 20, 0),
                at(10, 25, 0),
                at(10, 30, 0)
            ]
        );

        // Shutdown stops the task, and nothing runs after it.
        tx.send(CoreAction::Shutdown).expect("shutdown");
        handle.await.expect("the scheduled task stops");
        sleep(Duration::from_secs(3600)).await;
        assert_eq!(runs.lock().expect("runs").len(), 5);
    }

    #[test]
    fn wait_until_a_past_time_is_zero() {
        // The old computation wrapped a negative wait to about 1.8e19 seconds, or
        // overflowed at exactly -1s.
        assert_eq!(wait_until(at(10, 0, 0), at(10, 0, 1)), Duration::ZERO);
        assert_eq!(wait_until(at(10, 0, 0), at(12, 0, 0)), Duration::ZERO);
        assert_eq!(wait_until(at(10, 0, 0), at(10, 0, 0)), Duration::ZERO);
    }

    #[test]
    fn replication_monitor_period_follows_the_sync_interval() {
        let replication = ReplicationConfig {
            sync_interval_seconds: 600,
            ..ReplicationConfig::default()
        };
        assert_eq!(
            replication_monitor_period(&replication),
            Duration::from_secs(600)
        );

        // A zero interval is rejected by the configuration; the monitor never panics on it.
        let replication = ReplicationConfig {
            sync_interval_seconds: 0,
            ..ReplicationConfig::default()
        };
        assert_eq!(
            replication_monitor_period(&replication),
            Duration::from_secs(1)
        );
    }
}
