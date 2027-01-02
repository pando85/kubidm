//! Kubidm: the outbound SCIM provisioning engine.
//!
//! On the provisioning node (`scim_provisioning_node`), a background task keeps every
//! enabled `scim_provisioning_target` up to date. Each second it reads the replication
//! cursor; a target is brought up to date when:
//!
//! - the cursor moved (any replicated write, on any node),
//! - a time boundary passed (a time-bounded membership started or ended, an account
//!   became valid or expired: these change no entry),
//! - a retry is due after a failure,
//! - a full reconcile is due: at start, every reconcile interval, or when an administrator
//!   requested one. A full reconcile lists what the target holds instead of trusting what
//!   was last pushed, so it repairs changes made on the target and missed changes.
//!
//! The desired state is computed in a read transaction on the blocking thread pool, and
//! no transaction is held while the target is called. What each target holds is kept in
//! `<db_path>.scim-provisioning.json`, so that resources pushed before a restart are still
//! known as Kubidm's. Before each request, the engine reads again whether the target still
//! sends, so switching it off, or to a trial, also ends a run that has started. See
//! `book/src/developers/designs/outbound_scim.md`.

mod client;
pub(crate) mod metrics;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use uuid::Uuid;

use self::client::{ScimClient, ScimClientError, ScimResourceType, TOTAL_TIMEOUT};
use self::metrics::ScimProvisioningMetrics;
use crate::actors::{QueryServerReadV1, QueryServerWriteV1};
use crate::CoreAction;
use kubidm_proto::scim_v1::provisioning::{
    ScimEmail, ScimGroupResource, ScimMemberRef, ScimPatchOpKind, ScimPatchOperation,
    ScimPatchRequest, ScimUserResource, SCIM_MEMBER_TYPE_GROUP, SCIM_MEMBER_TYPE_USER,
};
use kubidm_proto::scim_v1::{SCIM_SCHEMA_GROUP, SCIM_SCHEMA_USER};
use kubidmd_lib::audit::{
    AuditActor, AuditEvent, AuditEventType, AuditOutcome, AuditTarget, TargetKind,
};
use kubidmd_lib::prelude::{duration_from_epoch_now, OperationError};
use kubidmd_lib::server::scim_provisioning::{
    plan, ScimChangeCursor, ScimDesiredState, ScimDesiredStates, ScimGroupState, ScimOperation,
    ScimProvisionedGroup, ScimProvisionedUser, ScimTargetConfig, ScimTargetSnapshot, ScimUserState,
};

/// How often the replication cursor is checked.
const TICK: Duration = Duration::from_secs(1);
/// How long the operations of one pass over a target may take. The targets are served one
/// after the other, so one with much to apply must not hold the others back. The next pass
/// goes on where a pass that is cut short stopped.
const OPERATIONS_TIMEOUT: Duration = Duration::from_secs(600);
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// The longest `Retry-After` honoured.
const RETRY_AFTER_MAX: Duration = Duration::from_secs(3600);
/// How often the time of the last success is written when nothing else changed.
const STATUS_SUCCESS_REFRESH: Duration = Duration::from_secs(60);
const STATE_FILE_VERSION: u32 = 1;

/// The path of the state file of the database at `db_path`.
pub(crate) fn state_path(db_path: &Path) -> PathBuf {
    let mut path = db_path.as_os_str().to_owned();
    path.push(".scim-provisioning.json");
    PathBuf::from(path)
}

#[derive(Serialize, Deserialize, Default)]
struct StateFile {
    version: u32,
    #[serde(default)]
    targets: BTreeMap<Uuid, ScimTargetSnapshot>,
}

/// What the engine knows of one target between passes.
struct TargetRuntime {
    snapshot: ScimTargetSnapshot,
    /// The cursor of the last pass.
    cursor: Option<ScimChangeCursor>,
    reconciled_at: Option<Duration>,
    /// The reconcile request handled by the last full reconcile.
    reconcile_request: Option<Uuid>,
    /// The reconcile request of the last pass, also of one that failed.
    tried_request: Option<Uuid>,
    next_boundary: Option<Duration>,
    retry_at: Option<Duration>,
    backoff: Duration,
}

impl TargetRuntime {
    fn new(snapshot: ScimTargetSnapshot) -> Self {
        Self {
            snapshot,
            cursor: None,
            reconciled_at: None,
            reconcile_request: None,
            tried_request: None,
            next_boundary: None,
            retry_at: None,
            backoff: BACKOFF_MIN,
        }
    }

    fn full_reconcile_due(&self, target: &ScimTargetConfig, now: Duration) -> bool {
        match self.reconciled_at {
            None => true,
            Some(at) => {
                now.saturating_sub(at) >= target.reconcile_interval
                    || target.reconcile_request != self.reconcile_request
            }
        }
    }

    fn due(&self, target: &ScimTargetConfig, cursor: &ScimChangeCursor, now: Duration) -> bool {
        if let Some(retry_at) = self.retry_at {
            // Backing off: only a requested reconcile cuts the wait short, and only once.
            return now >= retry_at || target.reconcile_request != self.tried_request;
        }
        self.cursor.as_ref() != Some(cursor)
            || self.next_boundary.is_some_and(|boundary| now >= boundary)
            || self.full_reconcile_due(target, now)
    }

    fn failed(&mut self, now: Duration, err: &ScimClientError) {
        let jitter_ms = u64::try_from(self.backoff.as_millis() / 2).unwrap_or(0);
        let jitter = Duration::from_millis(rand::random_range(0..=jitter_ms));
        let wait =
            (self.backoff + jitter).max(err.retry_after.unwrap_or_default().min(RETRY_AFTER_MAX));
        self.retry_at = Some(now + wait);
        self.backoff = (self.backoff * 2).min(BACKOFF_MAX);
    }

    fn succeeded(&mut self) {
        self.retry_at = None;
        self.backoff = BACKOFF_MIN;
    }

    /// Record the outcome of the pass started at `now`, and when the next one is due.
    fn finished(
        &mut self,
        target: &ScimTargetConfig,
        outcome: &PassOutcome,
        full: bool,
        now: Duration,
    ) {
        if outcome.stopped {
            // The next pass is due as soon as the target is on again. The cursor of this one can
            // have the switch in it already, so it would hide that. What was applied is in the
            // snapshot; a full reconcile is still due, and so is a requested one.
            self.cursor = None;
            return;
        }
        self.tried_request = target.reconcile_request;
        match &outcome.error {
            // Cut short, the target did not fail. The snapshot is complete: it was listed if
            // this was a full reconcile, and has what was applied since. Go on from it, once
            // the other targets had their turn.
            Some(_) if outcome.cut_short => {
                self.succeeded();
                self.retry_at = Some(now + TICK);
            }
            Some(err) => {
                self.failed(now, err);
                return;
            }
            None => {
                self.succeeded();
                // Something was left (a member without a target id yet): go again.
                if outcome.pending > 0 && !target.dry_run {
                    self.retry_at = Some(now + TICK);
                }
            }
        }
        if full {
            self.reconciled_at = Some(now);
            self.reconcile_request = target.reconcile_request;
        }
    }
}

/// The outcome of a pass over a target.
struct PassOutcome {
    applied: usize,
    pending: usize,
    error: Option<ScimClientError>,
    /// The error is only that there was no time left for the pending operations.
    cut_short: bool,
    /// The target was switched or deleted during the pass, which ended there. There is no error,
    /// but the target is not up to date either.
    stopped: bool,
    /// The operations applied, by kind.
    applied_by_kind: BTreeMap<&'static str, usize>,
}

impl PassOutcome {
    fn failed(
        applied_by_kind: BTreeMap<&'static str, usize>,
        pending: usize,
        error: ScimClientError,
    ) -> Self {
        Self {
            applied: applied_by_kind.values().sum(),
            pending,
            error: Some(error),
            cut_short: false,
            stopped: false,
            applied_by_kind,
        }
    }

    /// Why a pass must not go on, by the answer whether its target still sends. Without an answer
    /// it sends nothing more either.
    fn of_check(
        still_sends: Result<bool, OperationError>,
        applied_by_kind: &BTreeMap<&'static str, usize>,
        pending: usize,
    ) -> Option<Self> {
        match still_sends {
            Ok(true) => None,
            Ok(false) => Some(Self {
                applied: applied_by_kind.values().sum(),
                pending,
                error: None,
                cut_short: false,
                stopped: true,
                applied_by_kind: applied_by_kind.clone(),
            }),
            Err(err) => {
                error!(
                    ?err,
                    "Unable to read whether a SCIM provisioning target is still on"
                );
                Some(Self::failed(
                    applied_by_kind.clone(),
                    pending,
                    ScimClientError {
                        status: None,
                        retry_after: None,
                        message: "unable to read whether the target is still on".to_string(),
                    },
                ))
            }
        }
    }
}

/// A pass that failed before it applied anything.
impl From<ScimClientError> for PassOutcome {
    fn from(error: ScimClientError) -> Self {
        Self::failed(BTreeMap::new(), 0, error)
    }
}

pub(crate) struct ScimProvisioningEngine {
    server_read: &'static QueryServerReadV1,
    server_write: &'static QueryServerWriteV1,
    state_path: Option<PathBuf>,
    metrics: Arc<ScimProvisioningMetrics>,
    targets: BTreeMap<Uuid, TargetRuntime>,
    /// Snapshots read from the state file, for targets not seen yet.
    loaded: BTreeMap<Uuid, ScimTargetSnapshot>,
}

/// Start the engine, until `rx` delivers a shutdown.
pub(crate) fn start(
    server_read: &'static QueryServerReadV1,
    server_write: &'static QueryServerWriteV1,
    state_path: Option<PathBuf>,
    metrics: Arc<ScimProvisioningMetrics>,
    mut rx: broadcast::Receiver<CoreAction>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let loaded = match &state_path {
            Some(path) => load_state(path).await,
            None => BTreeMap::new(),
        };
        let mut engine = ScimProvisioningEngine {
            server_read,
            server_write,
            state_path,
            metrics,
            targets: BTreeMap::new(),
            loaded,
        };
        info!("Outbound SCIM provisioning engine started");
        loop {
            tokio::select! {
                action = rx.recv() => match action {
                    Ok(CoreAction::Shutdown) | Err(broadcast::error::RecvError::Closed) => break,
                    Ok(CoreAction::Reload) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                },
                _ = tokio::time::sleep(TICK) => {
                    if let Err(err) = engine.tick().await {
                        warn!(?err, "Outbound SCIM provisioning: unable to read the targets");
                    }
                }
            }
        }
        info!("Stopped outbound SCIM provisioning engine");
    })
}

async fn load_state(path: &Path) -> BTreeMap<Uuid, ScimTargetSnapshot> {
    let read_path = path.to_path_buf();
    let content = match tokio::task::spawn_blocking(move || std::fs::read(read_path)).await {
        Ok(Ok(content)) => content,
        Ok(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => return BTreeMap::new(),
        Ok(Err(err)) => {
            warn!(%err, path = %path.display(), "Unable to read the SCIM provisioning state");
            return BTreeMap::new();
        }
        Err(err) => {
            warn!(%err, "Unable to read the SCIM provisioning state");
            return BTreeMap::new();
        }
    };
    match serde_json::from_slice::<StateFile>(&content) {
        Ok(state) if state.version == STATE_FILE_VERSION => state.targets,
        Ok(state) => {
            warn!(
                version = state.version,
                "Ignoring a SCIM provisioning state of an unknown version"
            );
            BTreeMap::new()
        }
        Err(err) => {
            warn!(%err, path = %path.display(), "Ignoring an invalid SCIM provisioning state");
            BTreeMap::new()
        }
    }
}

fn write_atomically(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::Builder::new()
        .prefix(".kubidm-scim-provisioning")
        .tempfile_in(dir)?;
    std::io::Write::write_all(&mut file, content)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|err| err.error)?;
    Ok(())
}

impl ScimProvisioningEngine {
    async fn tick(&mut self) -> Result<(), OperationError> {
        let now = duration_from_epoch_now();
        let (cursor, targets) = {
            let mut read = self.server_read.idms.proxy_read().await?;
            (
                read.qs_read.scim_provisioning_cursor()?,
                read.qs_read.scim_provisioning_targets()?,
            )
        };

        // Forget the targets that were deleted.
        let live: BTreeSet<Uuid> = targets.iter().map(|target| target.uuid).collect();
        let before = self.targets.len();
        self.targets.retain(|uuid, _| live.contains(uuid));
        self.loaded.retain(|uuid, _| live.contains(uuid));
        let mut state_changed = self.targets.len() != before;
        let names: Vec<&str> = targets.iter().map(|target| target.name.as_str()).collect();
        self.metrics.retain(&names);

        let due: BTreeSet<Uuid> = targets
            .into_iter()
            .filter(|target| target.enabled)
            .filter(|target| {
                let loaded = &mut self.loaded;
                self.targets
                    .entry(target.uuid)
                    .or_insert_with(|| {
                        TargetRuntime::new(loaded.remove(&target.uuid).unwrap_or_default())
                    })
                    .due(target, &cursor, now)
            })
            .map(|target| target.uuid)
            .collect();
        if due.is_empty() {
            if state_changed {
                self.save_state().await;
            }
            return Ok(());
        }

        let (cursor, desired) = self.desired_states(due, now).await?;
        for (target, desired) in &desired {
            let outcome = self.pass(target, desired, &cursor, now).await;
            state_changed |= outcome.applied > 0 || outcome.error.is_none();
            self.record_status(target, &outcome, now).await;
        }
        if state_changed {
            self.save_state().await;
        }
        Ok(())
    }

    /// The desired state of each of the `due` targets, computed on the blocking thread pool in
    /// one read transaction, and the cursor it reflects.
    async fn desired_states(
        &self,
        due: BTreeSet<Uuid>,
        now: Duration,
    ) -> Result<ScimDesiredStates, OperationError> {
        let mut read = self.server_read.idms.proxy_read().await?;
        tokio::task::spawn_blocking(move || {
            read.qs_read.scim_provisioning_desired_states(&due, now)
        })
        .await
        .map_err(|err| {
            error!(%err, "Outbound SCIM provisioning: the desired state task failed");
            OperationError::InvalidState
        })?
    }

    async fn pass(
        &mut self,
        target: &ScimTargetConfig,
        desired: &ScimDesiredState,
        cursor: &ScimChangeCursor,
        now: Duration,
    ) -> PassOutcome {
        let Some(runtime) = self.targets.get_mut(&target.uuid) else {
            return PassOutcome {
                applied: 0,
                pending: 0,
                error: None,
                cut_short: false,
                stopped: false,
                applied_by_kind: BTreeMap::new(),
            };
        };
        let full = runtime.full_reconcile_due(target, now);
        runtime.cursor = Some(cursor.clone());
        runtime.next_boundary = desired.next_boundary;

        let server_read = self.server_read;
        let outcome = run_pass(
            target,
            desired,
            runtime,
            full,
            OPERATIONS_TIMEOUT,
            &self.metrics,
            move || still_sends(server_read, target),
        )
        .await;
        if outcome.stopped {
            info!(
                target = %target.name,
                applied = outcome.applied,
                pending = outcome.pending,
                "Outbound SCIM provisioning stopped: the target was switched during the run"
            );
        }
        if let Some(err) = &outcome.error {
            warn!(
                target = %target.name,
                error = %err,
                pending = outcome.pending,
                "Outbound SCIM provisioning failed"
            );
        }
        runtime.finished(target, &outcome, full, now);
        // Neither a success nor a failure of the target.
        if !outcome.stopped {
            self.metrics.pass(
                &target.name,
                outcome.error.is_none().then_some(now),
                outcome.pending,
            );
        }
        if let Some(event) = audit_event(target, &outcome, full, now) {
            self.server_read.idms.audit().emit(event);
        }
        outcome
    }

    /// Write the status of `target` to its entry when it changed, so that `kubidm system
    /// scim-target status` shows it. The status write is itself a change that moves the
    /// cursor, so the time of the last success is only refreshed now and then.
    async fn record_status(&self, target: &ScimTargetConfig, outcome: &PassOutcome, now: Duration) {
        // It is about the time before the switch.
        if outcome.stopped {
            return;
        }
        let error = outcome.error.as_ref().map(ToString::to_string);
        let pending = u32::try_from(outcome.pending).unwrap_or(u32::MAX);
        // Also the first result since the target was switched, if it is the same as before: it is
        // a new one.
        let changed =
            !target.has_result || error != target.last_error || Some(pending) != target.pending;
        let success_stale = outcome.error.is_none()
            && (outcome.applied > 0
                || target.last_success.is_none_or(|last| {
                    let last = Duration::try_from(last - time::OffsetDateTime::UNIX_EPOCH)
                        .unwrap_or_default();
                    now.saturating_sub(last) >= STATUS_SUCCESS_REFRESH
                }));
        if !changed && !success_stale {
            return;
        }
        let result = async {
            let mut write = self.server_write.idms.proxy_write(now).await?;
            // Somebody switched it during the run, or deleted it. This result is about the time
            // before, and the switch causes another run.
            if write.qs_write.scim_target_switched_at(target.uuid)? != target.switched_at {
                return Ok(());
            }
            write.qs_write.scim_target_record_status(
                target.uuid,
                outcome.error.is_none().then_some(now),
                error.as_deref(),
                pending,
            )?;
            write.commit()
        }
        .await;
        if let Err(err) = result {
            warn!(?err, target = %target.name, "Unable to record the SCIM provisioning status");
        }
    }

    async fn save_state(&self) {
        let Some(path) = self.state_path.clone() else {
            return;
        };
        let state = StateFile {
            version: STATE_FILE_VERSION,
            targets: self
                .targets
                .iter()
                .map(|(uuid, runtime)| (*uuid, runtime.snapshot.clone()))
                .chain(
                    self.loaded
                        .iter()
                        .map(|(uuid, snapshot)| (*uuid, snapshot.clone())),
                )
                .collect(),
        };
        let content = match serde_json::to_vec(&state) {
            Ok(content) => content,
            Err(err) => {
                error!(%err, "Unable to encode the SCIM provisioning state");
                return;
            }
        };
        let shown = path.display().to_string();
        match tokio::task::spawn_blocking(move || write_atomically(&path, &content)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                warn!(%err, path = %shown, "Unable to save the SCIM provisioning state")
            }
            Err(err) => warn!(%err, "Unable to save the SCIM provisioning state"),
        }
    }
}

/// Whether `target` still sends as it did when it was read. The transaction ends here, before the
/// next request to the target.
async fn still_sends(
    server_read: &'static QueryServerReadV1,
    target: &ScimTargetConfig,
) -> Result<bool, OperationError> {
    let mut read = server_read.idms.proxy_read().await?;
    read.qs_read.scim_target_still_sends(target)
}

/// The audit event of a pass that changed the target or failed. A pass with nothing to do
/// is not reported, nor is a dry run.
fn audit_event(
    target: &ScimTargetConfig,
    outcome: &PassOutcome,
    full: bool,
    now: Duration,
) -> Option<AuditEvent> {
    if outcome.applied == 0 && outcome.error.is_none() {
        return None;
    }
    let mut event = match &outcome.error {
        None if outcome.stopped => AuditEvent::new(
            AuditEventType::ScimProvisioningCompleted,
            AuditOutcome::Success,
            now,
        )
        .with_reason("the target was switched during the run, which stopped".to_string()),
        None => AuditEvent::new(
            AuditEventType::ScimProvisioningCompleted,
            AuditOutcome::Success,
            now,
        ),
        Some(err) => AuditEvent::new(
            AuditEventType::ScimProvisioningCompleted,
            AuditOutcome::Failure,
            now,
        )
        .with_reason(err.to_string()),
    }
    .with_actor(AuditActor::internal())
    .with_target(AuditTarget::new(
        TargetKind::Entry,
        target.uuid,
        target.name.clone(),
    ));
    let extra = &mut event.details_mut().extra;
    extra.insert("applied".to_string(), outcome.applied.to_string());
    extra.insert("pending".to_string(), outcome.pending.to_string());
    extra.insert("full_reconcile".to_string(), full.to_string());
    for (kind, count) in &outcome.applied_by_kind {
        extra.insert(format!("applied.{kind}"), count.to_string());
    }
    Some(event)
}

/// Bring one target up to date: list what it holds for a full reconcile, then apply the
/// plan in order, stopping at the first failure, or when `operations_timeout` leaves no time
/// for another request. The listing does not count: cut short, it would have to start over,
/// and a slow target would never be reconciled. A request that was started is never cut
/// short: what it did would go unrecorded.
///
/// `still_sends` is asked before each page of the listing and before each operation, unless this
/// is a dry run. The pass ends when the target does not send any more.
async fn run_pass<Fut>(
    target: &ScimTargetConfig,
    desired: &ScimDesiredState,
    runtime: &mut TargetRuntime,
    full: bool,
    operations_timeout: Duration,
    metrics: &ScimProvisioningMetrics,
    still_sends: impl Fn() -> Fut,
) -> PassOutcome
where
    Fut: Future<Output = Result<bool, OperationError>>,
{
    let failed = |error: ScimClientError, pending: usize| {
        PassOutcome::failed(BTreeMap::new(), pending, error)
    };
    let Some(token) = &target.bearer_token else {
        return failed(
            ScimClientError {
                status: None,
                retry_after: None,
                message: "no bearer token is set".to_string(),
            },
            0,
        );
    };
    let client = match ScimClient::new(&target.url, token) {
        Ok(client) => client,
        Err(err) => return failed(err, 0),
    };

    if full {
        let known: BTreeSet<Uuid> = runtime
            .snapshot
            .users
            .keys()
            .chain(runtime.snapshot.groups.keys())
            .chain(desired.users.keys())
            .chain(desired.groups.keys())
            .copied()
            .collect();
        let (still_sends, dry_run) = (&still_sends, target.dry_run);
        let stop = move || async move {
            if dry_run {
                return None;
            }
            PassOutcome::of_check(still_sends().await, &BTreeMap::new(), 0)
        };
        match fetch_snapshot(&client, &known, &stop).await {
            Ok(snapshot) => runtime.snapshot = snapshot,
            Err(ended) => return ended,
        }
    }

    let ops = plan(desired, &runtime.snapshot, target.deprovision_delete);
    if target.dry_run {
        for op in &ops {
            info!(
                target = %target.name,
                operation = op.kind(),
                uuid = %op.uuid(),
                "Outbound SCIM provisioning dry run: would apply"
            );
            metrics.operation(&target.name, op.kind(), "dry_run");
        }
        return PassOutcome {
            applied: 0,
            pending: ops.len(),
            error: None,
            cut_short: false,
            stopped: false,
            applied_by_kind: BTreeMap::new(),
        };
    }

    let mut applied_by_kind: BTreeMap<&'static str, usize> = BTreeMap::new();
    let start = Instant::now();
    for (index, op) in ops.iter().enumerate() {
        let pending = ops.len() - index;
        if start.elapsed() + TOTAL_TIMEOUT > operations_timeout {
            return PassOutcome {
                cut_short: true,
                ..PassOutcome::failed(
                    applied_by_kind,
                    pending,
                    ScimClientError {
                        status: None,
                        retry_after: None,
                        message: "the target is too slow: the run was cut short".to_string(),
                    },
                )
            };
        }
        if let Some(ended) = PassOutcome::of_check(still_sends().await, &applied_by_kind, pending) {
            return ended;
        }
        match execute(&client, &mut runtime.snapshot, op).await {
            Ok(()) => {
                *applied_by_kind.entry(op.kind()).or_default() += 1;
                metrics.operation(&target.name, op.kind(), "success");
                debug!(target = %target.name, operation = op.kind(), uuid = %op.uuid(), "Applied");
            }
            Err(err) => {
                metrics.operation(&target.name, op.kind(), "failure");
                return PassOutcome::failed(applied_by_kind, pending, err);
            }
        }
    }
    PassOutcome {
        applied: applied_by_kind.values().sum(),
        pending: plan(desired, &runtime.snapshot, target.deprovision_delete).len(),
        error: None,
        cut_short: false,
        stopped: false,
        applied_by_kind,
    }
}

/// The resources the target holds whose `externalId` is the UUID of an entry in `known`:
/// pushed before, or to be pushed now. Other resources are never touched. `stop` is asked before
/// each page, and what it returns ends the pass.
async fn fetch_snapshot<Fut>(
    client: &ScimClient,
    known: &BTreeSet<Uuid>,
    stop: &impl Fn() -> Fut,
) -> Result<ScimTargetSnapshot, PassOutcome>
where
    Fut: Future<Output = Option<PassOutcome>>,
{
    let owned = |external_id: Option<&String>| {
        external_id
            .and_then(|external_id| Uuid::parse_str(external_id).ok())
            .filter(|uuid| known.contains(uuid))
    };
    let users = client.list_users(stop).await?;
    let groups = client.list_groups(stop).await?;

    let mut snapshot = ScimTargetSnapshot::default();
    let mut by_id: BTreeMap<String, Uuid> = BTreeMap::new();
    for user in users {
        let (Some(uuid), Some(id)) = (owned(user.external_id.as_ref()), user.id) else {
            continue;
        };
        if snapshot.users.contains_key(&uuid) {
            continue;
        }
        let mut emails = user.emails;
        // The primary address first, as Kubidm sends them.
        emails.sort_by_key(|email| email.primary != Some(true));
        by_id.insert(id.clone(), uuid);
        snapshot.users.insert(
            uuid,
            ScimProvisionedUser {
                id,
                state: ScimUserState {
                    user_name: user.user_name,
                    display_name: user.display_name,
                    emails: emails.into_iter().map(|email| email.value).collect(),
                    active: user.active,
                },
            },
        );
    }
    let mut held_groups = Vec::new();
    for group in groups {
        let (Some(uuid), Some(id)) = (owned(group.external_id.as_ref()), group.id.clone()) else {
            continue;
        };
        if snapshot.groups.contains_key(&uuid) || snapshot.users.contains_key(&uuid) {
            continue;
        }
        by_id.insert(id.clone(), uuid);
        snapshot.groups.insert(
            uuid,
            ScimProvisionedGroup {
                id,
                state: ScimGroupState {
                    display_name: group.display_name.clone(),
                    members: BTreeSet::new(),
                },
            },
        );
        held_groups.push((uuid, group));
    }
    // Members that are not Kubidm's are left alone.
    for (uuid, group) in held_groups {
        let members = group
            .members
            .iter()
            .filter_map(|member| by_id.get(&member.value).copied())
            .collect();
        if let Some(held) = snapshot.groups.get_mut(&uuid) {
            held.state.members = members;
        }
    }
    Ok(snapshot)
}

fn user_resource(uuid: Uuid, state: &ScimUserState, id: Option<String>) -> ScimUserResource {
    ScimUserResource {
        schemas: vec![SCIM_SCHEMA_USER.to_string()],
        id,
        external_id: Some(uuid.to_string()),
        user_name: state.user_name.clone(),
        display_name: state.display_name.clone(),
        emails: state
            .emails
            .iter()
            .enumerate()
            .map(|(index, email)| ScimEmail {
                value: email.clone(),
                type_: Some("work".to_string()),
                primary: Some(index == 0),
            })
            .collect(),
        active: state.active,
    }
}

fn patch(op: ScimPatchOpKind, path: &str, value: Option<serde_json::Value>) -> ScimPatchOperation {
    ScimPatchOperation {
        op,
        path: Some(path.to_string()),
        value,
    }
}

/// A filtered `members` path that names the member with the target id `id`.
fn member_path(id: &str) -> String {
    format!(
        "members[value eq \"{}\"]",
        id.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

/// Create a resource; when the target already holds one with the same `externalId`
/// (a conflict, after the state was lost), adopt it.
async fn create_or_adopt<B: Serialize>(
    client: &ScimClient,
    kind: ScimResourceType,
    uuid: Uuid,
    resource: &B,
) -> Result<(String, bool), ScimClientError> {
    match client.create(kind, resource).await {
        Ok(id) => Ok((id, false)),
        Err(err) if err.is_conflict() => match client.find_by_external_id(kind, uuid).await? {
            Some(id) => Ok((id, true)),
            None => Err(err),
        },
        Err(err) => Err(err),
    }
}

/// Apply one operation and record it in `snapshot`. A resource that disappeared from the
/// target is forgotten, so that the next pass creates it again.
async fn execute(
    client: &ScimClient,
    snapshot: &mut ScimTargetSnapshot,
    op: &ScimOperation,
) -> Result<(), ScimClientError> {
    let none = BTreeSet::new();
    match op {
        ScimOperation::CreateUser { uuid, state } => {
            let resource = user_resource(*uuid, state, None);
            let (id, adopted) =
                create_or_adopt(client, ScimResourceType::Users, *uuid, &resource).await?;
            if adopted {
                client
                    .replace_user(&id, &user_resource(*uuid, state, Some(id.clone())))
                    .await?;
            }
            snapshot.record(op, Some(id), &none, &none);
        }
        ScimOperation::ReplaceUser { uuid, id, state } => {
            match client
                .replace_user(id, &user_resource(*uuid, state, Some(id.clone())))
                .await
            {
                Err(err) if err.is_not_found() => {
                    snapshot.users.remove(uuid);
                }
                other => {
                    other?;
                    snapshot.record(op, None, &none, &none);
                }
            }
        }
        ScimOperation::DeactivateUser { uuid, id } => {
            let request = ScimPatchRequest::new(vec![patch(
                ScimPatchOpKind::Replace,
                "active",
                Some(serde_json::Value::Bool(false)),
            )]);
            match client.patch(ScimResourceType::Users, id, &request).await {
                Err(err) if err.is_not_found() => {
                    snapshot.users.remove(uuid);
                }
                other => {
                    other?;
                    snapshot.record(op, None, &none, &none);
                }
            }
        }
        ScimOperation::DeleteUser { id, .. } => {
            client.delete(ScimResourceType::Users, id).await?;
            snapshot.record(op, None, &none, &none);
        }
        ScimOperation::CreateGroup { uuid, display_name } => {
            let mut resource = ScimGroupResource::new(display_name.clone());
            resource.schemas = vec![SCIM_SCHEMA_GROUP.to_string()];
            resource.external_id = Some(uuid.to_string());
            let (id, adopted) =
                create_or_adopt(client, ScimResourceType::Groups, *uuid, &resource).await?;
            if adopted {
                let request = ScimPatchRequest::new(vec![patch(
                    ScimPatchOpKind::Replace,
                    "displayName",
                    Some(serde_json::Value::String(display_name.clone())),
                )]);
                client
                    .patch(ScimResourceType::Groups, &id, &request)
                    .await?;
            }
            snapshot.record(op, Some(id), &none, &none);
        }
        ScimOperation::RenameGroup { uuid, display_name } => {
            let Some(id) = snapshot.groups.get(uuid).map(|group| group.id.clone()) else {
                return Ok(());
            };
            let request = ScimPatchRequest::new(vec![patch(
                ScimPatchOpKind::Replace,
                "displayName",
                Some(serde_json::Value::String(display_name.clone())),
            )]);
            match client.patch(ScimResourceType::Groups, &id, &request).await {
                Err(err) if err.is_not_found() => {
                    snapshot.groups.remove(uuid);
                }
                other => {
                    other?;
                    snapshot.record(op, None, &none, &none);
                }
            }
        }
        ScimOperation::PatchGroupMembers { uuid, add, remove } => {
            let Some(id) = snapshot.groups.get(uuid).map(|group| group.id.clone()) else {
                return Ok(());
            };
            let member_ref = |member: &Uuid| {
                if let Some(user) = snapshot.users.get(member) {
                    Some((user.id.clone(), SCIM_MEMBER_TYPE_USER))
                } else {
                    snapshot
                        .groups
                        .get(member)
                        .map(|group| (group.id.clone(), SCIM_MEMBER_TYPE_GROUP))
                }
            };
            let mut applied_add = BTreeSet::new();
            let mut values = Vec::new();
            for member in add {
                if let Some((value, kind)) = member_ref(member) {
                    applied_add.insert(*member);
                    values.push(ScimMemberRef {
                        value,
                        ref_: None,
                        display: None,
                        type_: Some(kind.to_string()),
                    });
                }
            }
            let mut operations = Vec::new();
            if !values.is_empty() {
                let value = serde_json::to_value(&values).map_err(|err| ScimClientError {
                    status: None,
                    retry_after: None,
                    message: format!("unable to encode: {err}"),
                })?;
                operations.push(patch(ScimPatchOpKind::Add, "members", Some(value)));
            }
            // A member without a target id is not held by the target either.
            for member in remove {
                if let Some((value, _)) = member_ref(member) {
                    operations.push(patch(ScimPatchOpKind::Remove, &member_path(&value), None));
                }
            }
            if !operations.is_empty() {
                let request = ScimPatchRequest::new(operations);
                match client.patch(ScimResourceType::Groups, &id, &request).await {
                    Err(err) if err.is_not_found() => {
                        snapshot.groups.remove(uuid);
                        return Ok(());
                    }
                    other => other?,
                }
            }
            snapshot.record(op, None, &applied_add, remove);
        }
        ScimOperation::DeleteGroup { id, .. } => {
            client.delete(ScimResourceType::Groups, id).await?;
            snapshot.record(op, None, &none, &none);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_target() -> ScimTargetConfig {
        ScimTargetConfig {
            uuid: Uuid::new_v4(),
            name: "app".to_string(),
            url: url::Url::parse("https://app.example.com/scim/v2").expect("url"),
            bearer_token: None,
            scope_groups: BTreeSet::new(),
            groups: BTreeSet::new(),
            push_scope_groups: false,
            enabled: true,
            dry_run: false,
            deprovision_delete: false,
            reconcile_interval: Duration::from_secs(3600),
            reconcile_request: None,
            last_success: None,
            last_error: None,
            pending: None,
            switched_at: None,
            has_result: false,
        }
    }

    #[test]
    fn audit_event_reports_changes_and_failures() {
        let target = test_target();
        let now = Duration::from_secs(1000);
        let idle = PassOutcome {
            applied: 0,
            pending: 0,
            error: None,
            cut_short: false,
            stopped: false,
            applied_by_kind: BTreeMap::new(),
        };
        assert!(audit_event(&target, &idle, true, now).is_none());
        let stopped = PassOutcome {
            stopped: true,
            ..idle
        };
        assert!(audit_event(&target, &stopped, true, now).is_none());
        let stopped = PassOutcome {
            applied: 1,
            pending: 2,
            ..stopped
        };
        let event = audit_event(&target, &stopped, false, now).expect("event");
        assert_eq!(event.outcome, AuditOutcome::Success);
        assert!(event
            .reason
            .is_some_and(|reason| reason.contains("switched")));

        let changed = PassOutcome {
            applied: 3,
            pending: 0,
            error: None,
            cut_short: false,
            stopped: false,
            applied_by_kind: BTreeMap::from([("create_user", 2), ("patch_group_members", 1)]),
        };
        let event = audit_event(&target, &changed, false, now).expect("event");
        assert_eq!(event.event_type, AuditEventType::ScimProvisioningCompleted);
        assert_eq!(event.outcome, AuditOutcome::Success);
        assert_eq!(
            event.target.as_ref().and_then(|t| t.uuid),
            Some(target.uuid)
        );
        let extra = &event.details.extra;
        assert_eq!(extra.get("applied").map(String::as_str), Some("3"));
        assert_eq!(
            extra.get("applied.create_user").map(String::as_str),
            Some("2")
        );
        assert_eq!(
            extra.get("full_reconcile").map(String::as_str),
            Some("false")
        );

        let failed = PassOutcome::failed(
            BTreeMap::new(),
            4,
            ScimClientError {
                status: Some(503),
                retry_after: None,
                message: "unavailable".to_string(),
            },
        );
        let event = audit_event(&target, &failed, true, now).expect("event");
        assert_eq!(event.outcome, AuditOutcome::Failure);
        assert_eq!(event.reason.as_deref(), Some("HTTP 503: unavailable"));
        assert_eq!(
            event.details.extra.get("pending").map(String::as_str),
            Some("4")
        );
    }

    #[test]
    fn state_path_appends() {
        assert_eq!(
            state_path(Path::new("/data/kubidm.db")),
            PathBuf::from("/data/kubidm.db.scim-provisioning.json")
        );
    }

    #[test]
    fn member_path_escapes() {
        assert_eq!(member_path("abc"), "members[value eq \"abc\"]");
        assert_eq!(member_path("a\"b\\"), "members[value eq \"a\\\"b\\\\\"]");
    }

    /// The users a mock target holds, and how often it was listed.
    #[derive(Default)]
    struct SlowTarget {
        users: Vec<serde_json::Value>,
        user_listings: usize,
    }

    /// A target that is slow to list, slower than the time left for operations, and slow to
    /// create.
    async fn slow_target() -> (url::Url, Arc<std::sync::Mutex<SlowTarget>>) {
        use axum::http::StatusCode;
        use axum::routing::get;
        use axum::Json;

        let held = Arc::new(std::sync::Mutex::new(SlowTarget::default()));
        let (listed, created) = (held.clone(), held.clone());
        let list_users = move || async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let mut held = listed.lock().expect("lock");
            held.user_listings += 1;
            Json(serde_json::json!({
                "totalResults": held.users.len(),
                "Resources": held.users.clone(),
            }))
        };
        let create_user = move |body: String| async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut user: serde_json::Value = serde_json::from_str(&body).expect("json");
            let mut held = created.lock().expect("lock");
            user["id"] = format!("id-{}", held.users.len()).into();
            held.users.push(user.clone());
            (StatusCode::CREATED, Json(user))
        };
        let app = axum::Router::new()
            .route("/Users", get(list_users).post(create_user))
            .route(
                "/Groups",
                get(|| async { Json(serde_json::json!({"totalResults": 0, "Resources": []})) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let url = url::Url::parse(&format!("http://{addr}/")).expect("url");
        (url, held)
    }

    fn target_with_users(url: url::Url, users: usize) -> (ScimTargetConfig, ScimDesiredState) {
        let target = ScimTargetConfig {
            url,
            bearer_token: Some(
                kubidmd_lib::server::scim_provisioning::ScimBearerToken::new("tok".to_string()),
            ),
            ..test_target()
        };
        let desired = ScimDesiredState {
            users: (0..users)
                .map(|index| {
                    let state = ScimUserState {
                        user_name: format!("user{index}"),
                        display_name: None,
                        emails: Vec::new(),
                        active: true,
                    };
                    (Uuid::new_v4(), state)
                })
                .collect(),
            groups: BTreeMap::new(),
            next_boundary: None,
        };
        (target, desired)
    }

    /// The pass ends before the operation, keeps what it applied, and the next one does the rest.
    #[tokio::test]
    async fn a_pass_stops_when_the_target_does_not_send_any_more() {
        const USERS: usize = 4;
        let (url, held) = slow_target().await;
        let (target, desired) = target_with_users(url, USERS);
        let metrics = ScimProvisioningMetrics::default();
        let mut runtime = TargetRuntime::new(ScimTargetSnapshot::default());
        let cursor = ScimChangeCursor::new();
        let now = Duration::from_secs(1000);

        // The answers of each pass, until there are none left: then it still sends. The first two
        // are before the listing of the users and before that of the groups.
        let passes = [
            (vec![Ok(false)], 0, 0, 0),
            (vec![Ok(true), Ok(false)], 0, 0, 1),
            (vec![Ok(true), Ok(true), Ok(false)], 0, USERS, 2),
            (
                vec![Ok(true), Ok(true), Ok(true), Ok(false)],
                1,
                USERS - 1,
                3,
            ),
            (
                vec![
                    Ok(true),
                    Ok(true),
                    Ok(true),
                    Err(OperationError::InvalidState),
                ],
                1,
                USERS - 2,
                4,
            ),
            (Vec::new(), USERS - 2, 0, 5),
        ];
        let mut applied = 0;
        for (answers, expected, pending, listings) in passes {
            let fails = answers.iter().any(Result::is_err);
            let finishes = answers.is_empty();
            let answers = std::sync::Mutex::new(answers.into_iter());
            let full = runtime.full_reconcile_due(&target, now);
            assert!(full, "nothing was reconciled yet");
            runtime.cursor = Some(cursor.clone());
            let outcome = run_pass(
                &target,
                &desired,
                &mut runtime,
                full,
                OPERATIONS_TIMEOUT,
                &metrics,
                || {
                    let answer = answers.lock().expect("lock").next();
                    async move { answer.unwrap_or(Ok(true)) }
                },
            )
            .await;
            runtime.finished(&target, &outcome, full, now);

            assert_eq!(outcome.applied, expected);
            assert_eq!(outcome.pending, pending);
            assert_eq!(outcome.stopped, !fails && !finishes);
            assert_eq!(outcome.error.is_some(), fails);
            applied += expected;
            assert_eq!(runtime.snapshot.users.len(), applied);
            {
                let held = held.lock().expect("lock");
                assert_eq!(held.users.len(), applied, "no user is created twice");
                assert_eq!(held.user_listings, listings);
            }
            if outcome.stopped {
                // Due at once when it is on again, also if nothing else changed.
                assert_eq!(runtime.retry_at, None);
                assert!(runtime.due(&target, &cursor, now));
            } else if fails {
                assert!(runtime.retry_at.is_some());
            } else {
                assert!(!runtime.due(&target, &cursor, now));
            }
        }
        assert_eq!(applied, USERS);
    }

    #[tokio::test]
    async fn a_pass_cut_short_resumes_and_finishes() {
        const USERS: usize = 6;
        let (url, held) = slow_target().await;
        let (target, desired) = target_with_users(url, USERS);
        let metrics = ScimProvisioningMetrics::default();
        let mut runtime = TargetRuntime::new(ScimTargetSnapshot::default());
        // Time for some of the operations, and for less than the listing takes.
        let timeout = TOTAL_TIMEOUT + Duration::from_millis(250);

        let mut now = Duration::from_secs(1000);
        let mut applied = 0;
        let mut passes = 0;
        loop {
            passes += 1;
            let full = runtime.full_reconcile_due(&target, now);
            assert_eq!(full, passes == 1, "only the first pass lists the target");
            let outcome = run_pass(
                &target,
                &desired,
                &mut runtime,
                full,
                timeout,
                &metrics,
                || async { Ok(true) },
            )
            .await;
            runtime.finished(&target, &outcome, full, now);
            // Every pass makes progress, and records what it applied.
            assert!(outcome.applied > 0, "{:?}", outcome.error);
            applied += outcome.applied;
            assert_eq!(runtime.snapshot.users.len(), applied);
            if outcome.error.is_none() {
                assert_eq!(outcome.pending, 0);
                assert_eq!(runtime.retry_at, None);
                break;
            }
            assert!(outcome.cut_short, "{:?}", outcome.error);
            assert_eq!(outcome.pending, USERS - applied);
            // Not a failure of the target: the next pass is due at once, without backoff.
            assert_eq!(runtime.retry_at, Some(now + TICK));
            assert_eq!(runtime.backoff, BACKOFF_MIN);
            now += TICK;
        }
        assert!(passes > 1, "no pass was cut short");
        assert_eq!(applied, USERS);
        let held = held.lock().expect("lock");
        assert_eq!(held.users.len(), USERS, "no user is created twice");
        assert_eq!(held.user_listings, 1);
    }

    #[test]
    fn backoff_grows_and_honours_retry_after() {
        let mut runtime = TargetRuntime::new(ScimTargetSnapshot::default());
        let now = Duration::from_secs(1000);
        let err = ScimClientError {
            status: Some(503),
            retry_after: None,
            message: String::new(),
        };
        runtime.failed(now, &err);
        let first = runtime.retry_at.expect("retry") - now;
        assert!(first >= BACKOFF_MIN && first <= BACKOFF_MIN * 2);
        for _ in 0..20 {
            runtime.failed(now, &err);
        }
        assert_eq!(runtime.backoff, BACKOFF_MAX);
        let wait = runtime.retry_at.expect("retry") - now;
        assert!(wait >= BACKOFF_MAX && wait <= BACKOFF_MAX * 2);

        runtime.succeeded();
        let err = ScimClientError {
            retry_after: Some(Duration::from_secs(120)),
            ..err
        };
        runtime.failed(now, &err);
        assert!(runtime.retry_at.expect("retry") - now >= Duration::from_secs(120));
    }

    /// Each request is worth one try. After that, a target that fails is left alone as long as it
    /// asked for, and the full reconcile is still due then.
    #[test]
    fn a_requested_reconcile_that_fails_keeps_the_backoff() {
        const RETRY_AFTER: Duration = Duration::from_secs(120);
        let failed = || {
            PassOutcome::failed(
                BTreeMap::new(),
                0,
                ScimClientError {
                    status: Some(503),
                    retry_after: Some(RETRY_AFTER),
                    message: String::new(),
                },
            )
        };
        let cursor = ScimChangeCursor::new();
        // The second one was never reconciled.
        for reconciled_at in [Some(Duration::from_secs(900)), None] {
            let mut target = test_target();
            let mut runtime = TargetRuntime::new(ScimTargetSnapshot::default());
            runtime.cursor = Some(cursor.clone());
            runtime.reconciled_at = reconciled_at;
            let mut now = Duration::from_secs(1000);
            runtime.finished(&target, &failed(), false, now);
            assert!(!runtime.due(&target, &cursor, now + TICK));

            for _ in 0..2 {
                target.reconcile_request = Some(Uuid::new_v4());
                now += TICK;
                assert!(runtime.due(&target, &cursor, now));
                assert!(runtime.full_reconcile_due(&target, now));
                runtime.finished(&target, &failed(), true, now);
                assert!(!runtime.due(&target, &cursor, now + TICK));
                assert!(!runtime.due(&target, &cursor, now + RETRY_AFTER - TICK));
            }

            let retry_at = runtime.retry_at.expect("retry");
            assert!(retry_at >= now + RETRY_AFTER);
            assert!(runtime.due(&target, &cursor, retry_at));
            assert!(runtime.full_reconcile_due(&target, retry_at));
        }
    }

    #[test]
    fn user_resource_marks_the_first_address_primary() {
        let uuid = Uuid::new_v4();
        let resource = user_resource(
            uuid,
            &ScimUserState {
                user_name: "alice".to_string(),
                display_name: Some("Alice".to_string()),
                emails: vec!["a@example.com".to_string(), "b@example.com".to_string()],
                active: true,
            },
            None,
        );
        assert_eq!(resource.external_id, Some(uuid.to_string()));
        assert_eq!(resource.emails[0].primary, Some(true));
        assert_eq!(resource.emails[1].primary, Some(false));
    }
}
