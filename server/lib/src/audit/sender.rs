//! The bounded, non blocking queue between the code that emits audit events and the
//! dispatcher that delivers them to the sinks.

use super::AuditEvent;
use crate::time::duration_from_epoch_now;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{self, error::TrySendError};
use uuid::Uuid;

/// How many events may wait for the dispatcher. When it is full, new events are dropped
/// and counted in [`AuditMetrics::queue_dropped`], the request is never slowed down.
pub const AUDIT_QUEUE_CAPACITY: usize = 16 * 1024;

/// A full queue is reported in the log at most this often: a flood of events must not turn
/// into a flood of log lines.
const DROP_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// Decides when the events dropped by a full queue are reported. Never blocks.
#[derive(Debug)]
pub(super) struct DropWarnings {
    start: Instant,
    /// The time of the next warning, in milliseconds after `start`.
    next_ms: AtomicU64,
    /// The events dropped since the last warning.
    unreported: AtomicU64,
}

impl DropWarnings {
    pub(super) fn new() -> Self {
        Self {
            start: Instant::now(),
            next_ms: AtomicU64::new(0),
            unreported: AtomicU64::new(0),
        }
    }

    /// Count a dropped event, `elapsed` after the start. When a warning is due, returns the
    /// events dropped since the last one, this one included.
    pub(super) fn dropped(&self, elapsed: Duration) -> Option<u64> {
        self.unreported.fetch_add(1, Ordering::Relaxed);
        self.due(elapsed)
    }

    /// Whether dropped events were not reported yet.
    pub(super) fn pending(&self) -> bool {
        self.unreported.load(Ordering::Relaxed) > 0
    }

    /// The events dropped since the last warning, when there are any and a warning is due.
    pub(super) fn due(&self, elapsed: Duration) -> Option<u64> {
        if !self.pending() {
            return None;
        }
        let now_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        let next_ms = self.next_ms.load(Ordering::Relaxed);
        let interval_ms = u64::try_from(DROP_WARNING_INTERVAL.as_millis()).unwrap_or(u64::MAX);
        // Of the threads that find a warning due, one gets to write it.
        (now_ms >= next_ms
            && self
                .next_ms
                .compare_exchange(
                    next_ms,
                    now_ms.saturating_add(interval_ms),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok())
        .then(|| self.unreported.swap(0, Ordering::Relaxed))
    }
}

/// The counters of the emitting side of the audit stream.
#[derive(Debug, Default)]
pub struct AuditMetrics {
    queued: AtomicU64,
    queue_dropped: AtomicU64,
    /// When an event was last dropped, in milliseconds since the epoch, 0 for never.
    queue_last_dropped_ms: AtomicU64,
}

impl AuditMetrics {
    /// The events accepted by the queue.
    pub fn queued(&self) -> u64 {
        self.queued.load(Ordering::Relaxed)
    }

    /// The events dropped because the queue was full or had no dispatcher.
    pub fn queue_dropped(&self) -> u64 {
        self.queue_dropped.load(Ordering::Relaxed)
    }

    /// When an event was last dropped because the queue was full or had no dispatcher.
    pub fn queue_last_dropped(&self) -> Option<Duration> {
        let millis = self.queue_last_dropped_ms.load(Ordering::Relaxed);
        (millis != 0).then(|| Duration::from_millis(millis))
    }

    fn record_queue_drop(&self, now: Duration) {
        self.queue_dropped.fetch_add(1, Ordering::Relaxed);
        self.queue_last_dropped_ms.fetch_max(
            u64::try_from(now.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
}

/// Emits audit events. Cheap to clone. [`AuditSender::emit`] never blocks.
#[derive(Debug, Clone)]
pub struct AuditSender {
    tx: mpsc::Sender<AuditEvent>,
    node_id: Option<Uuid>,
    metrics: Arc<AuditMetrics>,
    drop_warnings: Arc<DropWarnings>,
}

/// Receives the events of an [`AuditSender`].
#[derive(Debug)]
pub struct AuditReceiver {
    rx: mpsc::Receiver<AuditEvent>,
    metrics: Arc<AuditMetrics>,
}

impl AuditSender {
    /// A queue of `capacity` events. Events are stamped with `node_id`.
    pub fn channel(capacity: usize, node_id: Option<Uuid>) -> (AuditSender, AuditReceiver) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let metrics = Arc::new(AuditMetrics::default());
        (
            AuditSender {
                tx,
                node_id,
                metrics: metrics.clone(),
                drop_warnings: Arc::new(DropWarnings::new()),
            },
            AuditReceiver { rx, metrics },
        )
    }

    /// Queue `event` for delivery. When the queue is full, or nothing reads it, the event
    /// is dropped and counted: auditing never blocks or fails the action it describes.
    pub fn emit(&self, mut event: AuditEvent) {
        if event.node_id.is_none() {
            event.node_id = self.node_id;
        }
        match self.tx.try_send(event) {
            Ok(()) => {
                self.metrics.queued.fetch_add(1, Ordering::Relaxed);
                // The queue has room again: report the last drops, which no other drop will.
                if self.drop_warnings.pending() {
                    let elapsed = self.drop_warnings.start.elapsed();
                    if let Some(dropped) = self.drop_warnings.due(elapsed) {
                        warn!(
                            dropped,
                            "audit queue was full, events dropped since the last warning"
                        );
                    }
                }
            }
            Err(TrySendError::Full(event)) => {
                self.metrics.record_queue_drop(duration_from_epoch_now());
                let elapsed = self.drop_warnings.start.elapsed();
                if let Some(dropped) = self.drop_warnings.dropped(elapsed) {
                    warn!(
                        dropped,
                        event_type = %event.event_type,
                        "audit queue is full, events dropped since the last warning"
                    );
                }
            }
            Err(TrySendError::Closed(event)) => {
                self.metrics.record_queue_drop(duration_from_epoch_now());
                debug!(event_type = %event.event_type, "audit queue is closed, event dropped");
            }
        }
    }

    pub fn node_id(&self) -> Option<Uuid> {
        self.node_id
    }

    pub fn metrics(&self) -> Arc<AuditMetrics> {
        self.metrics.clone()
    }
}

impl AuditReceiver {
    /// The counters of the queue: events queued and dropped.
    pub fn metrics(&self) -> Arc<AuditMetrics> {
        self.metrics.clone()
    }

    /// The next event, `None` once every sender is gone.
    pub async fn recv(&mut self) -> Option<AuditEvent> {
        self.rx.recv().await
    }

    /// Up to `limit` events into `buffer`, waiting for at least one. `0` once every
    /// sender is gone.
    pub async fn recv_many(&mut self, buffer: &mut Vec<AuditEvent>, limit: usize) -> usize {
        self.rx.recv_many(buffer, limit).await
    }

    pub fn try_recv(&mut self) -> Result<AuditEvent, mpsc::error::TryRecvError> {
        self.rx.try_recv()
    }

    /// Blocking receive, for tests outside of a runtime.
    pub fn blocking_recv(&mut self) -> Option<AuditEvent> {
        self.rx.blocking_recv()
    }

    /// Every event queued now, without waiting.
    pub fn drain(&mut self) -> Vec<AuditEvent> {
        let mut events = Vec::new();
        while let Ok(event) = self.rx.try_recv() {
            events.push(event);
        }
        events
    }
}
