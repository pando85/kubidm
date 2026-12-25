//! The counters of the audit stream, rendered on `/metrics`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use kubidm_proto::v1::{AuditSinkKind, AuditSinkState, AuditSinkStatus};
use kubidmd_lib::audit::AuditMetrics;
use kubidmd_lib::prelude::duration_from_epoch_now;

use super::{SINK_JSON, SINK_LOG, SINK_OTLP, SINK_WEBHOOK};
use crate::server_status::to_time;

/// When something last happened, in milliseconds since the epoch, 0 for never.
#[derive(Debug, Default)]
struct LastTime(AtomicU64);

impl LastTime {
    fn record(&self, now: Duration) {
        let millis = u64::try_from(now.as_millis()).unwrap_or(u64::MAX);
        self.0.fetch_max(millis, Ordering::Relaxed);
    }

    fn get(&self) -> Option<Duration> {
        let millis = self.0.load(Ordering::Relaxed);
        (millis != 0).then(|| Duration::from_millis(millis))
    }
}

/// The counters of one sink.
#[derive(Debug, Default)]
pub struct SinkCounters {
    emitted: AtomicU64,
    dropped: AtomicU64,
    failed: AtomicU64,
    last_emitted: LastTime,
    last_lost: LastTime,
}

impl SinkCounters {
    /// `count` events were delivered.
    pub fn emitted(&self, count: u64) {
        self.emitted.fetch_add(count, Ordering::Relaxed);
        self.last_emitted.record(duration_from_epoch_now());
    }

    /// `count` events were dropped because the sink's queue was full.
    pub fn dropped(&self, count: u64) {
        self.dropped.fetch_add(count, Ordering::Relaxed);
        self.last_lost.record(duration_from_epoch_now());
    }

    /// `count` events could not be delivered.
    pub fn failed(&self, count: u64) {
        self.failed.fetch_add(count, Ordering::Relaxed);
        self.last_lost.record(duration_from_epoch_now());
    }

    /// Events that were counted as delivered may be lost, and it is not known how many.
    pub(crate) fn lost_some(&self) {
        self.last_lost.record(duration_from_epoch_now());
    }

    /// `is_confirmed` is whether the sink tells that the events arrived.
    fn state(&self, is_confirmed: bool) -> AuditSinkState {
        match (self.last_emitted.get(), self.last_lost.get()) {
            (None, None) => AuditSinkState::NoEventsYet,
            (emitted, Some(lost)) if emitted.is_none_or(|emitted| lost >= emitted) => {
                AuditSinkState::Losing
            }
            _ if is_confirmed => AuditSinkState::Delivering,
            _ => AuditSinkState::HandedOver,
        }
    }

    pub fn emitted_total(&self) -> u64 {
        self.emitted.load(Ordering::Relaxed)
    }

    pub fn dropped_total(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn failed_total(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }
}

/// One counter of a sink.
type CounterOf = fn(&SinkCounters) -> u64;

/// The counters of the central queue and of every configured sink.
#[derive(Debug, Default)]
pub struct AuditDispatchMetrics {
    queue: Arc<AuditMetrics>,
    sinks: Vec<(&'static str, Arc<SinkCounters>)>,
}

impl AuditDispatchMetrics {
    pub fn new(queue: Arc<AuditMetrics>) -> Self {
        AuditDispatchMetrics {
            queue,
            sinks: Vec::new(),
        }
    }

    /// The counters of the sink `name`.
    pub(crate) fn add_sink(&mut self, name: &'static str) -> Arc<SinkCounters> {
        let counters = Arc::new(SinkCounters::default());
        self.sinks.push((name, counters.clone()));
        counters
    }

    pub(crate) fn sinks(&self) -> impl Iterator<Item = &SinkCounters> {
        self.sinks.iter().map(|(_, counters)| counters.as_ref())
    }

    pub fn sink(&self, name: &str) -> Option<&SinkCounters> {
        self.sinks
            .iter()
            .find(|(sink, _)| *sink == name)
            .map(|(_, counters)| counters.as_ref())
    }

    /// The sinks for the status of the server. It does not say where they are.
    pub(crate) fn sink_status(&self) -> Vec<AuditSinkStatus> {
        self.sinks
            .iter()
            .map(|(name, counters)| {
                let (kind, is_confirmed) = match *name {
                    SINK_LOG => (AuditSinkKind::Log, false),
                    SINK_JSON => (AuditSinkKind::Json, true),
                    // The exporter works in the background and reports nothing.
                    SINK_OTLP => (AuditSinkKind::Otlp, false),
                    SINK_WEBHOOK => (AuditSinkKind::Webhook, true),
                    _ => (AuditSinkKind::Unknown, false),
                };
                AuditSinkStatus {
                    kind,
                    state: counters.state(is_confirmed),
                    delivered: counters.emitted_total(),
                    dropped: counters.dropped_total(),
                    failed: counters.failed_total(),
                    last_delivered: counters.last_emitted.get().map(to_time),
                    last_lost: counters.last_lost.get().map(to_time),
                }
            })
            .collect()
    }

    /// The events lost before they reached a sink, and when that last happened.
    pub(crate) fn queue_drops(&self) -> (u64, Option<Duration>) {
        (self.queue.queue_dropped(), self.queue.queue_last_dropped())
    }

    /// The counters in the Prometheus text exposition format. The `queue` sink is the
    /// central queue between the request path and the sinks.
    pub fn render(&self) -> String {
        let mut out = String::new();
        let families: [(&str, &str, CounterOf, u64); 3] = [
            (
                "kubidm_audit_events_emitted_total",
                "Audit events accepted by the queue and delivered by each sink.",
                SinkCounters::emitted_total,
                self.queue.queued(),
            ),
            (
                "kubidm_audit_events_dropped_total",
                "Audit events dropped because the queue or the sink's buffer was full.",
                SinkCounters::dropped_total,
                self.queue.queue_dropped(),
            ),
            (
                "kubidm_audit_events_failed_total",
                "Audit events a sink failed to deliver.",
                SinkCounters::failed_total,
                0,
            ),
        ];
        for (name, help, value, queue) in families.iter() {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} counter");
            let _ = writeln!(out, "{name}{{sink=\"queue\"}} {queue}");
            for (sink, counters) in &self.sinks {
                let _ = writeln!(out, "{name}{{sink=\"{sink}\"}} {}", value(counters));
            }
        }
        out
    }
}
