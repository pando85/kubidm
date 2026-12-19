//! The counters of the audit stream, rendered on `/metrics`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use kubidmd_lib::audit::AuditMetrics;

/// The counters of one sink.
#[derive(Debug, Default)]
pub struct SinkCounters {
    emitted: AtomicU64,
    dropped: AtomicU64,
    failed: AtomicU64,
}

impl SinkCounters {
    /// `count` events were delivered.
    pub fn emitted(&self, count: u64) {
        self.emitted.fetch_add(count, Ordering::Relaxed);
    }

    /// `count` events were dropped because the sink's queue was full.
    pub fn dropped(&self, count: u64) {
        self.dropped.fetch_add(count, Ordering::Relaxed);
    }

    /// `count` events could not be delivered.
    pub fn failed(&self, count: u64) {
        self.failed.fetch_add(count, Ordering::Relaxed);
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
