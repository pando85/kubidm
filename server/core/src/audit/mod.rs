//! Kubidm: delivery of the audit events to the sinks configured in `[audit]`.
//!
//! The server queues its events on a bounded channel (see `kubidmd_lib::audit`). The
//! dispatcher here serializes each event once and hands it to every sink without
//! waiting: each sink has its own bounded buffer, and drops and counts the events that do
//! not fit. A slow or failing sink never slows the request path or the other sinks.

pub mod config;
mod json_sink;
pub mod metrics;
mod webhook;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use kubidmd_lib::audit::{AuditEvent, AuditOutcome, AuditReceiver};
use sketching::audit_otlp::{OtlpAuditLogger, OtlpAuditRecord};
use tokio::sync::broadcast;
use tracing::{error, info, warn};

use self::config::AuditConfig;
use self::json_sink::JsonSink;
use self::metrics::{AuditDispatchMetrics, SinkCounters};
use self::webhook::WebhookSink;
use crate::CoreAction;

/// How long the sinks may take to deliver what is queued when the server stops.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// The events taken from the queue at once.
const DISPATCH_BATCH: usize = 256;

/// The sink names, as they appear in the metrics.
pub const SINK_LOG: &str = "log";
pub const SINK_JSON: &str = "json";
pub const SINK_OTLP: &str = "otlp";
pub const SINK_WEBHOOK: &str = "webhook";

struct LogSink {
    counters: Arc<SinkCounters>,
}

struct OtlpSink {
    logger: Arc<OtlpAuditLogger>,
    counters: Arc<SinkCounters>,
}

/// The configured sinks.
pub struct AuditDispatcher {
    log: Option<LogSink>,
    json: Option<JsonSink>,
    otlp: Option<OtlpSink>,
    webhook: Option<WebhookSink>,
    metrics: Arc<AuditDispatchMetrics>,
}

impl AuditDispatcher {
    /// Start the sinks of `config`. `otel_grpc_endpoint` is the default OTLP endpoint.
    /// Must be called within a Tokio runtime.
    pub fn start(
        config: &AuditConfig,
        otel_grpc_endpoint: Option<&str>,
        queue_metrics: Arc<kubidmd_lib::audit::AuditMetrics>,
    ) -> Result<Self, String> {
        config.validate()?;
        let mut metrics = AuditDispatchMetrics::new(queue_metrics);

        let log = config.log.then(|| LogSink {
            counters: metrics.add_sink(SINK_LOG),
        });

        let json = match &config.json {
            Some(json) => Some(JsonSink::start(json, metrics.add_sink(SINK_JSON)).map_err(
                |err| {
                    format!(
                        "audit.json: failed to open {}: {err}",
                        json.file()
                            .map(|path| path.display().to_string())
                            .unwrap_or_else(|| "stdout".to_string())
                    )
                },
            )?),
            None => None,
        };

        let otlp = match config.otlp.as_ref().filter(|otlp| otlp.enabled) {
            Some(otlp) => {
                let endpoint =
                    otlp.endpoint
                        .as_deref()
                        .or(otel_grpc_endpoint)
                        .ok_or_else(|| {
                            "audit.otlp needs an endpoint: set audit.otlp.endpoint or \
                         otel_grpc_endpoint"
                                .to_string()
                        })?;
                let logger = OtlpAuditLogger::new(endpoint)
                    .map_err(|err| format!("audit.otlp: failed to start the exporter: {err}"))?;
                Some(OtlpSink {
                    logger: Arc::new(logger),
                    counters: metrics.add_sink(SINK_OTLP),
                })
            }
            None => None,
        };

        let webhook = match &config.webhook {
            Some(webhook) => {
                let authorization = match &webhook.authorization_file {
                    Some(path) => Some(std::fs::read_to_string(path).map_err(|err| {
                        format!(
                            "audit.webhook.authorization_file: failed to read {}: {err}",
                            path.display()
                        )
                    })?),
                    None => None,
                };
                Some(WebhookSink::start(
                    webhook,
                    authorization,
                    metrics.add_sink(SINK_WEBHOOK),
                )?)
            }
            None => None,
        };

        Ok(AuditDispatcher {
            log,
            json,
            otlp,
            webhook,
            metrics: Arc::new(metrics),
        })
    }

    /// The counters of the queue and of the sinks, for `/metrics`.
    pub fn metrics(&self) -> Arc<AuditDispatchMetrics> {
        self.metrics.clone()
    }

    /// Hand `event` to every sink. Never waits.
    pub fn dispatch(&self, event: AuditEvent) {
        let json: Arc<str> = match serde_json::to_string(&event) {
            Ok(json) => Arc::from(json),
            Err(err) => {
                error!(?err, event_type = %event.event_type, "Unable to serialize an audit event");
                for counters in self.all_counters() {
                    counters.failed(1);
                }
                return;
            }
        };
        let warning = event.outcome != AuditOutcome::Success;

        if let Some(log) = &self.log {
            if warning {
                warn!(target: "kubidm::audit", audit_event = %json);
            } else {
                info!(target: "kubidm::audit", audit_event = %json);
            }
            log.counters.emitted(1);
        }

        if let Some(json_sink) = &self.json {
            json_sink.send(&json);
        }

        if let Some(otlp) = &self.otlp {
            otlp.logger.emit(otlp_record(&event, &json, warning));
            otlp.counters.emitted(1);
        }

        if let Some(webhook) = &self.webhook {
            webhook.send(&(Arc::new(event), json));
        }
    }

    fn all_counters(&self) -> impl Iterator<Item = &SinkCounters> {
        self.metrics.sinks()
    }

    /// Take the events off `receiver` and dispatch them until the server stops, then
    /// deliver what is left and stop the sinks.
    pub async fn run(
        mut self,
        mut receiver: AuditReceiver,
        mut shutdown: broadcast::Receiver<CoreAction>,
    ) {
        let mut buffer = Vec::with_capacity(DISPATCH_BATCH);
        loop {
            tokio::select! {
                received = receiver.recv_many(&mut buffer, DISPATCH_BATCH) => {
                    if received == 0 {
                        break;
                    }
                    for event in buffer.drain(..) {
                        self.dispatch(event);
                    }
                }
                action = shutdown.recv() => {
                    match action {
                        Ok(CoreAction::Reload) => {}
                        Ok(CoreAction::Shutdown) | Err(broadcast::error::RecvError::Closed) => break,
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                    }
                }
            }
        }
        for event in receiver.drain() {
            self.dispatch(event);
        }
        self.shutdown().await;
    }

    /// Deliver what the sinks hold, for at most `SHUTDOWN_TIMEOUT` (10 seconds).
    pub async fn shutdown(&mut self) {
        let webhook = self.webhook.as_mut().and_then(WebhookSink::shutdown);
        let json = self.json.take();
        let otlp = self.otlp.take();
        let blocking = tokio::task::spawn_blocking(move || {
            if let Some(mut json) = json {
                json.shutdown();
            }
            if let Some(otlp) = otlp {
                otlp.logger.shutdown();
            }
        });
        let all = async {
            if let Some(webhook) = webhook {
                let _ = webhook.await;
            }
            let _ = blocking.await;
        };
        if tokio::time::timeout(SHUTDOWN_TIMEOUT, all).await.is_err() {
            warn!("Some audit events were not delivered before the server stopped");
        }
    }
}

fn otlp_record(event: &AuditEvent, json: &str, warning: bool) -> OtlpAuditRecord {
    let time = SystemTime::UNIX_EPOCH
        + Duration::from_nanos(u64::try_from(event.time.unix_timestamp_nanos()).unwrap_or(0));
    let mut attributes = vec![
        ("kubidm.audit.event_id", event.event_id.to_string()),
        ("kubidm.audit.outcome", event.outcome.as_str().to_string()),
        (
            "kubidm.audit.schema_version",
            event.schema_version.to_string(),
        ),
    ];
    if let Some(opid) = event.opid {
        attributes.push(("kubidm.audit.opid", opid.to_string()));
    }
    if let Some(actor) = &event.actor {
        attributes.push(("kubidm.audit.actor.uuid", actor.uuid.to_string()));
    }
    if let Some(uuid) = event.target.as_ref().and_then(|target| target.uuid) {
        attributes.push(("kubidm.audit.target.uuid", uuid.to_string()));
    }
    if let Some(ip) = &event.source.ip {
        attributes.push(("client.address", ip.to_string()));
    }
    OtlpAuditRecord {
        event_name: event.event_type.as_str(),
        time,
        warning,
        body: json.to_string(),
        attributes,
    }
}

#[cfg(test)]
mod tests;
