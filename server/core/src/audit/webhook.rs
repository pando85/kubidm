//! The webhook sink: batches of events POSTed to an HTTP endpoint, with a bounded queue,
//! bounded retries and a body format for common log collectors.
//!
//! Delivery is best effort. A full queue drops events and a batch that still fails after
//! its retries is given up; both are counted. Events carry an `event_id` so a receiver can
//! remove the duplicates a retry after a lost response produces.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kubidmd_lib::audit::AuditEvent;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde_json::{json, Value};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::task::JoinHandle;
use tracing::{debug, error, warn};

use super::config::{redacted_url, AuditWebhookConfig, WebhookFormat};
use super::metrics::SinkCounters;
use crate::utils::{read_capped_body, ReadCappedBodyError};

/// The first retry waits this long, each next one twice as long, up to `MAX_BACKOFF`.
const INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(10);
/// The most read of the response to a bulk request, which reports on each event of a batch.
pub(crate) const MAX_BULK_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// One queued event: the event, and its JSON.
pub(crate) type QueuedEvent = (Arc<AuditEvent>, Arc<str>);

pub(crate) struct WebhookSink {
    tx: Option<mpsc::Sender<QueuedEvent>>,
    task: Option<JoinHandle<()>>,
    counters: Arc<SinkCounters>,
}

impl WebhookSink {
    /// Start the sink. `authorization` is the value of the `Authorization` header.
    pub(crate) fn start(
        config: &AuditWebhookConfig,
        authorization: Option<String>,
        counters: Arc<SinkCounters>,
    ) -> Result<Self, String> {
        let mut headers = HeaderMap::new();
        for (name, value) in &config.headers {
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| format!("audit.webhook.headers: invalid header name {name:?}"))?;
            let value = HeaderValue::from_str(value)
                .map_err(|_| format!("audit.webhook.headers: invalid value of header {name}"))?;
            headers.insert(name, value);
        }
        if let Some(authorization) = authorization {
            let mut value = HeaderValue::from_str(authorization.trim())
                .map_err(|_| "audit.webhook.authorization_file: invalid header value")?;
            value.set_sensitive(true);
            headers.insert(AUTHORIZATION, value);
        }
        let client = reqwest::Client::builder()
            .default_headers(headers)
            .timeout(Duration::from_millis(config.timeout_ms))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| format!("audit.webhook: failed to build the HTTP client: {err}"))?;

        let (tx, rx) = mpsc::channel(config.queue_capacity.max(1));
        let worker = Worker {
            client,
            url: config.url.clone(),
            format: config.format,
            batch_size: config.batch_size.max(1),
            flush_interval: Duration::from_millis(config.flush_interval_ms),
            max_retries: config.max_retries,
            counters: counters.clone(),
        };
        let task = tokio::spawn(worker.run(rx));
        Ok(WebhookSink {
            tx: Some(tx),
            task: Some(task),
            counters,
        })
    }

    /// Queue the event, or drop it if the queue is full. Never waits.
    pub(crate) fn send(&self, event: &QueuedEvent) {
        let Some(tx) = &self.tx else {
            return;
        };
        match tx.try_send(event.clone()) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => self.counters.dropped(1),
            Err(TrySendError::Closed(_)) => self.counters.failed(1),
        }
    }

    /// Send what is queued, then stop.
    pub(crate) fn shutdown(&mut self) -> Option<JoinHandle<()>> {
        self.tx = None;
        self.task.take()
    }
}

struct Worker {
    client: reqwest::Client,
    url: url::Url,
    format: WebhookFormat,
    batch_size: usize,
    flush_interval: Duration,
    max_retries: u32,
    counters: Arc<SinkCounters>,
}

impl Worker {
    async fn run(self, mut rx: mpsc::Receiver<QueuedEvent>) {
        let mut batch = Vec::with_capacity(self.batch_size);
        loop {
            // Wait for the first event of a batch, then fill it for at most the flush
            // interval.
            if rx.recv_many(&mut batch, self.batch_size).await == 0 {
                break;
            }
            let deadline = tokio::time::Instant::now() + self.flush_interval;
            let mut closed = false;
            while batch.len() < self.batch_size {
                let limit = self.batch_size - batch.len();
                match tokio::time::timeout_at(deadline, rx.recv_many(&mut batch, limit)).await {
                    Ok(0) => {
                        closed = true;
                        break;
                    }
                    Ok(_) => {}
                    Err(_elapsed) => break,
                }
            }
            self.deliver(&batch).await;
            batch.clear();
            if closed {
                break;
            }
        }
        debug!("Stopped the audit webhook sink");
    }

    async fn deliver(&self, batch: &[QueuedEvent]) {
        let count = batch.len() as u64;
        let (content_type, body) = encode_batch(self.format, batch);
        let mut backoff = INITIAL_BACKOFF;
        for attempt in 0..=self.max_retries {
            if attempt > 0 {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
            let response = self
                .client
                .post(self.url.clone())
                .header(CONTENT_TYPE, content_type)
                .body(body.clone())
                .send()
                .await;
            match response {
                Ok(response) if response.status().is_success() => {
                    if self.format == WebhookFormat::ElasticBulk {
                        // A bulk request succeeds as a whole and reports each item.
                        let result = read_capped_body(response, MAX_BULK_RESPONSE_BYTES).await;
                        match result.map(|body| serde_json::from_slice::<Value>(&body)) {
                            Ok(Ok(result)) if result.get("errors") == Some(&Value::Bool(true)) => {
                                warn!(
                                    url = %redacted_url(&self.url),
                                    "The audit webhook bulk request had item errors"
                                );
                                self.counters.failed(count);
                                return;
                            }
                            // The request succeeded, only its report was not read.
                            Err(ReadCappedBodyError::TooLarge) => warn!(
                                url = %redacted_url(&self.url),
                                "The audit webhook bulk response is too large to check for item errors"
                            ),
                            _ => {}
                        }
                    }
                    self.counters.emitted(count);
                    return;
                }
                Ok(response) => {
                    let status = response.status();
                    let retryable = status.is_server_error()
                        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
                        || status == reqwest::StatusCode::REQUEST_TIMEOUT;
                    warn!(
                        url = %redacted_url(&self.url),
                        %status,
                        attempt,
                        "The audit webhook refused a batch"
                    );
                    if !retryable {
                        break;
                    }
                }
                Err(err) => {
                    warn!(
                        url = %redacted_url(&self.url),
                        err = %err.without_url(),
                        attempt,
                        "Failed to send a batch to the audit webhook"
                    );
                }
            }
        }
        error!(
            url = %redacted_url(&self.url),
            events = count,
            "Gave up delivering a batch of audit events to the webhook"
        );
        self.counters.failed(count);
    }
}

/// The content type and the body of a request carrying `batch` in `format`.
pub(crate) fn encode_batch(
    format: WebhookFormat,
    batch: &[QueuedEvent],
) -> (&'static str, Vec<u8>) {
    match format {
        WebhookFormat::Ndjson => {
            let mut body = String::new();
            for (_, json) in batch {
                body.push_str(json);
                body.push('\n');
            }
            ("application/x-ndjson", body.into_bytes())
        }
        WebhookFormat::JsonArray => {
            let mut body = String::from("[");
            for (index, (_, json)) in batch.iter().enumerate() {
                if index > 0 {
                    body.push(',');
                }
                body.push_str(json);
            }
            body.push(']');
            ("application/json", body.into_bytes())
        }
        WebhookFormat::SplunkHec => {
            // HEC takes concatenated event objects.
            let mut body = String::new();
            for (event, json) in batch {
                let mut envelope = json!({
                    "time": event.time.unix_timestamp_nanos() as f64 / 1e9,
                    "source": "kubidm",
                    "sourcetype": "kubidm:audit",
                    "event": raw(json),
                });
                if let (Some(node_id), Value::Object(fields)) = (event.node_id, &mut envelope) {
                    fields.insert("host".to_string(), Value::String(node_id.to_string()));
                }
                body.push_str(&envelope.to_string());
                body.push('\n');
            }
            ("application/json", body.into_bytes())
        }
        WebhookFormat::Loki => {
            // One stream per event type and outcome: a small, bounded label set.
            let mut streams: BTreeMap<(&str, &str), Vec<Value>> = BTreeMap::new();
            for (event, json) in batch {
                streams
                    .entry((event.event_type.as_str(), event.outcome.as_str()))
                    .or_default()
                    .push(json!([
                        event.time.unix_timestamp_nanos().to_string(),
                        json.as_ref()
                    ]));
            }
            let streams: Vec<Value> = streams
                .into_iter()
                .map(|((event_type, outcome), values)| {
                    json!({
                        "stream": {
                            "service_name": "kubidm",
                            "source": "audit",
                            "event_type": event_type,
                            "outcome": outcome,
                        },
                        "values": values,
                    })
                })
                .collect();
            (
                "application/json",
                json!({ "streams": streams }).to_string().into_bytes(),
            )
        }
        WebhookFormat::ElasticBulk => {
            // `create` works for indices and data streams; the target is in the URL.
            let mut body = String::new();
            for (event, json) in batch {
                let mut document = raw(json);
                if let Value::Object(fields) = &mut document {
                    if let Ok(timestamp) = event
                        .time
                        .format(&time::format_description::well_known::Rfc3339)
                    {
                        fields.insert("@timestamp".to_string(), Value::String(timestamp));
                    }
                }
                body.push_str("{\"create\":{}}\n");
                body.push_str(&document.to_string());
                body.push('\n');
            }
            ("application/x-ndjson", body.into_bytes())
        }
    }
}

/// The event JSON `json` as a value. It was produced by serde_json, so it parses.
fn raw(json: &str) -> Value {
    serde_json::from_str(json).unwrap_or_else(|_| Value::String(json.to_string()))
}
