use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::HeaderMap;
use axum::routing::post;
use axum::Router;
use kubidmd_lib::audit::{AuditEvent, AuditEventType, AuditMetrics, AuditOutcome, AuditSender};
use serde_json::Value;
use tokio::sync::Mutex;

use super::config::{AuditConfig, AuditJsonConfig, AuditWebhookConfig, WebhookFormat};
use super::metrics::{AuditDispatchMetrics, SinkCounters};
use super::webhook::{encode_batch, QueuedEvent, WebhookSink, MAX_BULK_RESPONSE_BYTES};
use super::{AuditDispatcher, SINK_JSON, SINK_WEBHOOK};

fn event(event_type: AuditEventType, outcome: AuditOutcome) -> QueuedEvent {
    let mut event = AuditEvent::new(event_type, outcome, Duration::from_secs(1_700_000_000));
    event.node_id = Some(uuid::uuid!("00000000-0000-0000-0000-0000000000aa"));
    let json = serde_json::to_string(&event).expect("serialize");
    (Arc::new(event), Arc::from(json))
}

fn batch() -> Vec<QueuedEvent> {
    vec![
        event(AuditEventType::AuthSucceeded, AuditOutcome::Success),
        event(AuditEventType::AuthFailed, AuditOutcome::Failure),
        event(AuditEventType::AuthFailed, AuditOutcome::Failure),
    ]
}

fn body(format: WebhookFormat) -> (&'static str, String) {
    let (content_type, body) = encode_batch(format, &batch());
    (content_type, String::from_utf8(body).expect("utf8"))
}

#[test]
fn ndjson_is_one_event_per_line() {
    let (content_type, body) = body(WebhookFormat::Ndjson);
    assert_eq!(content_type, "application/x-ndjson");
    let lines: Vec<Value> = body
        .lines()
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[1]["event_type"], "auth.failed");
}

#[test]
fn json_array_is_an_array_of_events() {
    let (content_type, body) = body(WebhookFormat::JsonArray);
    assert_eq!(content_type, "application/json");
    let events: Vec<Value> = serde_json::from_str(&body).expect("array");
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["event_type"], "auth.succeeded");
}

#[test]
fn splunk_hec_wraps_each_event() {
    let (_, body) = body(WebhookFormat::SplunkHec);
    let envelopes: Vec<Value> = serde_json::Deserializer::from_str(&body)
        .into_iter::<Value>()
        .map(|value| value.expect("envelope"))
        .collect();
    assert_eq!(envelopes.len(), 3);
    let first = &envelopes[0];
    assert_eq!(first["time"], 1_700_000_000.0);
    assert_eq!(first["sourcetype"], "kubidm:audit");
    assert_eq!(first["source"], "kubidm");
    assert_eq!(first["host"], "00000000-0000-0000-0000-0000000000aa");
    assert_eq!(first["event"]["event_type"], "auth.succeeded");
}

#[test]
fn loki_groups_events_into_streams() {
    let (_, body) = body(WebhookFormat::Loki);
    let push: Value = serde_json::from_str(&body).expect("push");
    let streams = push["streams"].as_array().expect("streams");
    // auth.failed/failure and auth.succeeded/success.
    assert_eq!(streams.len(), 2);
    let failed = &streams[0];
    assert_eq!(failed["stream"]["event_type"], "auth.failed");
    assert_eq!(failed["stream"]["outcome"], "failure");
    assert_eq!(failed["stream"]["service_name"], "kubidm");
    let values = failed["values"].as_array().expect("values");
    assert_eq!(values.len(), 2);
    assert_eq!(values[0][0], "1700000000000000000");
    let line: Value = serde_json::from_str(values[0][1].as_str().expect("line")).expect("json");
    assert_eq!(line["event_type"], "auth.failed");
}

#[test]
fn elastic_bulk_creates_documents_with_a_timestamp() {
    let (content_type, body) = body(WebhookFormat::ElasticBulk);
    assert_eq!(content_type, "application/x-ndjson");
    let lines: Vec<Value> = body
        .lines()
        .map(|line| serde_json::from_str(line).expect("json line"))
        .collect();
    assert_eq!(lines.len(), 6);
    assert_eq!(lines[0], serde_json::json!({"create": {}}));
    assert_eq!(lines[1]["@timestamp"], "2023-11-14T22:13:20Z");
    assert_eq!(lines[1]["event_type"], "auth.succeeded");
}

#[test]
fn config_parses_and_validates() {
    let config: AuditConfig = toml::from_str(
        r#"
        log = false

        [json]
        path = "/var/log/kubidm/audit.jsonl"
        max_files = 3

        [otlp]
        endpoint = "http://otel:4317"

        [webhook]
        url = "https://splunk.example.com:8088/services/collector/event"
        format = "splunk_hec"
        authorization_file = "/data/hec-token"
        headers = { "X-Splunk-Request-Channel" = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" }
        batch_size = 50
        "#,
    )
    .expect("parse");
    assert!(!config.log);
    assert_eq!(config.json.as_ref().map(|json| json.max_files), Some(3));
    assert_eq!(
        config.json.as_ref().map(|json| json.max_file_size_bytes),
        Some(100 * 1024 * 1024)
    );
    let webhook = config.webhook.as_ref().expect("webhook");
    assert_eq!(webhook.format, WebhookFormat::SplunkHec);
    assert_eq!(webhook.batch_size, 50);
    assert_eq!(webhook.queue_capacity, 10_000);
    config.validate().expect("valid");

    // An Authorization header belongs in a file, not in server.toml.
    let mut bad = config.clone();
    if let Some(webhook) = bad.webhook.as_mut() {
        webhook
            .headers
            .insert("Authorization".to_string(), "Bearer secret".to_string());
    }
    assert!(bad.validate().is_err());

    let unknown = toml::from_str::<AuditConfig>("[webhook]\nurl = \"https://x\"\nretries = 3\n");
    assert!(unknown.is_err(), "unknown fields are refused");
}

#[test]
fn json_path_dash_is_stdout() {
    let config = AuditJsonConfig {
        path: Some("-".into()),
        ..AuditJsonConfig::default()
    };
    assert!(config.file().is_none());
}

#[test]
fn webhook_debug_hides_credentials() {
    let mut config = AuditWebhookConfig::new(
        url::Url::parse("https://user:pass@example.com/hook?token=secret").expect("url"),
    );
    config
        .headers
        .insert("X-Api-Key".to_string(), "secret-value".to_string());
    let debug = format!("{config:?}");
    assert!(!debug.contains("secret"), "{debug}");
    assert!(!debug.contains("pass"), "{debug}");
    let display = AuditConfig {
        webhook: Some(config),
        ..AuditConfig::default()
    }
    .to_string();
    assert!(!display.contains("secret"), "{display}");
}

#[test]
fn metrics_render_every_sink() {
    let queue = Arc::new(AuditMetrics::default());
    let mut metrics = AuditDispatchMetrics::new(queue);
    let webhook = metrics.add_sink(SINK_WEBHOOK);
    webhook.emitted(4);
    webhook.dropped(2);
    webhook.failed(1);
    let rendered = metrics.render();
    assert!(rendered.contains("# TYPE kubidm_audit_events_emitted_total counter"));
    assert!(rendered.contains("kubidm_audit_events_emitted_total{sink=\"queue\"} 0"));
    assert!(rendered.contains("kubidm_audit_events_emitted_total{sink=\"webhook\"} 4"));
    assert!(rendered.contains("kubidm_audit_events_dropped_total{sink=\"webhook\"} 2"));
    assert!(rendered.contains("kubidm_audit_events_failed_total{sink=\"webhook\"} 1"));
}

type Received = Arc<Mutex<Vec<(Option<String>, String)>>>;

/// A webhook receiver on a free local port.
async fn collector() -> (url::Url, Received) {
    async fn receive(State(received): State<Received>, headers: HeaderMap, body: String) {
        let authorization = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        received.lock().await.push((authorization, body));
    }
    let received = Received::default();
    let app = Router::new()
        .route("/hook", post(receive))
        .with_state(received.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let url = url::Url::parse(&format!("http://{addr}/hook")).expect("url");
    (url, received)
}

#[tokio::test]
async fn webhook_delivers_batches_with_authorization() {
    let (url, received) = collector().await;
    let mut config = AuditWebhookConfig::new(url);
    config.batch_size = 2;
    config.flush_interval_ms = 50;
    let counters = Arc::new(SinkCounters::default());
    let mut sink = WebhookSink::start(
        &config,
        Some("Bearer audit-token\n".to_string()),
        counters.clone(),
    )
    .expect("start");
    for queued in batch() {
        sink.send(&queued);
    }
    if let Some(task) = sink.shutdown() {
        task.await.expect("join");
    }
    let received = received.lock().await;
    assert_eq!(received.len(), 2, "a full batch of 2 and the rest");
    assert_eq!(received[0].0.as_deref(), Some("Bearer audit-token"));
    let lines: usize = received.iter().map(|(_, body)| body.lines().count()).sum();
    assert_eq!(lines, 3);
    assert_eq!(counters.emitted_total(), 3);
    assert_eq!(counters.failed_total(), 0);
}

#[tokio::test]
async fn webhook_gives_up_after_bounded_retries() {
    // Nothing listens on this port: every attempt fails at once.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let mut config =
        AuditWebhookConfig::new(url::Url::parse(&format!("http://{addr}/hook")).expect("url"));
    config.max_retries = 1;
    config.flush_interval_ms = 10;
    let counters = Arc::new(SinkCounters::default());
    let mut sink = WebhookSink::start(&config, None, counters.clone()).expect("start");
    sink.send(&event(AuditEventType::AuthFailed, AuditOutcome::Failure));
    if let Some(task) = sink.shutdown() {
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("bounded")
            .expect("join");
    }
    assert_eq!(counters.failed_total(), 1);
    assert_eq!(counters.emitted_total(), 0);
}

/// Send one event to a bulk endpoint that answers `response`, and return the counters.
async fn bulk_delivery(response: String) -> Arc<SinkCounters> {
    let app = Router::new().route("/_bulk", post(move || async move { response }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let mut config =
        AuditWebhookConfig::new(url::Url::parse(&format!("http://{addr}/_bulk")).expect("url"));
    config.format = WebhookFormat::ElasticBulk;
    config.flush_interval_ms = 10;
    let counters = Arc::new(SinkCounters::default());
    let mut sink = WebhookSink::start(&config, None, counters.clone()).expect("start");
    sink.send(&event(AuditEventType::AuthFailed, AuditOutcome::Failure));
    if let Some(task) = sink.shutdown() {
        task.await.expect("join");
    }
    counters
}

#[tokio::test]
async fn bulk_responses_are_checked_up_to_a_limit() {
    let counters = bulk_delivery(r#"{"errors":false}"#.to_string()).await;
    assert_eq!((counters.emitted_total(), counters.failed_total()), (1, 0));
    let counters = bulk_delivery(r#"{"errors":true}"#.to_string()).await;
    assert_eq!((counters.emitted_total(), counters.failed_total()), (0, 1));
    // Not read to the end: the request itself succeeded.
    let padding = " ".repeat(MAX_BULK_RESPONSE_BYTES);
    let counters = bulk_delivery(format!(r#"{padding}{{"errors":true}}"#)).await;
    assert_eq!((counters.emitted_total(), counters.failed_total()), (1, 0));
}

#[tokio::test]
async fn overflow_drops_and_never_blocks() {
    // A receiver that never answers: the webhook worker is stuck on its first batch.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut config =
        AuditWebhookConfig::new(url::Url::parse(&format!("http://{addr}/hook")).expect("url"));
    config.batch_size = 10;
    config.queue_capacity = 10;
    config.flush_interval_ms = 1;
    config.timeout_ms = 60_000;
    let dir = tempfile::tempdir().expect("tempdir");
    let audit_config = AuditConfig {
        log: false,
        json: Some(AuditJsonConfig {
            path: Some(dir.path().join("audit.jsonl")),
            queue_capacity: 10,
            ..AuditJsonConfig::default()
        }),
        otlp: None,
        webhook: Some(config),
    };

    let (sender, receiver) = AuditSender::channel(100, None);
    let mut dispatcher =
        AuditDispatcher::start(&audit_config, None, receiver.metrics()).expect("start");
    let metrics = dispatcher.metrics();

    let total: u64 = 20_000;
    let start = Instant::now();
    for _ in 0..total {
        // The request path: never waits, whatever the state of the queue.
        sender.emit(
            event(AuditEventType::AuthFailed, AuditOutcome::Failure)
                .0
                .as_ref()
                .clone(),
        );
    }
    let emit_elapsed = start.elapsed();
    let queue = sender.metrics();
    assert_eq!(queue.queued() + queue.queue_dropped(), total);
    assert!(queue.queue_dropped() > 0, "the central queue overflowed");

    // The dispatcher: never waits on a sink.
    let mut receiver = receiver;
    let start = Instant::now();
    for event in receiver.drain() {
        dispatcher.dispatch(event);
    }
    for _ in 0..total {
        dispatcher.dispatch(
            event(AuditEventType::AuthFailed, AuditOutcome::Failure)
                .0
                .as_ref()
                .clone(),
        );
    }
    let dispatch_elapsed = start.elapsed();
    assert!(
        emit_elapsed < Duration::from_secs(5) && dispatch_elapsed < Duration::from_secs(5),
        "emit {emit_elapsed:?}, dispatch {dispatch_elapsed:?}"
    );

    let webhook = metrics.sink(SINK_WEBHOOK).expect("webhook counters");
    assert!(webhook.dropped_total() > 0, "the webhook buffer overflowed");
    let dispatched = queue.queued() + total;
    assert!(webhook.dropped_total() <= dispatched);

    // Stop the stuck worker rather than wait for its timeout.
    drop(listener);
    if let Some(json) = dispatcher.json.as_mut() {
        json.shutdown();
    }
    let json = metrics.sink(SINK_JSON).expect("json counters");
    assert_eq!(json.emitted_total() + json.dropped_total(), dispatched);
    if let Some(task) = dispatcher.webhook.as_mut().and_then(WebhookSink::shutdown) {
        task.abort();
    }
}
