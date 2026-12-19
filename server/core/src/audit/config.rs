//! The `[audit]` section of `server.toml`: where the audit events go.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use url::Url;

/// The audit event sinks. Every sink is independent: an event goes to all of them.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Write each event to the server log, as one line of JSON. Defaults to true, which is
    /// how the server reported its audit events before the other sinks existed.
    #[serde(default = "default_true")]
    pub log: bool,
    /// JSON lines to stdout or to a file.
    #[serde(default)]
    pub json: Option<AuditJsonConfig>,
    /// OpenTelemetry log records over OTLP gRPC.
    #[serde(default)]
    pub otlp: Option<AuditOtlpConfig>,
    /// Batches of events POSTed to an HTTP endpoint.
    #[serde(default)]
    pub webhook: Option<AuditWebhookConfig>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        AuditConfig {
            log: true,
            json: None,
            otlp: None,
            webhook: None,
        }
    }
}

/// `[audit.json]`: one JSON event per line.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditJsonConfig {
    /// The file to append the events to. Unset, or `-`, writes them to stdout.
    #[serde(default)]
    pub path: Option<PathBuf>,
    /// Rotate the file once it would grow beyond this size. Defaults to 100 MiB.
    #[serde(default = "default_max_file_size_bytes")]
    pub max_file_size_bytes: u64,
    /// The number of rotated files kept next to the file (`<path>.1` is the most recent).
    /// Defaults to 5.
    #[serde(default = "default_max_files")]
    pub max_files: usize,
    /// The events waiting to be written. Beyond it, events are dropped and counted.
    /// Defaults to 10000.
    #[serde(default = "default_queue_capacity")]
    pub queue_capacity: usize,
}

impl Default for AuditJsonConfig {
    fn default() -> Self {
        AuditJsonConfig {
            path: None,
            max_file_size_bytes: default_max_file_size_bytes(),
            max_files: default_max_files(),
            queue_capacity: default_queue_capacity(),
        }
    }
}

impl AuditJsonConfig {
    /// The file to write to, `None` for stdout.
    pub fn file(&self) -> Option<&Path> {
        self.path
            .as_deref()
            .filter(|path| path.as_os_str() != "-" && !path.as_os_str().is_empty())
    }
}

/// `[audit.otlp]`: the events as OpenTelemetry log records.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditOtlpConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// The OTLP gRPC endpoint. Defaults to `otel_grpc_endpoint`.
    #[serde(default)]
    pub endpoint: Option<String>,
}

impl Default for AuditOtlpConfig {
    fn default() -> Self {
        AuditOtlpConfig {
            enabled: true,
            endpoint: None,
        }
    }
}

/// The body of the webhook requests.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WebhookFormat {
    /// One event per line (`application/x-ndjson`).
    #[default]
    Ndjson,
    /// A JSON array of events.
    JsonArray,
    /// Splunk HTTP Event Collector events, for `/services/collector/event`.
    SplunkHec,
    /// A Loki push request, for `/loki/api/v1/push`.
    Loki,
    /// An Elasticsearch bulk request, for `/<index or data stream>/_bulk`.
    ElasticBulk,
}

impl WebhookFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            WebhookFormat::Ndjson => "ndjson",
            WebhookFormat::JsonArray => "json_array",
            WebhookFormat::SplunkHec => "splunk_hec",
            WebhookFormat::Loki => "loki",
            WebhookFormat::ElasticBulk => "elastic_bulk",
        }
    }
}

impl std::str::FromStr for WebhookFormat {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "ndjson" => Ok(WebhookFormat::Ndjson),
            "json_array" => Ok(WebhookFormat::JsonArray),
            "splunk_hec" => Ok(WebhookFormat::SplunkHec),
            "loki" => Ok(WebhookFormat::Loki),
            "elastic_bulk" => Ok(WebhookFormat::ElasticBulk),
            other => Err(format!(
                "unknown audit webhook format {other:?}: expected one of ndjson, json_array, \
                 splunk_hec, loki, elastic_bulk"
            )),
        }
    }
}

impl fmt::Display for WebhookFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `[audit.webhook]`: batches of events POSTed to `url`. Delivery is best effort: a
/// batch is retried `max_retries` times, then counted as failed; events beyond
/// `queue_capacity` are dropped and counted.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuditWebhookConfig {
    pub url: Url,
    #[serde(default)]
    pub format: WebhookFormat,
    /// A file whose content is the value of the `Authorization` header, eg
    /// `Bearer <token>` or `Splunk <token>`.
    #[serde(default)]
    pub authorization_file: Option<PathBuf>,
    /// More headers of every request. Not for secrets: use `authorization_file`.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// The most events in one request. Defaults to 100.
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    /// How long a batch waits to fill before it is sent. Defaults to 1000 ms.
    #[serde(default = "default_flush_interval_ms")]
    pub flush_interval_ms: u64,
    /// The events waiting to be sent. Beyond it, events are dropped and counted.
    /// Defaults to 10000.
    #[serde(default = "default_queue_capacity")]
    pub queue_capacity: usize,
    /// Retries of a batch that failed with a network error, a 408, a 429 or a 5xx.
    /// Defaults to 3.
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    /// The timeout of one request. Defaults to 10000 ms.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

impl fmt::Debug for AuditWebhookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The URL may carry credentials in its query: only show where it goes.
        f.debug_struct("AuditWebhookConfig")
            .field("url", &redacted_url(&self.url))
            .field("format", &self.format)
            .field("authorization_file", &self.authorization_file)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("batch_size", &self.batch_size)
            .field("flush_interval_ms", &self.flush_interval_ms)
            .field("queue_capacity", &self.queue_capacity)
            .field("max_retries", &self.max_retries)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

impl AuditWebhookConfig {
    pub fn new(url: Url) -> Self {
        AuditWebhookConfig {
            url,
            format: WebhookFormat::default(),
            authorization_file: None,
            headers: BTreeMap::new(),
            batch_size: default_batch_size(),
            flush_interval_ms: default_flush_interval_ms(),
            queue_capacity: default_queue_capacity(),
            max_retries: default_max_retries(),
            timeout_ms: default_timeout_ms(),
        }
    }
}

/// `url` without its credentials, query and fragment, for logs.
pub(crate) fn redacted_url(url: &Url) -> String {
    let mut url = url.clone();
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

impl AuditConfig {
    /// Check the values that serde cannot.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(json) = &self.json {
            if json.max_files == 0 {
                return Err("audit.json.max_files must be at least 1".to_string());
            }
            if json.max_file_size_bytes < 4096 {
                return Err("audit.json.max_file_size_bytes must be at least 4096".to_string());
            }
            if json.queue_capacity == 0 {
                return Err("audit.json.queue_capacity must be at least 1".to_string());
            }
        }
        if let Some(webhook) = &self.webhook {
            if !matches!(webhook.url.scheme(), "http" | "https") {
                return Err("audit.webhook.url must be an http or https URL".to_string());
            }
            if webhook.batch_size == 0 {
                return Err("audit.webhook.batch_size must be at least 1".to_string());
            }
            if webhook.queue_capacity < webhook.batch_size {
                return Err(
                    "audit.webhook.queue_capacity must be at least audit.webhook.batch_size"
                        .to_string(),
                );
            }
            if webhook.timeout_ms == 0 {
                return Err("audit.webhook.timeout_ms must be greater than 0".to_string());
            }
            for (name, value) in &webhook.headers {
                reqwest::header::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|_| format!("audit.webhook.headers: invalid header name {name:?}"))?;
                reqwest::header::HeaderValue::from_str(value).map_err(|_| {
                    format!("audit.webhook.headers: invalid value of header {name:?}")
                })?;
                if name.eq_ignore_ascii_case("authorization") {
                    return Err("audit.webhook.headers: set the Authorization header with \
                         audit.webhook.authorization_file, so it is not in server.toml"
                        .to_string());
                }
            }
        }
        Ok(())
    }
}

impl fmt::Display for AuditConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "audit: log: {}", self.log)?;
        if let Some(json) = &self.json {
            match json.file() {
                Some(path) => write!(f, ", json: {}", path.display())?,
                None => write!(f, ", json: stdout")?,
            }
        }
        if let Some(otlp) = self.otlp.as_ref().filter(|otlp| otlp.enabled) {
            write!(
                f,
                ", otlp: {}",
                otlp.endpoint.as_deref().unwrap_or("otel_grpc_endpoint")
            )?;
        }
        if let Some(webhook) = &self.webhook {
            write!(
                f,
                ", webhook: {} ({})",
                redacted_url(&webhook.url),
                webhook.format
            )?;
        }
        Ok(())
    }
}

fn default_true() -> bool {
    true
}

fn default_max_file_size_bytes() -> u64 {
    100 * 1024 * 1024
}

fn default_max_files() -> usize {
    5
}

fn default_queue_capacity() -> usize {
    10_000
}

fn default_batch_size() -> usize {
    100
}

fn default_flush_interval_ms() -> u64 {
    1000
}

fn default_max_retries() -> u32 {
    3
}

fn default_timeout_ms() -> u64 {
    10_000
}
