//! Kubidm: export audit events as OpenTelemetry log records over OTLP (gRPC).
//!
//! The exporter uses the endpoint, the `OTEL_EXPORTER_OTLP_HEADERS` authorization and
//! the resource of the trace pipeline. Records are batched and exported by the SDK in
//! the background: [`OtlpAuditLogger::emit`] never waits on the network.

use std::time::{Duration, SystemTime};

use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _, Severity};
use opentelemetry_otlp::{WithExportConfig, WithTonicConfig};
use opentelemetry_sdk::logs::{SdkLogger, SdkLoggerProvider};

use crate::pipeline::{otlp_metadata, otlp_resource};

/// The instrumentation scope of the audit log records.
pub const AUDIT_OTLP_SCOPE: &str = "kubidm.audit";

/// One audit event, as a log record.
pub struct OtlpAuditRecord {
    /// The stable `event_type`, which is also the record's event name.
    pub event_name: &'static str,
    pub time: SystemTime,
    /// True when the event reports a failure or a denial: the record is then a warning.
    pub warning: bool,
    /// The event as JSON.
    pub body: String,
    /// Attributes to index the record by, such as `kubidm.audit.outcome`.
    pub attributes: Vec<(&'static str, String)>,
}

pub struct OtlpAuditLogger {
    provider: SdkLoggerProvider,
    logger: SdkLogger,
}

impl OtlpAuditLogger {
    /// Build the exporter to `endpoint` (eg `http://localhost:4317`). It must be called
    /// within a Tokio runtime.
    pub fn new(endpoint: &str) -> Result<Self, String> {
        let exporter = opentelemetry_otlp::LogExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .with_metadata(otlp_metadata())
            .with_timeout(Duration::from_secs(5))
            .build()
            .map_err(|err| err.to_string())?;

        let provider = SdkLoggerProvider::builder()
            .with_batch_exporter(exporter)
            .with_resource(otlp_resource())
            .build();
        let logger = provider.logger(AUDIT_OTLP_SCOPE);
        Ok(OtlpAuditLogger { provider, logger })
    }

    /// Queue `record` for export.
    pub fn emit(&self, record: OtlpAuditRecord) {
        let mut log_record = self.logger.create_log_record();
        log_record.set_event_name(record.event_name);
        log_record.set_timestamp(record.time);
        log_record.set_observed_timestamp(SystemTime::now());
        if record.warning {
            log_record.set_severity_number(Severity::Warn);
            log_record.set_severity_text("WARN");
        } else {
            log_record.set_severity_number(Severity::Info);
            log_record.set_severity_text("INFO");
        }
        log_record.set_body(AnyValue::from(record.body));
        log_record.add_attribute("event.name", record.event_name);
        for (key, value) in record.attributes {
            log_record.add_attribute(key, value);
        }
        self.logger.emit(log_record);
    }

    /// Export what is queued and stop.
    pub fn shutdown(&self) {
        if let Err(err) = self.provider.shutdown() {
            eprintln!("Failed to shut down the OTLP audit log exporter: {err}");
        }
    }
}
