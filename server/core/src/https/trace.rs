//! Reimplementation of tower-http's DefaultMakeSpan that only runs at "INFO" level for our own needs.

use crate::https::LoggerType;
use axum::http::{Request, Uri};
use kubidm_proto::constants::KOPID;
use std::fmt;
use tower_http::trace::OnRequest;
use tracing::{Level, Span};
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Shown in place of anything in a URL that may be a secret.
const HIDDEN: &str = "<hidden>";

/// Kubidm: a request URI as it is logged: the path, and the names of the query parameters.
///
/// The values are always hidden, whatever the name, because some are secrets that still work
/// when the log is read, such as the token of a credential reset link. A parameter without a
/// name or without a value is hidden as a whole, because it may be a bare token. The same goes
/// for a query whose `?` was encoded into the path, as some mail clients do with links. No
/// route has a secret in its path.
struct LoggedUri<'a>(&'a Uri);

impl fmt::Display for LoggedUri<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.0.path();
        let encoded_query = path
            .as_bytes()
            .windows(3)
            .position(|window| window.eq_ignore_ascii_case(b"%3f"))
            .and_then(|at| path.get(..at));
        match encoded_query {
            Some(path) => write!(f, "{path}%3F{HIDDEN}")?,
            None => f.write_str(path)?,
        }

        let Some(query) = self.0.query() else {
            return Ok(());
        };
        for (index, param) in query.split('&').enumerate() {
            f.write_str(if index == 0 { "?" } else { "&" })?;
            match param.split_once('=') {
                // The value of `dG9rZW4==` is only the padding of a bare token.
                Some((name, value)) if !value.trim_matches('=').is_empty() => {
                    write!(f, "{name}={HIDDEN}")?
                }
                _ => f.write_str(HIDDEN)?,
            }
        }
        Ok(())
    }
}

/// The default way Spans will be created for Trace.
///
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct SpanCreator {
    pub(crate) log_engine: LoggerType,
}

impl<B> tower_http::trace::MakeSpan<B> for SpanCreator {
    fn make_span(&mut self, request: &Request<B>) -> Span {
        // Needs to be at info to ensure that there is always a span for each
        // tracing event to hook into.
        //
        // NOTE: There is a directive in the logging pipeline setup to force this
        // span to always be at the info level. If this is not done, then there
        // will not be an event uuid available which causes TONS of problems. Like
        // crashing.

        // This marks some spans as deferred on "noisy" routes that people often don't want
        // to see.
        let is_deferred = request.uri() == "/"
            || request.uri() == "/status"
            || request.uri() == "/healthz"
            || request.uri() == "/readyz"
            || request.uri() == "/metrics";

        tracing::span!(
            Level::INFO,
            "request",
            method = %request.method(),
            uri = %LoggedUri(request.uri()),
            version = ?request.version(),
            kopid = tracing::field::Empty, // filled in later
            connection_address = tracing::field::Empty, // filled in later
            client_address = tracing::field::Empty, // filled in later
            status_code = tracing::field::Empty, // filled in later, used by tracing forest
            http.response.status_code = tracing::field::Empty, // filled in later, used by otel
            latency = tracing::field::Empty, // filled in later
            defer = is_deferred,
        )
    }
}

impl<B> OnRequest<B> for SpanCreator {
    fn on_request(&mut self, request: &axum::http::Request<B>, span: &Span) {
        if let Some(client_conn_info) = request.extensions().get::<crate::https::ClientConnInfo>() {
            span.record(
                "connection_address",
                client_conn_info.connection_addr.to_string(),
            );
            span.record(
                "client_address",
                client_conn_info.client_ip_addr.to_string(),
            );
        };
    }
}

impl<B> tower_http::trace::OnResponse<B> for SpanCreator {
    fn on_response(
        self,
        response: &axum::response::Response<B>,
        latency: std::time::Duration,
        span: &Span,
    ) {
        if let Some(client_conn_info) = response.extensions().get::<crate::https::ClientConnInfo>()
        {
            span.record(
                "connection_address",
                client_conn_info.connection_addr.to_string(),
            );
            span.record(
                "client_address",
                client_conn_info.client_ip_addr.to_string(),
            );
        };

        let kopid = match response.headers().get(KOPID) {
            Some(val) => val.to_str().unwrap_or("<invalid kopid>"),
            None => "<unknown>",
        };

        if self.log_engine == LoggerType::OpenTelemetry {
            span.record(
                self.log_engine.status_code_field(),
                response.status().as_u16(),
            );
            match response.status().is_success() {
                true => span.set_status(opentelemetry::trace::Status::Ok),
                false => span.set_status(opentelemetry::trace::Status::error(format!(
                    "HTTP {}",
                    response.status().as_u16()
                ))),
            }
        } else {
            span.record(
                self.log_engine.status_code_field(),
                response.status().as_u16() as u64,
            );
            // don't need these in otel because they're alreayd in th
            span.record("latency", latency.as_millis());
        }
        span.record("kopid", kopid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use tower_http::trace::MakeSpan;
    use tracing::{field, span, Event, Metadata, Subscriber};

    const TOKEN: &str = "8qDRG-AE1qC-zjjAT-0Fkd6";

    fn logged(uri: &str) -> String {
        LoggedUri(&uri.parse().expect("uri")).to_string()
    }

    #[test]
    fn uri_without_query_is_logged() {
        for uri in ["/", "/status", "/v1/person/alice/_attr/mail", "/ui/a%20b"] {
            assert_eq!(logged(uri), uri);
        }
        // The path only, also when the client sends an absolute URI (as in HTTP/2).
        assert_eq!(
            logged("https://user:pass@idm.example.com/ui/apps"),
            "/ui/apps"
        );
    }

    #[test]
    fn uri_query_values_are_hidden() {
        for (uri, expected) in [
            (
                format!("/ui/reset?token={TOKEN}"),
                "/ui/reset?token=<hidden>",
            ),
            (
                format!("/ui/login/oauth2_landing?code={TOKEN}&state={TOKEN}"),
                "/ui/login/oauth2_landing?code=<hidden>&state=<hidden>",
            ),
            // Unknown names, and values with more separators in them.
            (
                format!("/a?x={TOKEN}=&y=/b?token={TOKEN}"),
                "/a?x=<hidden>&y=<hidden>",
            ),
            // Bare tokens, with and without padding.
            (format!("/ui/reset?{TOKEN}"), "/ui/reset?<hidden>"),
            (format!("/ui/reset?{TOKEN}=="), "/ui/reset?<hidden>"),
            (
                format!("/ui/reset?a=1&{TOKEN}="),
                "/ui/reset?a=<hidden>&<hidden>",
            ),
            // An encoded question mark.
            (format!("/ui/reset%3Ftoken={TOKEN}"), "/ui/reset%3F<hidden>"),
            (
                format!("/ui/reset%3ftoken%3D{TOKEN}?a=1"),
                "/ui/reset%3F<hidden>?a=<hidden>",
            ),
        ] {
            let logged = logged(&uri);
            assert_eq!(logged, expected);
            assert!(!logged.contains(TOKEN));
        }
    }

    /// Collects the fields of the spans created on the thread it is the default subscriber of.
    #[derive(Clone, Default)]
    struct SpanFields(Arc<Mutex<BTreeMap<&'static str, String>>>);

    impl Subscriber for SpanFields {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, attributes: &span::Attributes<'_>) -> span::Id {
            struct Fields<'a>(&'a mut BTreeMap<&'static str, String>);
            impl field::Visit for Fields<'_> {
                fn record_debug(&mut self, field: &field::Field, value: &dyn fmt::Debug) {
                    self.0.insert(field.name(), format!("{value:?}"));
                }
            }
            attributes.record(&mut Fields(&mut self.0.lock().expect("fields")));
            span::Id::from_u64(1)
        }
        fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
        fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
        fn event(&self, _: &Event<'_>) {}
        fn enter(&self, _: &span::Id) {}
        fn exit(&self, _: &span::Id) {}
    }

    /// The fields of the span that is created for a request.
    fn span_fields(uri: &str) -> BTreeMap<&'static str, String> {
        let request = Request::builder().uri(uri).body(()).expect("request");
        let fields = SpanFields::default();
        tracing::subscriber::with_default(fields.clone(), || {
            let _span = SpanCreator {
                log_engine: LoggerType::TracingForest,
            }
            .make_span(&request);
        });
        let fields = fields.0.lock().expect("fields");
        fields.clone()
    }

    #[test]
    fn request_span_has_no_query_values() {
        let fields = span_fields(&format!("/ui/reset?token={TOKEN}"));
        assert_eq!(
            fields.get("uri").map(String::as_str),
            Some("/ui/reset?token=<hidden>")
        );
        assert!(fields.values().all(|value| !value.contains(TOKEN)));
    }

    #[test]
    fn request_span_defers_noisy_routes() {
        for (uri, defer) in [
            ("/", "true"),
            ("/status", "true"),
            ("/healthz", "true"),
            ("/readyz", "true"),
            ("/metrics", "true"),
            ("/status?a=1", "false"),
            ("/ui/apps", "false"),
        ] {
            let fields = span_fields(uri);
            assert_eq!(
                fields.get("defer").map(String::as_str),
                Some(defer),
                "{uri}"
            );
        }
    }
}
