# Monitoring the platform

The monitoring design of Kubidm is still very much in its infancy -
[take part in the discussion at github.com/kanidm/kanidm/issues/216](https://github.com/kanidm/kanidm/issues/216).

## kubidmd status endpoint

kubidmd currently responds to HTTP GET requests at the `/status` endpoint with a JSON object of either "true" or
"false". `true` indicates that the platform is responding to requests.

| URL                | `<hostname>/status`                              |
| ------------------ | ------------------------------------------------ |
| Example URL        | `https://example.com/status`                     |
| Expected response  | One of either `true` or `false` (without quotes) |
| Additional Headers | x-kubidm-opid                                    |
| Content Type       | application/json                                 |
| Cookies            | kubidm-session                                   |

For load balancer and orchestrator probes use `/healthz`, `/readyz` and `/maintenance`, and for alerting the Prometheus
`/metrics` endpoint: see [Health endpoints and metrics](runbooks/health_and_metrics.md).

## OpenTelemetry Tracing

Configure OTLP trace exports by setting a `otel_grpc_endpoint` in the server configuration. This'll enable
[OpenTelemetry traces](https://opentelemetry.io) to be sent for observability use cases.

Example:

```toml
otel_grpc_endpoint = "http://my-otel-host:4317"
```

### Request URLs

The server log and the traces have a `uri` for each request: the path and the names of the query parameters. The values
are replaced, for example `/ui/reset?token=<hidden>`, because some of them are secrets. Logs and traces of versions
before 1.13.0 may hold credential reset links. These links only work until they expire or are used.

### Relevant environment variables

We're trying to align with the
[OpenTelemetry standards](https://opentelemetry.io/docs/specs/otel/configuration/sdk-environment-variables/).

| Variable                     | What it Does                                                                                                   | Example Value                                                           |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `KUBIDM_OTEL_GRPC_ENDPOINT`  | Sets the endpoint that logs will be sent via GRPC                                                              | `http://localhost:4317` if you're testing locally.                      |
| `OTEL_EXPORTER_OTLP_HEADERS` | Sets headers when the tonic exporter sends events <br> Separate multiple headers with commas                   | `authorization=<mysupersecrettoken>` will send an authorization header. |
| `OTEL_SERVICE_NAME`          | Sets the `service.name` field, if unset we force it to `kubidmd` because the SDK defaults to `unknown_service` | `test_kubidmd`                                                          |

### Troubleshooting

#### Max Span Size Exceeded

On startup, we run some big processes that might hit a "max trace size" in certain configurations. Grafana Tempo
defaults to 5MB, which is sensible for most things, but ... 😁

Grafana Tempo [config to allow larger spans](https://grafana.com/docs/tempo/latest/troubleshooting/response-too-large/):

```yaml
distributor:
  receivers:
    otlp:
      protocols:
        grpc:
          max_recv_msg_size_mib: 20
```

## Audit events

Security relevant actions (logins, sessions, credential changes, ...) are reported as structured audit events, which can
be sent to a file, an OpenTelemetry collector or a SIEM. See [Audit Events](audit_events.md). By default they are also
written to the server log, which needs rotation: see [Log volume](audit_events.md#log-volume).
