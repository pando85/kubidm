//! Prometheus metrics of the outbound SCIM provisioning engine, served with the other
//! metrics on `/metrics`.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

#[derive(Debug, Default, Clone)]
struct TargetMetrics {
    /// Operations by (operation, result).
    operations: BTreeMap<(&'static str, &'static str), u64>,
    pending: u64,
    last_success: Option<Duration>,
    up: bool,
}

/// The metrics of every provisioning target, by target name.
#[derive(Debug, Default)]
pub struct ScimProvisioningMetrics {
    targets: Mutex<BTreeMap<String, TargetMetrics>>,
}

impl ScimProvisioningMetrics {
    fn with_target<R>(&self, target: &str, f: impl FnOnce(&mut TargetMetrics) -> R) -> R {
        let mut targets = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
        f(targets.entry(target.to_string()).or_default())
    }

    /// Count an operation sent to `target`; `result` is `success`, `failure` or `dry_run`.
    pub(crate) fn operation(&self, target: &str, operation: &'static str, result: &'static str) {
        self.with_target(target, |metrics| {
            *metrics.operations.entry((operation, result)).or_default() += 1;
        });
    }

    /// Record the outcome of a pass over `target`.
    pub(crate) fn pass(&self, target: &str, success_at: Option<Duration>, pending: usize) {
        self.with_target(target, |metrics| {
            metrics.pending = pending as u64;
            metrics.up = success_at.is_some();
            if success_at.is_some() {
                metrics.last_success = success_at;
            }
        });
    }

    /// Keep only the targets named in `names`.
    pub(crate) fn retain(&self, names: &[&str]) {
        self.targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|name, _| names.contains(&name.as_str()));
    }

    /// The metrics in the Prometheus text exposition format, empty without targets.
    pub fn render(&self) -> String {
        let targets = self
            .targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut out = String::new();
        if targets.is_empty() {
            return out;
        }
        // Writing to a String never fails.
        let _ = writeln!(
            out,
            "# HELP kubidm_scim_target_operations_total SCIM operations sent to the provisioning target since the server started.\n\
             # TYPE kubidm_scim_target_operations_total counter"
        );
        for (name, metrics) in &targets {
            let name = escape_label_value(name);
            for ((operation, result), count) in &metrics.operations {
                let _ = writeln!(
                    out,
                    "kubidm_scim_target_operations_total{{target=\"{name}\",operation=\"{operation}\",result=\"{result}\"}} {count}"
                );
            }
        }
        let _ = writeln!(
            out,
            "# HELP kubidm_scim_target_pending Changes not yet applied to the provisioning target.\n\
             # TYPE kubidm_scim_target_pending gauge"
        );
        for (name, metrics) in &targets {
            let _ = writeln!(
                out,
                "kubidm_scim_target_pending{{target=\"{}\"}} {}",
                escape_label_value(name),
                metrics.pending
            );
        }
        let _ = writeln!(
            out,
            "# HELP kubidm_scim_target_last_success_timestamp_seconds Unix time of the last pass that brought the provisioning target up to date, 0 when none.\n\
             # TYPE kubidm_scim_target_last_success_timestamp_seconds gauge"
        );
        for (name, metrics) in &targets {
            let value = metrics.last_success.map_or_else(
                || "0".to_string(),
                |time| format!("{}.{:03}", time.as_secs(), time.subsec_millis()),
            );
            let _ = writeln!(
                out,
                "kubidm_scim_target_last_success_timestamp_seconds{{target=\"{}\"}} {value}",
                escape_label_value(name)
            );
        }
        let _ = writeln!(
            out,
            "# HELP kubidm_scim_target_up Whether the last pass over the provisioning target succeeded.\n\
             # TYPE kubidm_scim_target_up gauge"
        );
        for (name, metrics) in &targets {
            let _ = writeln!(
                out,
                "kubidm_scim_target_up{{target=\"{}\"}} {}",
                escape_label_value(name),
                u8::from(metrics.up)
            );
        }
        out
    }
}

/// Escape a label value as the text exposition format requires.
fn escape_label_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            c => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render() {
        let metrics = ScimProvisioningMetrics::default();
        assert!(metrics.render().is_empty());
        metrics.operation("app", "create_user", "success");
        metrics.operation("app", "create_user", "success");
        metrics.operation("app", "delete_group", "failure");
        metrics.pass("app", Some(Duration::from_millis(1_700_000_000_250)), 0);
        metrics.pass("other\"", None, 3);
        let text = metrics.render();
        assert!(text.contains(
            "kubidm_scim_target_operations_total{target=\"app\",operation=\"create_user\",result=\"success\"} 2\n"
        ));
        assert!(text.contains(
            "kubidm_scim_target_operations_total{target=\"app\",operation=\"delete_group\",result=\"failure\"} 1\n"
        ));
        assert!(text.contains("kubidm_scim_target_pending{target=\"other\\\"\"} 3\n"));
        assert!(text.contains(
            "kubidm_scim_target_last_success_timestamp_seconds{target=\"app\"} 1700000000.250\n"
        ));
        assert!(text.contains("kubidm_scim_target_up{target=\"app\"} 1\n"));
        assert!(text.contains("kubidm_scim_target_up{target=\"other\\\"\"} 0\n"));

        metrics.retain(&["other\""]);
        assert!(!metrics.render().contains("target=\"app\""));
    }
}
