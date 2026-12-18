//! Support for the legacy `KANIDM_*` environment variables.
//!
//! Kubidm is a drop-in replacement for Kanidm: a deployment that configures its
//! binaries with `KANIDM_<NAME>` variables must keep working unchanged. Every Kubidm
//! binary reads its configuration from `KUBIDM_<NAME>` (clap `env = "KUBIDM_..."`
//! attributes, `std::env::var("KUBIDM_...")` lookups, ...). Rather than duplicating
//! every one of those readers, each binary calls [`adopt_legacy_env`] first thing in
//! `main`, which copies every `KANIDM_<NAME>` into `KUBIDM_<NAME>` when the latter is
//! not set. `KUBIDM_<NAME>` always takes precedence when both are set.
//!
//! The legacy names are permanently supported, they are not deprecated. Their use is
//! reported once through [`log_legacy_env_usage`] once logging is configured.
//!
//! Code that runs inside a foreign process (PAM and NSS modules, the FreeRADIUS
//! module), where modifying the environment is not allowed, uses [`var_os`] instead,
//! which applies the same precedence without modifying the environment.

use std::ffi::{OsStr, OsString};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

/// The prefix of the environment variables read by Kubidm.
pub const PREFIX: &str = "KUBIDM_";
/// The prefix of the environment variables read by upstream Kanidm.
pub const LEGACY_PREFIX: &str = "KANIDM_";

/// What [`adopt_legacy_env`] did with the legacy variables of the environment.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LegacyEnvReport {
    /// Legacy variables whose value was copied to the Kubidm name, as
    /// `(legacy name, kubidm name)`.
    pub adopted: Vec<(String, String)>,
    /// Legacy variables that were ignored because the Kubidm name was also set, as
    /// `(legacy name, kubidm name)`.
    pub shadowed: Vec<(String, String)>,
}

/// One action computed by [`plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adoption {
    pub legacy: String,
    pub current: String,
    pub value: OsString,
}

static REPORT: OnceLock<LegacyEnvReport> = OnceLock::new();
static LOGGED: AtomicBool = AtomicBool::new(false);

/// The Kubidm name of a legacy variable name, if it is one.
pub fn current_name(legacy: &str) -> Option<String> {
    legacy
        .strip_prefix(LEGACY_PREFIX)
        .filter(|suffix| !suffix.is_empty())
        .map(|suffix| format!("{PREFIX}{suffix}"))
}

/// The legacy name of a Kubidm variable name, if it is one.
pub fn legacy_name(current: &str) -> Option<String> {
    current
        .strip_prefix(PREFIX)
        .filter(|suffix| !suffix.is_empty())
        .map(|suffix| format!("{LEGACY_PREFIX}{suffix}"))
}

/// Compute which legacy variables of `vars` must be copied to their Kubidm name.
///
/// This is pure: it doesn't read or change the process environment. Variables whose
/// name or value is not valid UTF-8 are ignored, as are legacy variables whose Kubidm
/// name is also present (whatever its value, including an empty one).
pub fn plan<I>(vars: I) -> (Vec<Adoption>, Vec<(String, String)>)
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let vars: Vec<(OsString, OsString)> = vars.into_iter().collect();

    let mut adopt = Vec::new();
    let mut shadowed = Vec::new();
    for (key, value) in vars.iter() {
        let (Some(key), Some(_)) = (key.to_str(), value.to_str()) else {
            continue;
        };
        let Some(current) = current_name(key) else {
            continue;
        };
        if vars
            .iter()
            .any(|(other, _)| other.as_os_str() == current.as_str())
        {
            shadowed.push((key.to_string(), current));
        } else {
            adopt.push(Adoption {
                legacy: key.to_string(),
                current,
                value: value.clone(),
            });
        }
    }
    adopt.sort_by(|a, b| a.legacy.cmp(&b.legacy));
    shadowed.sort();
    (adopt, shadowed)
}

/// Make every `KANIDM_<NAME>` variable visible as `KUBIDM_<NAME>`, unless
/// `KUBIDM_<NAME>` is already set.
///
/// Only the first call changes the environment; later calls return the first report.
///
/// # Safety
///
/// This modifies the process environment, so it must be called while the process is
/// single threaded: first thing in `main`, before any async runtime or other thread
/// is started, and never from a library loaded into a foreign process.
pub unsafe fn adopt_legacy_env() -> &'static LegacyEnvReport {
    REPORT.get_or_init(|| {
        let (adopt, shadowed) = plan(std::env::vars_os());
        let mut report = LegacyEnvReport {
            adopted: Vec::with_capacity(adopt.len()),
            shadowed,
        };
        for adoption in adopt {
            // SAFETY: the caller guarantees that the process is single threaded.
            #[allow(unused_unsafe)]
            unsafe {
                std::env::set_var(&adoption.current, &adoption.value)
            };
            report.adopted.push((adoption.legacy, adoption.current));
        }
        report
    })
}

/// The report of [`adopt_legacy_env`], if it was called.
pub fn report() -> Option<&'static LegacyEnvReport> {
    REPORT.get()
}

/// Log, once, which legacy variables [`adopt_legacy_env`] used (at `level`) or ignored
/// (at debug). Call it once logging is configured: daemons use `Level::INFO`,
/// interactive tools `Level::DEBUG` to keep their output clean. Values are never
/// logged as they may be secrets.
pub fn log_legacy_env_usage(level: tracing::Level) {
    let Some(report) = REPORT.get() else {
        return;
    };
    if LOGGED.swap(true, Ordering::SeqCst) {
        return;
    }
    for (legacy, current) in report.adopted.iter() {
        if level == tracing::Level::INFO {
            tracing::info!("Using the legacy environment variable {legacy} as {current}");
        } else if level == tracing::Level::DEBUG {
            tracing::debug!("Using the legacy environment variable {legacy} as {current}");
        } else if level == tracing::Level::TRACE {
            tracing::trace!("Using the legacy environment variable {legacy} as {current}");
        } else if level == tracing::Level::WARN {
            tracing::warn!("Using the legacy environment variable {legacy} as {current}");
        } else {
            tracing::error!("Using the legacy environment variable {legacy} as {current}");
        }
    }
    for (legacy, current) in report.shadowed.iter() {
        tracing::debug!(
            "Ignoring the legacy environment variable {legacy} as {current} is also set"
        );
    }
}

/// Read `name`, falling back to its legacy `KANIDM_` name when `name` is an unset
/// `KUBIDM_` variable. This never modifies the environment, so it is safe to use from
/// any thread or library.
pub fn var_os<K: AsRef<OsStr>>(name: K) -> Option<OsString> {
    lookup(name.as_ref(), |key| std::env::var_os(key))
}

/// [`var_os`] for a UTF-8 value: a value that isn't valid UTF-8 is treated as unset.
pub fn var<K: AsRef<OsStr>>(name: K) -> Option<String> {
    var_os(name).and_then(|value| value.into_string().ok())
}

fn lookup<F>(name: &OsStr, get: F) -> Option<OsString>
where
    F: Fn(&OsStr) -> Option<OsString>,
{
    if let Some(value) = get(name) {
        return Some(value);
    }
    let legacy = legacy_name(name.to_str()?)?;
    get(OsStr::new(&legacy)).filter(|value| value.to_str().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn env(vars: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        vars.iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect()
    }

    #[test]
    fn names() {
        assert_eq!(current_name("KANIDM_URL").as_deref(), Some("KUBIDM_URL"));
        assert_eq!(legacy_name("KUBIDM_URL").as_deref(), Some("KANIDM_URL"));
        assert_eq!(current_name("KANIDM_"), None);
        assert_eq!(current_name("KUBIDM_URL"), None);
        assert_eq!(current_name("XKANIDM_URL"), None);
        assert_eq!(legacy_name("PATH"), None);
    }

    #[test]
    fn only_legacy_set_is_adopted() {
        let (adopt, shadowed) = plan(env(&[
            ("KANIDM_DB_PATH", "/data/kanidm.db"),
            ("PATH", "/bin"),
        ]));
        assert_eq!(
            adopt,
            vec![Adoption {
                legacy: "KANIDM_DB_PATH".into(),
                current: "KUBIDM_DB_PATH".into(),
                value: "/data/kanidm.db".into(),
            }]
        );
        assert!(shadowed.is_empty());
    }

    #[test]
    fn kubidm_takes_precedence_when_both_set() {
        let (adopt, shadowed) = plan(env(&[
            ("KANIDM_DOMAIN", "old.example.com"),
            ("KUBIDM_DOMAIN", "new.example.com"),
        ]));
        assert!(adopt.is_empty());
        assert_eq!(
            shadowed,
            vec![("KANIDM_DOMAIN".to_string(), "KUBIDM_DOMAIN".to_string())]
        );

        // Order of the environment doesn't matter, and an empty value is still "set".
        let (adopt, _) = plan(env(&[("KUBIDM_DOMAIN", ""), ("KANIDM_DOMAIN", "old")]));
        assert!(adopt.is_empty());
    }

    #[test]
    fn only_kubidm_set_is_untouched() {
        let (adopt, shadowed) = plan(env(&[("KUBIDM_ORIGIN", "https://idm.example.com")]));
        assert!(adopt.is_empty());
        assert!(shadowed.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_is_ignored() {
        use std::os::unix::ffi::OsStringExt;
        let bad = OsString::from_vec(vec![0x66, 0x6f, 0x80, 0x6f]);
        let (adopt, _) = plan(vec![
            (OsString::from("KANIDM_TLS_KEY"), bad.clone()),
            (
                OsString::from_vec(b"KANIDM_\xffNAME".to_vec()),
                OsString::from("x"),
            ),
            (OsString::from("KANIDM_TLS_CHAIN"), OsString::from("/c.pem")),
        ]);
        assert_eq!(adopt.len(), 1);
        assert_eq!(adopt[0].current, "KUBIDM_TLS_CHAIN");

        // A non UTF-8 KUBIDM_ value still shadows the legacy one: the operator set it.
        let (adopt, _) = plan(vec![
            (OsString::from("KUBIDM_TLS_KEY"), bad),
            (OsString::from("KANIDM_TLS_KEY"), OsString::from("/k.pem")),
        ]);
        assert!(adopt.is_empty());
    }

    #[test]
    fn lookup_precedence() {
        let vars: BTreeMap<OsString, OsString> = env(&[
            ("KUBIDM_A", "new"),
            ("KANIDM_A", "old"),
            ("KANIDM_B", "legacy"),
        ])
        .into_iter()
        .collect();
        let get = |key: &OsStr| vars.get(key).cloned();
        assert_eq!(lookup(OsStr::new("KUBIDM_A"), get), Some("new".into()));
        assert_eq!(lookup(OsStr::new("KUBIDM_B"), get), Some("legacy".into()));
        assert_eq!(lookup(OsStr::new("KUBIDM_C"), get), None);
        // Legacy names are only a fallback for Kubidm names.
        assert_eq!(lookup(OsStr::new("OTHER_B"), get), None);
    }

    #[test]
    fn adopt_changes_the_environment() {
        // The only test that touches the process environment, so it doesn't race with
        // other tests of this crate.
        let rep = unsafe {
            std::env::set_var("KANIDM_LEGACY_ENV_TEST_ONLY", "legacy");
            std::env::set_var("KANIDM_LEGACY_ENV_TEST_BOTH", "legacy");
            std::env::set_var("KUBIDM_LEGACY_ENV_TEST_BOTH", "current");
            adopt_legacy_env()
        };
        assert_eq!(
            std::env::var("KUBIDM_LEGACY_ENV_TEST_ONLY").as_deref(),
            Ok("legacy")
        );
        assert_eq!(
            std::env::var("KUBIDM_LEGACY_ENV_TEST_BOTH").as_deref(),
            Ok("current")
        );
        assert!(rep.adopted.contains(&(
            "KANIDM_LEGACY_ENV_TEST_ONLY".to_string(),
            "KUBIDM_LEGACY_ENV_TEST_ONLY".to_string()
        )));
        assert!(rep.shadowed.contains(&(
            "KANIDM_LEGACY_ENV_TEST_BOTH".to_string(),
            "KUBIDM_LEGACY_ENV_TEST_BOTH".to_string()
        )));
        assert_eq!(report(), Some(rep));
        log_legacy_env_usage(tracing::Level::DEBUG);
    }
}
