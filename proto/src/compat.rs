//! Kanidm drop-in compatibility helpers for client-side files.
//!
//! Kubidm clients keep working with an existing Kanidm client setup. For every
//! client-side file location (configuration, token cache, sync tool configuration)
//! the Kubidm path wins when it exists. Otherwise the equivalent legacy Kanidm path
//! (the same path with `kubidm` replaced by `kanidm`) is used when *it* exists, for
//! both reading and writing, so that an upstream `kanidm` CLI and the `kubidm` CLI
//! share state. When neither exists the Kubidm path is used, so new files are
//! always created at the Kubidm location.

use std::path::Path;

/// Returns the legacy Kanidm equivalent of a Kubidm path, if there is one.
///
/// Only the last `kubidm` (or `Kubidm`) occurrence is replaced, so unrelated
/// parent directories are left alone:
/// `/etc/kubidm/config` -> `/etc/kanidm/config`,
/// `~/.cache/kubidm_tokens` -> `~/.cache/kanidm_tokens`.
pub fn legacy_kanidm_path(path: &str) -> Option<String> {
    let (idx, legacy_name) = [("kubidm", "kanidm"), ("Kubidm", "Kanidm")]
        .into_iter()
        .filter_map(|(new, old)| path.rfind(new).map(|idx| (idx, old)))
        .max_by_key(|(idx, _)| *idx)?;
    let mut legacy = String::with_capacity(path.len());
    legacy.push_str(&path[..idx]);
    legacy.push_str(legacy_name);
    legacy.push_str(&path[idx + legacy_name.len()..]);
    Some(legacy)
}

/// Resolves `path` (which may start with `~`) to the Kubidm path when it exists,
/// else to its legacy Kanidm equivalent when that exists, else to `path`.
///
/// The returned value is not tilde-expanded, so it can be used wherever `path`
/// was used before.
pub fn resolve_with_legacy_fallback(path: &str) -> String {
    resolve_with_legacy_fallback_by(path, |candidate| {
        Path::new(shellexpand::tilde(candidate).as_ref()).exists()
    })
}

/// [`resolve_with_legacy_fallback`] with an injectable existence check.
pub fn resolve_with_legacy_fallback_by<F>(path: &str, exists: F) -> String
where
    F: Fn(&str) -> bool,
{
    if exists(path) {
        return path.to_string();
    }
    match legacy_kanidm_path(path) {
        Some(legacy) if exists(&legacy) => legacy,
        _ => path.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn legacy_paths() {
        assert_eq!(
            legacy_kanidm_path("/etc/kubidm/config").as_deref(),
            Some("/etc/kanidm/config")
        );
        assert_eq!(
            legacy_kanidm_path("~/.cache/kubidm_tokens").as_deref(),
            Some("~/.cache/kanidm_tokens")
        );
        assert_eq!(
            legacy_kanidm_path("/usr/local/etc/kubidm/ipa-sync").as_deref(),
            Some("/usr/local/etc/kanidm/ipa-sync")
        );
        assert_eq!(
            legacy_kanidm_path("/home/kubidm/.config/kubidm").as_deref(),
            Some("/home/kubidm/.config/kanidm")
        );
        assert_eq!(
            legacy_kanidm_path("C:\\ProgramData\\Kubidm\\config").as_deref(),
            Some("C:\\ProgramData\\Kanidm\\config")
        );
        assert_eq!(legacy_kanidm_path("/etc/other"), None);
    }

    #[test]
    fn kubidm_path_wins_when_both_exist() {
        let resolved = resolve_with_legacy_fallback_by("/etc/kubidm/config", |_| true);
        assert_eq!(resolved, "/etc/kubidm/config");
    }

    #[test]
    fn legacy_path_used_when_only_it_exists() {
        let resolved =
            resolve_with_legacy_fallback_by("/etc/kubidm/config", |p| p == "/etc/kanidm/config");
        assert_eq!(resolved, "/etc/kanidm/config");
    }

    #[test]
    fn kubidm_path_used_when_nothing_exists() {
        let resolved = resolve_with_legacy_fallback_by("~/.cache/kubidm_tokens", |_| false);
        assert_eq!(resolved, "~/.cache/kubidm_tokens");
    }

    #[test]
    fn resolves_against_the_filesystem() {
        let base =
            std::env::temp_dir().join(format!("compat-test-{}", uuid::Uuid::new_v4().simple()));
        let kubidm = base.join("kubidm").join("ipa-sync");
        let kanidm = base.join("kanidm").join("ipa-sync");
        let kubidm_str = kubidm.to_str().expect("utf8 path").to_string();

        assert_eq!(resolve_with_legacy_fallback(&kubidm_str), kubidm_str);

        fs::create_dir_all(kanidm.parent().expect("parent")).expect("mkdir");
        fs::write(&kanidm, "legacy").expect("write");
        assert_eq!(
            resolve_with_legacy_fallback(&kubidm_str),
            kanidm.to_str().expect("utf8 path")
        );

        fs::create_dir_all(kubidm.parent().expect("parent")).expect("mkdir");
        fs::write(&kubidm, "new").expect("write");
        assert_eq!(resolve_with_legacy_fallback(&kubidm_str), kubidm_str);

        fs::remove_dir_all(&base).expect("cleanup");
    }
}
