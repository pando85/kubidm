//! Compatibility with hosts migrating from upstream Kanidm unix integration.
//!
//! A host running upstream Kanidm's unixd, PAM and NSS modules must keep working
//! when the packages are swapped for Kubidm's without any other change. Kubidm
//! names always take precedence; the upstream Kanidm names are only used when the
//! Kubidm equivalent does not exist. These fallbacks are permanent.

use crate::constants::{
    DEFAULT_CACHE_DB_PATH, DEFAULT_CONFIG_PATH, DEFAULT_HSM_PIN_PATH, DEFAULT_SOCK_PATH,
    DEFAULT_TASK_SOCK_PATH,
};
use std::path::{Path, PathBuf};

/// The nsswitch.conf service name used by upstream Kanidm (`passwd: kanidm`).
pub const LEGACY_NSS_MODULE_NAME: &str = "kanidm";

/// Map a Kubidm path to the path upstream Kanidm uses for the same file, for
/// example `/etc/kubidm/unixd` to `/etc/kanidm/unixd`, or
/// `/var/cache/kubidm-unixd/kubidm.cache.db` to
/// `/var/cache/kanidm-unixd/kanidm.cache.db`.
pub fn legacy_path(path: &Path) -> Option<PathBuf> {
    let path = path.to_str()?;
    if path.contains("kubidm") {
        Some(PathBuf::from(path.replace("kubidm", "kanidm")))
    } else {
        None
    }
}

fn is_absent(path: &Path) -> bool {
    // Only a definite "does not exist" counts as absent. If we can't tell (for
    // example permission denied) we keep the Kubidm path so the error is reported
    // against it rather than silently switching files.
    matches!(path.try_exists(), Ok(false))
}

/// Return `path` unless it does not exist and the upstream Kanidm equivalent does.
pub fn prefer_existing(path: &Path) -> PathBuf {
    if is_absent(path) {
        if let Some(legacy) = legacy_path(path) {
            if matches!(legacy.try_exists(), Ok(true)) {
                debug!(
                    "{} does not exist, using the upstream Kanidm path {}",
                    path.display(),
                    legacy.display()
                );
                return legacy;
            }
        }
    }
    path.to_path_buf()
}

/// Resolve a path that was not chosen by the administrator. If it is one of the
/// compiled in defaults which upstream Kanidm also has an equivalent for, fall
/// back to the upstream path when only that one exists.
pub fn resolve_default_path(path: &Path, default: &str) -> PathBuf {
    if path == Path::new(default) {
        prefer_existing(path)
    } else {
        path.to_path_buf()
    }
}

/// Resolve the unixd configuration path, falling back to `/etc/kanidm/unixd`
/// when the default `/etc/kubidm/unixd` does not exist.
pub fn resolve_config_path(path: &Path) -> PathBuf {
    resolve_default_path(path, DEFAULT_CONFIG_PATH)
}

/// Upstream Kanidm default socket path.
pub fn legacy_sock_path() -> Option<PathBuf> {
    legacy_path(Path::new(DEFAULT_SOCK_PATH))
}

/// Upstream Kanidm default task socket path.
pub fn legacy_task_sock_path() -> Option<PathBuf> {
    legacy_path(Path::new(DEFAULT_TASK_SOCK_PATH))
}

/// Select the cache database and HSM pin to use.
///
/// The HSM pin and cache database are a pair: the keys stored in the database are
/// bound to the pin. When the Kubidm cache database does not exist yet but an
/// upstream Kanidm one does, use the upstream database (and its pin, if the pin is
/// at its default location) so the offline credential cache and machine keys keep
/// working.
///
/// Returns the (cache_db_path, hsm_pin_path) to use.
pub fn select_state_paths(
    cache_db_path: &str,
    default_cache_db_path: &str,
    hsm_pin_path: &str,
    default_hsm_pin_path: &str,
) -> (String, String) {
    let unchanged = (cache_db_path.to_string(), hsm_pin_path.to_string());

    if cache_db_path != default_cache_db_path || !is_absent(Path::new(cache_db_path)) {
        return unchanged;
    }

    let Some(legacy_cache_db) = legacy_path(Path::new(cache_db_path)) else {
        return unchanged;
    };
    if !matches!(legacy_cache_db.try_exists(), Ok(true)) {
        return unchanged;
    }
    let Some(legacy_cache_db) = legacy_cache_db.to_str().map(String::from) else {
        return unchanged;
    };

    let hsm_pin_path = if hsm_pin_path == default_hsm_pin_path {
        match legacy_path(Path::new(hsm_pin_path))
            .filter(|legacy_pin| matches!(legacy_pin.try_exists(), Ok(true)))
            .and_then(|legacy_pin| legacy_pin.to_str().map(String::from))
        {
            Some(legacy_pin) => legacy_pin,
            None => {
                warn!(
                    "Using the upstream Kanidm cache {} but its HSM pin was not found at the default location, a new pin will be created at {}",
                    legacy_cache_db, hsm_pin_path
                );
                hsm_pin_path.to_string()
            }
        }
    } else {
        hsm_pin_path.to_string()
    };

    info!(
        "{} does not exist, continuing with the existing upstream Kanidm cache {} (hsm pin {})",
        cache_db_path, legacy_cache_db, hsm_pin_path
    );

    (legacy_cache_db, hsm_pin_path)
}

/// Apply [`select_state_paths`] to the compiled in defaults.
pub fn select_default_state_paths(cache_db_path: &str, hsm_pin_path: &str) -> (String, String) {
    select_state_paths(
        cache_db_path,
        DEFAULT_CACHE_DB_PATH,
        hsm_pin_path,
        DEFAULT_HSM_PIN_PATH,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_legacy_path_mapping() {
        assert_eq!(
            legacy_path(Path::new("/etc/kubidm/unixd")),
            Some(PathBuf::from("/etc/kanidm/unixd"))
        );
        assert_eq!(
            legacy_path(Path::new("/var/cache/kubidm-unixd/kubidm.cache.db")),
            Some(PathBuf::from("/var/cache/kanidm-unixd/kanidm.cache.db"))
        );
        assert_eq!(
            legacy_path(Path::new("/var/lib/kubidm-unixd/hsm-pin")),
            Some(PathBuf::from("/var/lib/kanidm-unixd/hsm-pin"))
        );
        assert_eq!(
            legacy_path(Path::new("/var/run/kubidm-unixd/sock")),
            Some(PathBuf::from("/var/run/kanidm-unixd/sock"))
        );
        assert_eq!(legacy_path(Path::new("/tmp/unixd")), None);
    }

    #[test]
    fn test_prefer_existing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let new = dir.path().join("kubidm").join("unixd");
        let old = dir.path().join("kanidm").join("unixd");

        // Neither exists: keep the Kubidm path.
        assert_eq!(prefer_existing(&new), new);

        // Only legacy exists: use it.
        fs::create_dir_all(old.parent().expect("parent")).expect("mkdir");
        fs::write(&old, "version = '2'").expect("write");
        assert_eq!(prefer_existing(&new), old);

        // Both exist: Kubidm wins.
        fs::create_dir_all(new.parent().expect("parent")).expect("mkdir");
        fs::write(&new, "version = '2'").expect("write");
        assert_eq!(prefer_existing(&new), new);
    }

    #[test]
    fn test_resolve_default_path_only_for_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        let new = dir.path().join("kubidm").join("config");
        let old = dir.path().join("kanidm").join("config");
        fs::create_dir_all(old.parent().expect("parent")).expect("mkdir");
        fs::write(&old, "").expect("write");

        let new_str = new.to_str().expect("utf8");
        assert_eq!(resolve_default_path(&new, new_str), old);
        // A path explicitly chosen by the administrator is never redirected.
        assert_eq!(resolve_default_path(&new, "/etc/kubidm/config"), new);
    }

    #[test]
    fn test_select_state_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path();
        let new_cache = base.join("cache/kubidm-unixd/kubidm.cache.db");
        let old_cache = base.join("cache/kanidm-unixd/kanidm.cache.db");
        let new_pin = base.join("lib/kubidm-unixd/hsm-pin");
        let old_pin = base.join("lib/kanidm-unixd/hsm-pin");
        let s = |p: &Path| p.to_str().expect("utf8").to_string();

        // Fresh install: nothing exists, keep the Kubidm paths.
        assert_eq!(
            select_state_paths(&s(&new_cache), &s(&new_cache), &s(&new_pin), &s(&new_pin)),
            (s(&new_cache), s(&new_pin))
        );

        // Upstream state exists: use the upstream cache and pin together.
        for p in [&old_cache, &old_pin] {
            fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            fs::write(p, "x").expect("write");
        }
        assert_eq!(
            select_state_paths(&s(&new_cache), &s(&new_cache), &s(&new_pin), &s(&new_pin)),
            (s(&old_cache), s(&old_pin))
        );

        // The pin was set explicitly (for example via systemd credentials): keep it.
        assert_eq!(
            select_state_paths(
                &s(&new_cache),
                &s(&new_cache),
                "/run/creds/pin",
                &s(&new_pin)
            ),
            (s(&old_cache), "/run/creds/pin".to_string())
        );

        // The cache path was set explicitly: never redirect it.
        assert_eq!(
            select_state_paths(&s(&new_cache), "/elsewhere", &s(&new_pin), &s(&new_pin)),
            (s(&new_cache), s(&new_pin))
        );

        // Once a Kubidm cache exists it always wins.
        fs::create_dir_all(new_cache.parent().expect("parent")).expect("mkdir");
        fs::write(&new_cache, "x").expect("write");
        assert_eq!(
            select_state_paths(&s(&new_cache), &s(&new_cache), &s(&new_pin), &s(&new_pin)),
            (s(&new_cache), s(&new_pin))
        );
    }
}
