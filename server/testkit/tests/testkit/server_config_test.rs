//! Kubidm: `password_minimum_strength` as an operator sets it, with the real `kubidmd` binary: in
//! `server.toml` and in the environment.

use super::backup_cli_test::kubidmd_binary;
use std::path::Path;
use std::process::{Command, Output};

const VARIABLE: &str = "KUBIDM_PASSWORD_MINIMUM_STRENGTH";
const LEGACY_VARIABLE: &str = "KANIDM_PASSWORD_MINIMUM_STRENGTH";

fn write_server_toml(dir: &Path, strength: Option<&str>) {
    let strength = strength
        .map(|value| format!("password_minimum_strength = {value}\n"))
        .unwrap_or_default();
    let config = format!(
        r#"version = "2"
domain = "idm.example.com"
origin = "https://idm.example.com"
db_path = '{0}/kubidm.db'
tls_chain = '{0}/chain.pem'
tls_key = '{0}/key.pem'
{strength}"#,
        dir.display()
    );
    std::fs::write(dir.join("server.toml"), config).expect("Failed to write server.toml");
}

fn kubidmd(dir: &Path, command: &str, env: Option<(&str, &str)>) -> Output {
    Command::new(kubidmd_binary())
        .arg("-c")
        .arg(dir.join("server.toml"))
        .arg(command)
        .env_remove("KUBIDM_CONFIG")
        .env_remove("KUBIDM_DB_PATH")
        .envs(env)
        .output()
        .expect("Failed to run kubidmd")
}

fn printed(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A value that is not allowed stops the config test and the server, with the range, before
/// anything is written.
#[test]
fn test_password_minimum_strength_refused() {
    let dir = tempfile::tempdir().expect("Failed to create a directory");
    let refused = |command: &str, env: Option<(&str, &str)>| {
        let output = kubidmd(dir.path(), command, env);
        let printed = printed(&output);
        assert!(!output.status.success(), "{printed}");
        assert!(printed.contains("2, 3 or 4"), "{printed}");
        assert!(
            printed.to_lowercase().contains("password_minimum_strength"),
            "{printed}"
        );
        assert!(!dir.path().join("kubidm.db").exists(), "{printed}");
    };

    for value in ["1", "5", "\"high\""] {
        write_server_toml(dir.path(), Some(value));
        refused("configtest", None);
        refused("server", None);
    }

    // The variable is checked too, also if the file has a good value.
    write_server_toml(dir.path(), Some("3"));
    for value in ["1", "5", "high"] {
        refused("configtest", Some((VARIABLE, value)));
        refused("server", Some((VARIABLE, value)));
    }
    refused("configtest", Some((LEGACY_VARIABLE, "5")));
}

/// A value below the default is logged once. The variable wins over the file.
#[test]
fn test_password_minimum_strength_logged() {
    let dir = tempfile::tempdir().expect("Failed to create a directory");
    write_server_toml(dir.path(), Some("3"));
    let output = kubidmd(dir.path(), "cert-generate", None);
    assert!(output.status.success(), "{}", printed(&output));

    for (file, env, logged) in [
        (None, None, None),
        (Some("4"), None, None),
        (Some("3"), None, Some("3")),
        (Some("3"), Some((VARIABLE, "2")), Some("2")),
        (Some("3"), Some((VARIABLE, "4")), None),
    ] {
        write_server_toml(dir.path(), file);
        let output = kubidmd(dir.path(), "configtest", env);
        let printed = printed(&output);
        assert!(output.status.success(), "{printed}");
        let count = printed.matches("password_minimum_strength is ").count();
        assert_eq!(count, usize::from(logged.is_some()), "{printed}");
        if let Some(value) = logged {
            assert!(
                printed.contains(&format!("password_minimum_strength is {value}: ")),
                "{printed}"
            );
        }
    }
}
