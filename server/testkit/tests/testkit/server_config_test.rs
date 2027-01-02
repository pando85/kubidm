//! Kubidm: `password_minimum_strength` as an operator sets it, with the real `kubidmd` binary: in
//! `server.toml` and in the environment. And what `kubidmd` prints about a wrong `server.toml`,
//! or about a previous backup key that is missing.

use super::backup_cli_test::kubidmd_binary;
use std::path::Path;
use std::process::{Command, Output};

const VARIABLE: &str = "KUBIDM_PASSWORD_MINIMUM_STRENGTH";
const LEGACY_VARIABLE: &str = "KANIDM_PASSWORD_MINIMUM_STRENGTH";

fn write_server_toml(dir: &Path, line: &str) {
    let config = format!(
        r#"version = "2"
domain = "idm.example.com"
origin = "https://idm.example.com"
db_path = '{0}/kubidm.db'
tls_chain = '{0}/chain.pem'
tls_key = '{0}/key.pem'
{line}
"#,
        dir.display()
    );
    std::fs::write(dir.join("server.toml"), config).expect("Failed to write server.toml");
}

fn kubidmd(dir: &Path) -> Command {
    let mut command = Command::new(kubidmd_binary());
    command
        // The default path of a developer build is a relative one.
        .current_dir(dir)
        .env_remove("KUBIDM_CONFIG")
        .env_remove("KUBIDM_DB_PATH");
    command
}

fn run(dir: &Path, command: &str, env: &[(&str, &str)]) -> (Output, String) {
    let output = kubidmd(dir)
        .arg("-c")
        .arg(dir.join("server.toml"))
        .arg(command)
        .envs(env.iter().copied())
        .output()
        .expect("Failed to run kubidmd");
    let printed = printed(&output);
    (output, printed)
}

fn printed(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A value below the default is logged once, the default is not.
fn assert_logged(printed: &str, value: Option<&str>) {
    let count = printed.matches("password_minimum_strength is ").count();
    assert_eq!(count, usize::from(value.is_some()), "{printed}");
    if let Some(value) = value {
        assert!(
            printed.contains(&format!("password_minimum_strength is {value}: ")),
            "{printed}"
        );
    }
}

/// A value that is not allowed stops the config test and the server, with the range, before
/// anything is written.
#[test]
fn test_password_minimum_strength_refused() {
    let dir = tempfile::tempdir().expect("Failed to create a directory");
    let refused = |command: &str, env: &[(&str, &str)]| {
        let (output, printed) = run(dir.path(), command, env);
        assert!(!output.status.success(), "{printed}");
        assert!(printed.contains("2, 3 or 4"), "{printed}");
        assert!(
            printed.to_lowercase().contains("password_minimum_strength"),
            "{printed}"
        );
        assert!(!dir.path().join("kubidm.db").exists(), "{printed}");
    };

    for value in ["1", "5", "\"high\""] {
        write_server_toml(dir.path(), &format!("password_minimum_strength = {value}"));
        refused("configtest", &[]);
        refused("server", &[]);
    }

    // The variable is checked too, also if the file has a good value. An empty one is not the
    // default.
    write_server_toml(dir.path(), "password_minimum_strength = 3");
    for value in ["1", "5", "high", ""] {
        refused("configtest", &[(VARIABLE, value)]);
        refused("server", &[(VARIABLE, value)]);
    }
    refused("configtest", &[(LEGACY_VARIABLE, "5")]);
}

/// The variable wins over the file, and its current name over the older one.
#[test]
fn test_password_minimum_strength_logged() {
    let dir = tempfile::tempdir().expect("Failed to create a directory");
    write_server_toml(dir.path(), "");
    let (output, printed) = run(dir.path(), "cert-generate", &[]);
    assert!(output.status.success(), "{printed}");

    let configtest = |line: &str, env: &[(&str, &str)], logged: Option<&str>| {
        write_server_toml(dir.path(), line);
        let (output, printed) = run(dir.path(), "configtest", env);
        assert!(output.status.success(), "{printed}");
        assert_logged(&printed, logged);
    };
    let three = "password_minimum_strength = 3";
    configtest("", &[], None);
    configtest("password_minimum_strength = 4", &[], None);
    configtest(three, &[], Some("3"));
    configtest(three, &[(VARIABLE, "2")], Some("2"));
    configtest(three, &[(VARIABLE, "4")], None);
    configtest(three, &[(LEGACY_VARIABLE, "2")], Some("2"));
    let both = [(VARIABLE, "2"), (LEGACY_VARIABLE, "4")];
    configtest(three, &both, Some("2"));

    // Without a server.toml, everything comes from the environment.
    let path = |name: &str| dir.path().join(name);
    std::fs::remove_file(path("server.toml")).expect("Failed to remove server.toml");
    for (value, status) in [("3", true), ("5", false)] {
        let output = kubidmd(dir.path())
            .arg("configtest")
            .env("KUBIDM_DOMAIN", "idm.example.com")
            .env("KUBIDM_ORIGIN", "https://idm.example.com")
            .env("KUBIDM_DB_PATH", path("kubidm.db"))
            .env("KUBIDM_TLS_CHAIN", path("chain.pem"))
            .env("KUBIDM_TLS_KEY", path("key.pem"))
            .env(VARIABLE, value)
            .output()
            .expect("Failed to run kubidmd");
        let printed = self::printed(&output);
        assert_eq!(output.status.success(), status, "{printed}");
        if status {
            assert!(
                printed.contains("No configuration path was provided"),
                "{printed}"
            );
            assert_logged(&printed, Some(value));
        } else {
            assert!(printed.contains("2, 3 or 4"), "{printed}");
        }
    }
}

/// A previous backup key that can not be read is no reason to stop, but the operator has to see
/// it before a recovery needs the key.
#[test]
fn test_previous_backup_key_that_is_missing_is_a_warning() {
    let dir = tempfile::tempdir().expect("Failed to create a directory");
    write_server_toml(dir.path(), "");
    let (output, printed) = run(dir.path(), "cert-generate", &[]);
    assert!(output.status.success(), "{printed}");

    const SECRET: &str = "a passphrase of this test";
    let current = dir.path().join("current.pass");
    let previous = dir.path().join("previous.pass");
    std::fs::write(&current, SECRET).expect("Failed to write the passphrase");
    write_server_toml(
        dir.path(),
        &format!(
            r#"[online_backup]
path = '{}'
schedule = "00 22 * * *"

[online_backup.encryption]
enabled = true
key_source = "Passphrase"
passphrase_file = '{}'

[[online_backup.encryption.previous_keys]]
key_source = "Passphrase"
passphrase_file = '{}'"#,
            dir.path().display(),
            current.display(),
            previous.display()
        ),
    );

    const WARNING: &str = "online_backup.encryption.previous_keys[0] can not be used";
    let (output, printed) = run(dir.path(), "configtest", &[]);
    assert!(output.status.success(), "{printed}");
    assert_eq!(printed.matches(WARNING).count(), 1, "{printed}");
    assert!(
        printed.contains(&previous.display().to_string()),
        "{printed}"
    );
    assert!(!printed.contains(SECRET), "{printed}");

    std::fs::write(&previous, SECRET).expect("Failed to write the passphrase");
    let (output, printed) = run(dir.path(), "configtest", &[]);
    assert!(output.status.success(), "{printed}");
    assert!(!printed.contains(WARNING), "{printed}");
    assert!(!printed.contains(SECRET), "{printed}");
}

/// The output of the server goes to a log, so a wrong line must not show the secret on it.
#[test]
fn test_wrong_server_toml_does_not_print_secrets() {
    const SECRET: &str = "S3cr3tValue";
    let dir = tempfile::tempdir().expect("Failed to create a directory");
    for (value, reason) in [
        // The quotes are missing.
        (SECRET.to_string(), "string values must be quoted"),
        (format!("\"{SECRET}"), "`secret_access_key`"),
        (format!("[\"{SECRET}\"]"), "invalid type, expected a string"),
    ] {
        write_server_toml(
            dir.path(),
            &format!("[online_backup.s3.credentials]\nsecret_access_key = {value}"),
        );
        let (output, printed) = run(dir.path(), "configtest", &[]);
        assert!(!output.status.success(), "{printed}");
        assert!(printed.contains(reason), "{printed}");
        assert!(!printed.contains(SECRET), "{printed}");
    }
}
