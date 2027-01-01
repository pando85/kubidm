//! End to end tests of the `kubidmd database` backup and recovery commands, run as the real
//! `kubidmd` binary with a `server.toml`, as an operator runs them: what they print and,
//! above all, their exit codes, which automation acts on.
//!
//! A server started in the test writes the history (base backups, archived WAL); the
//! binary lists, verifies, restores and recovers it; the databases it produces are booted
//! as servers and inspected through the client API.
//!
//! The S3 variant needs the two S3 services described in `backup_common`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use kubidm_proto::backup::{
    BackupCompression, ReplicationConfig, S3Config, S3Credentials, PITR_MANIFEST_KEY,
};
use kubidmd_core::config::{Configuration, OnlineBackup};
use kubidmd_lib::repl::wal::{list_segments, read_pending_events};
use kubidmd_testkit::{login_put_admin_idm_admins, setup_async_test};

use super::backup_common::{
    assert_directory_state_restored, boxed, config_with_db, delete_prefix, ensure_bucket, full_key,
    populate, run, sdk_client, test_s3_config, test_s3_remote_region, BACKUP_ENGINEERS_GROUP,
};
use super::pitr_test::{
    archive_now, assert_state_at_target, group_exists, now_rfc3339, person_exists, pitr_config,
    read_manifest, s3_manifest, PITR_REGION, PITR_USER_AFTER, PITR_USER_BEFORE,
    UNREACHABLE_ENDPOINT,
};

/// The `kubidmd` binary of this workspace, built once per test run.
pub(super) fn kubidmd_binary() -> &'static Path {
    static KUBIDMD: OnceLock<PathBuf> = OnceLock::new();
    KUBIDMD.get_or_init(|| {
        escargot::CargoBuild::new()
            .bin("kubidmd")
            .current_release()
            .manifest_path(concat!(env!("CARGO_MANIFEST_DIR"), "/../daemon/Cargo.toml"))
            .run()
            .expect("Failed to build kubidmd")
            .path()
            .to_path_buf()
    })
}

/// How a `kubidmd` command ended.
struct CliRun {
    command: String,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl CliRun {
    /// Check the exit code, showing everything the command printed when it is not `code`.
    fn expect_code(&self, code: i32) -> &Self {
        assert_eq!(
            self.code,
            Some(code),
            "`{}` exited with {:?} instead of {code}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.command,
            self.code,
            self.stdout,
            self.stderr
        );
        self
    }

    fn expect_stdout(&self, needle: &str) -> &Self {
        assert!(
            self.stdout.contains(needle),
            "`{}` did not print {needle:?}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.command,
            self.stdout,
            self.stderr
        );
        self
    }
}

/// Run `kubidmd -c <server_toml> <args>` off the runtime, which keeps serving the servers
/// of the test meanwhile.
async fn kubidmd(server_toml: &Path, args: &[&str]) -> CliRun {
    let server_toml = server_toml.to_path_buf();
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        let output = Command::new(kubidmd_binary())
            .arg("-c")
            .arg(&server_toml)
            .args(&args)
            // Only the configuration file configures the command.
            .env_remove("KUBIDM_CONFIG")
            .env_remove("KUBIDM_DB_PATH")
            .output()
            .expect("Failed to run kubidmd");
        CliRun {
            command: format!("kubidmd {}", args.join(" ")),
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    })
    .await
    .expect("The kubidmd task panicked")
}

fn path_value(path: &Path) -> toml::Value {
    toml::Value::String(path.display().to_string())
}

/// The `[online_backup]` section an operator writes for `backup`.
fn online_backup_table(backup: &OnlineBackup) -> toml::Table {
    let mut table = toml::Table::new();
    if let Some(path) = &backup.path {
        table.insert("path".into(), path_value(path));
    }
    table.insert("schedule".into(), backup.schedule.clone().into());
    table.insert(
        "versions".into(),
        i64::try_from(backup.versions)
            .expect("Too many versions")
            .into(),
    );
    table.insert("enabled".into(), backup.enabled.into());
    if let Some(s3) = &backup.s3 {
        table.insert(
            "s3".into(),
            toml::Value::try_from(s3).expect("Failed to serialise the S3 section"),
        );
    }
    if let Some(wal_archive) = &backup.wal_archive {
        table.insert(
            "wal_archive".into(),
            toml::Value::try_from(wal_archive).expect("Failed to serialise the WAL section"),
        );
    }
    if backup.encryption.enabled {
        table.insert(
            "encryption".into(),
            toml::Value::try_from(&backup.encryption)
                .expect("Failed to serialise the encryption section"),
        );
    }
    table
}

/// Write `<dir>/<name>.toml`, the `server.toml` of `config`'s database and backups. The TLS
/// files are never opened by the `database` commands.
fn write_server_toml(dir: &Path, name: &str, config: &Configuration) -> PathBuf {
    let mut root = toml::Table::new();
    root.insert("version".into(), "2".into());
    root.insert("domain".into(), config.domain.clone().into());
    root.insert("origin".into(), "https://localhost".into());
    root.insert(
        "db_path".into(),
        path_value(config.db_path.as_deref().expect("No database path")),
    );
    root.insert("tls_chain".into(), path_value(&dir.join("chain.pem")));
    root.insert("tls_key".into(), path_value(&dir.join("key.pem")));
    if let Some(backup) = &config.online_backup {
        root.insert(
            "online_backup".into(),
            toml::Value::Table(online_backup_table(backup)),
        );
    }
    let path = dir.join(format!("{name}.toml"));
    std::fs::write(
        &path,
        toml::to_string(&root).expect("Failed to serialise server.toml"),
    )
    .expect("Failed to write server.toml");
    path
}

fn local_backups(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("Failed to read the backup directory")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// A WAL archive in S3 at an endpoint nothing listens on, as during an outage.
fn unreachable_wal_archive(mut config: Configuration) -> Configuration {
    let mut s3 = S3Config::with_bucket("kubidm-unreachable".to_string());
    s3.endpoint = Some(UNREACHABLE_ENDPOINT.to_string());
    s3.region = Some("us-east-1".to_string());
    s3.credentials = Some(S3Credentials {
        access_key_id: "unreachable".to_string(),
        secret_access_key: "unreachable-secret".to_string(),
        session_token: None,
    });
    if let Some(wal) = config
        .online_backup
        .as_mut()
        .and_then(|backup| backup.wal_archive.as_mut())
    {
        wal.s3 = Some(s3);
    }
    config
}

/// Boot `db` and check it holds the latest state: the writes after the target too, the
/// deletion of the engineers group included.
async fn assert_latest_state(db: PathBuf) {
    let mut env = boxed(|| setup_async_test(config_with_db(&db))).await;
    login_put_admin_idm_admins(&env.rsclient).await;
    assert!(person_exists(&env.rsclient, PITR_USER_BEFORE).await);
    assert!(person_exists(&env.rsclient, PITR_USER_AFTER).await);
    assert!(!group_exists(&env.rsclient, BACKUP_ENGINEERS_GROUP).await);
    env.core_handle.shutdown().await;
}

/// Boot `db`, restored from the base backup, and check it holds the state of the backup.
async fn assert_base_state(db: PathBuf) {
    let mut env = boxed(|| setup_async_test(config_with_db(&db))).await;
    login_put_admin_idm_admins(&env.rsclient).await;
    assert_directory_state_restored(&env.rsclient).await;
    assert!(!person_exists(&env.rsclient, PITR_USER_BEFORE).await);
    env.core_handle.shutdown().await;
}

/// The local backup and archive, through the binary: listing, every recovery target, the
/// dry run, the restore and each of its exit codes, and the errors of a wrong region or a
/// missing target.
#[test]
fn test_cli_local_backups_recovery_and_restore_exit_codes() {
    run(Box::pin(async {
        let workdir = tempfile::tempdir().expect("Failed to create workdir");
        let backup_dir = workdir.path().join("backups");
        let wal_dir = workdir.path().join("wal");
        std::fs::create_dir(&backup_dir).expect("Failed to create backup directory");
        let mut source = pitr_config(
            &workdir.path().join("source.db"),
            &backup_dir,
            &wal_dir,
            None,
        );
        if let Some(backup) = source.online_backup.as_mut() {
            backup.versions = 1;
        }

        let env = boxed(|| setup_async_test(source.clone())).await;
        populate(&env).await;
        // A retention of one: every scheduled backup replaces the previous one.
        env.core_handle
            .trigger_configured_online_backup()
            .await
            .expect("Online backup failed");
        let first = local_backups(&backup_dir);
        assert_eq!(first.len(), 1, "{first:?}");
        // Backup names have a resolution of one second.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        env.core_handle
            .trigger_configured_online_backup()
            .await
            .expect("Online backup failed");
        let backups = local_backups(&backup_dir);
        assert_eq!(backups.len(), 1, "{backups:?}");
        assert_ne!(backups, first);
        let base_name = backups[0].clone();
        let base = backup_dir.join(&base_name);

        // The history: a person, archived; the target; another person and a deletion.
        env.rsclient
            .idm_person_account_create(PITR_USER_BEFORE, "Before")
            .await
            .expect("Failed to create the person before the target");
        archive_now(&env).await;
        let segments = list_segments(&wal_dir).expect("Failed to list the WAL segments");
        let newest = segments
            .iter()
            .max_by(|a, b| a.segment_id.cmp(&b.segment_id))
            .expect("No segment was archived");
        let target_cid = newest.last_cid.clone();
        let server_uuid = newest.server_uuid.to_string();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let target_time = now_rfc3339();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut env = env;
        env.rsclient
            .idm_person_account_create(PITR_USER_AFTER, "After")
            .await
            .expect("Failed to create the person after the target");
        env.rsclient
            .idm_group_delete(BACKUP_ENGINEERS_GROUP)
            .await
            .expect("Failed to delete the engineers group");
        env.core_handle.shutdown().await;

        let cli_dir = workdir.path().join("cli");
        std::fs::create_dir(&cli_dir).expect("Failed to create the CLI directory");
        let host = |db: &str| pitr_config(&cli_dir.join(db), &backup_dir, &wal_dir, None);
        let server_toml = |db: &str| write_server_toml(&cli_dir, db, &host(db));

        // Listing.
        let listing = server_toml("listing.db");
        kubidmd(&listing, &["database", "list-backups", "--local-only"])
            .await
            .expect_code(0)
            .expect_stdout(&base_name);
        kubidmd(
            &listing,
            &["database", "list-backups", "--region", "nowhere"],
        )
        .await
        .expect_code(1);
        kubidmd(&listing, &["database", "pitr-list"])
            .await
            .expect_code(0)
            .expect_stdout(&server_uuid);
        kubidmd(&listing, &["database", "pitr-list", "--region", "nowhere"])
            .await
            .expect_code(1);
        // Nothing is replicated: there is no healthy replication to report.
        kubidmd(&listing, &["database", "replicate-status"])
            .await
            .expect_code(1)
            .expect_stdout("not configured");

        // A recover without a target, or with a misspelt one, is a usage error. It exits
        // with clap's 2, as upstream Kanidm does, and creates nothing.
        let usage = server_toml("usage.db");
        kubidmd(&usage, &["database", "recover"])
            .await
            .expect_code(2);
        kubidmd(
            &usage,
            &["database", "recover", "--target-tim", &target_time],
        )
        .await
        .expect_code(2);
        kubidmd(&usage, &["database", "restore"])
            .await
            .expect_code(2);
        kubidmd(
            &usage,
            &["database", "recover", "--target-cid", "not-a-cid"],
        )
        .await
        .expect_code(2);
        assert!(!cli_dir.join("usage.db").exists());

        // The dry run plans and creates nothing.
        let at_time = server_toml("time.db");
        kubidmd(
            &at_time,
            &[
                "database",
                "recover",
                "--dry-run",
                "--target-time",
                &target_time,
            ],
        )
        .await
        .expect_code(0);
        assert!(!cli_dir.join("time.db").exists());

        // Latest first: a recovery to an earlier point abandons what follows it.
        let latest = server_toml("latest.db");
        kubidmd(&latest, &["database", "recover", "--latest"])
            .await
            .expect_code(0);
        boxed(|| assert_latest_state(cli_dir.join("latest.db"))).await;

        // The CID of the last record before the target and the target time reach the
        // same state.
        let at_cid = server_toml("cid.db");
        kubidmd(
            &at_cid,
            &["database", "recover", "--target-cid", &target_cid],
        )
        .await
        .expect_code(0);
        let config = config_with_db(&cli_dir.join("cid.db"));
        let mut env = boxed(|| assert_state_at_target(config)).await;
        env.core_handle.shutdown().await;
        kubidmd(
            &at_time,
            &["database", "recover", "--target-time", &target_time],
        )
        .await
        .expect_code(0);
        let config = config_with_db(&cli_dir.join("time.db"));
        let mut env = boxed(|| assert_state_at_target(config)).await;
        env.core_handle.shutdown().await;

        // A restore whose WAL archive is unreachable: the database is restored and the
        // abandoned history handed to the server through the WAL directory (exit code 4).
        let deferred_wal = cli_dir.join("deferred-wal");
        let deferred = write_server_toml(
            &cli_dir,
            "deferred.db",
            &unreachable_wal_archive(pitr_config(
                &cli_dir.join("deferred.db"),
                &backup_dir,
                &deferred_wal,
                None,
            )),
        );
        kubidmd(
            &deferred,
            &["database", "restore", &base.display().to_string()],
        )
        .await
        .expect_code(4);
        assert_eq!(read_pending_events(&deferred_wal).restores.len(), 1);
        boxed(|| assert_base_state(cli_dir.join("deferred.db"))).await;

        // Neither the archive nor the WAL directory takes the abandoned history: the
        // database is restored all the same, and the exit code 3 asks for a new backup.
        let unrecorded_wal = cli_dir.join("unrecorded-wal");
        std::fs::create_dir_all(unrecorded_wal.join(".pending-events.json.tmp"))
            .expect("Failed to block the pending events file");
        let unrecorded = write_server_toml(
            &cli_dir,
            "unrecorded.db",
            &unreachable_wal_archive(pitr_config(
                &cli_dir.join("unrecorded.db"),
                &backup_dir,
                &unrecorded_wal,
                None,
            )),
        );
        kubidmd(
            &unrecorded,
            &["database", "restore", &base.display().to_string()],
        )
        .await
        .expect_code(3);
        assert!(cli_dir.join("unrecorded.db").exists());
        assert!(read_pending_events(&unrecorded_wal).restores.is_empty());

        // While one of a backup and a restore of a database runs, the other is refused.
        let lock = std::fs::File::create(cli_dir.join("latest.restore-lock"))
            .expect("Failed to open the restore lock");
        let backup_path = cli_dir.join("manual.json.gz").display().to_string();
        let base_path = base.display().to_string();
        lock.lock().expect("Failed to take the restore lock");
        for args in [
            ["database", "backup", backup_path.as_str()],
            ["scripting", "backup", backup_path.as_str()],
        ] {
            kubidmd(&latest, &args).await.expect_code(1);
        }
        assert!(!Path::new(&backup_path).exists());
        lock.unlock().expect("Failed to release the restore lock");
        lock.lock_shared()
            .expect("Failed to share the restore lock");
        kubidmd(&latest, &["database", "restore", &base_path])
            .await
            .expect_code(1);
        kubidmd(&latest, &["database", "backup", &backup_path])
            .await
            .expect_code(0);
        drop(lock);

        // A restore that fails exits with 1.
        let missing = server_toml("missing.db");
        kubidmd(
            &missing,
            &[
                "database",
                "restore",
                &backup_dir
                    .join("backup-missing.json.gz")
                    .display()
                    .to_string(),
            ],
        )
        .await
        .expect_code(1);

        // The archive is reachable: the restore records the abandoned history (exit 0).
        let breaks = read_manifest(&wal_dir.join(PITR_MANIFEST_KEY))
            .timeline_breaks
            .len();
        let restored = server_toml("restored.db");
        kubidmd(
            &restored,
            &["database", "restore", &base.display().to_string()],
        )
        .await
        .expect_code(0);
        assert_eq!(
            read_manifest(&wal_dir.join(PITR_MANIFEST_KEY))
                .timeline_breaks
                .len(),
            breaks + 1
        );
        boxed(|| assert_base_state(cli_dir.join("restored.db"))).await;
    }));
}

/// The S3 backups and archive, replicated to a region on another S3 service with other
/// credentials, through the binary: listing and verifying in both, replication status,
/// recovery from the region while the primary is down, and restores from either.
#[test]
fn test_cli_s3_backups_replicated_to_a_remote_region() {
    let Some(mut s3_config) = test_s3_config("cli-test") else {
        return;
    };
    let Some(region) = test_s3_remote_region(PITR_REGION, "cli-dr") else {
        return;
    };
    s3_config.replication = Some(ReplicationConfig {
        enabled: true,
        regions: vec![region.clone()],
        sync_interval_seconds: 3600,
    });
    let region_s3 = region.to_s3_config();

    run(Box::pin(async {
        let sdk = boxed(|| sdk_client(&s3_config)).await;
        let region_sdk = boxed(|| sdk_client(&region_s3)).await;
        boxed(|| ensure_bucket(&sdk, &s3_config.bucket)).await;
        boxed(|| ensure_bucket(&region_sdk, &region_s3.bucket)).await;
        // The region is another service: the credentials of the primary do not open it.
        let foreign_config = S3Config {
            endpoint: region_s3.endpoint.clone(),
            ..s3_config.clone()
        };
        let foreign = boxed(|| sdk_client(&foreign_config)).await;
        assert!(foreign
            .list_objects_v2()
            .bucket(&region_s3.bucket)
            .send()
            .await
            .is_err());

        let source_host = tempfile::tempdir().expect("Failed to create workdir");
        let source = pitr_config(
            &source_host.path().join("source.db"),
            &source_host.path().join("backups"),
            &source_host.path().join("wal"),
            Some(s3_config.clone()),
        );
        let env = boxed(|| setup_async_test(source.clone())).await;
        boxed(|| populate(&env)).await;
        let no_encryption = Default::default();
        boxed(|| {
            env.core_handle.trigger_s3_backup(
                s3_config.clone(),
                7,
                BackupCompression::Gzip,
                &no_encryption,
            )
        })
        .await
        .expect("Replicated S3 backup failed");
        env.rsclient
            .idm_person_account_create(PITR_USER_BEFORE, "Before")
            .await
            .expect("Failed to create the person before the target");
        archive_now(&env).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let target_time = now_rfc3339();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut env = env;
        env.rsclient
            .idm_person_account_create(PITR_USER_AFTER, "After")
            .await
            .expect("Failed to create the person after the target");
        env.rsclient
            .idm_group_delete(BACKUP_ENGINEERS_GROUP)
            .await
            .expect("Failed to delete the engineers group");
        boxed(|| env.core_handle.shutdown()).await;
        let base = boxed(|| s3_manifest(&sdk, &s3_config))
            .await
            .base_backups
            .first()
            .expect("The base backup is indexed")
            .key
            .clone();

        let host = tempfile::tempdir().expect("Failed to create workdir");
        // Not `{db}-wal`: that is the write-ahead log SQLite keeps next to the database.
        let host_config = |db: &str| {
            pitr_config(
                &host.path().join(db),
                &host.path().join("backups"),
                &host.path().join(format!("{db}.wal-archive")),
                Some(s3_config.clone()),
            )
        };
        let server_toml = |db: &str| write_server_toml(host.path(), db, &host_config(db));

        let listing = server_toml("listing.db");
        kubidmd(&listing, &["database", "list-backups", "--s3-only"])
            .await
            .expect_code(0)
            .expect_stdout(&base);
        kubidmd(
            &listing,
            &["database", "list-backups", "--region", PITR_REGION],
        )
        .await
        .expect_code(0)
        .expect_stdout(&base);
        kubidmd(
            &listing,
            &["database", "list-backups", "--region", "nowhere"],
        )
        .await
        .expect_code(1);
        kubidmd(
            &listing,
            &["database", "pitr-list", "--region", PITR_REGION],
        )
        .await
        .expect_code(0);
        kubidmd(&listing, &["database", "replicate-status", "--detailed"])
            .await
            .expect_code(0);

        kubidmd(
            &listing,
            &[
                "database",
                "verify-s3",
                "--key",
                &base,
                "--level",
                "structural",
            ],
        )
        .await
        .expect_code(0);
        kubidmd(
            &listing,
            &[
                "database",
                "verify-s3",
                "--key",
                &base,
                "--region",
                PITR_REGION,
            ],
        )
        .await
        .expect_code(0);
        kubidmd(
            &listing,
            &["database", "verify-s3", "--key", "backup-missing.json.gz"],
        )
        .await
        .expect_code(1);

        // The primary is down (its bucket is gone for this host): the region alone
        // recovers the state as of the target. The primary could not record the abandoned
        // history, so the recovery exits with 4 and hands it to the server.
        let mut primary_down = host_config("from-region.db");
        if let Some(s3) = primary_down
            .online_backup
            .as_mut()
            .and_then(|backup| backup.s3.as_mut())
        {
            s3.bucket = format!("kubidm-test-missing-{}", uuid::Uuid::new_v4());
        }
        let from_region = write_server_toml(host.path(), "from-region.db", &primary_down);
        kubidmd(
            &from_region,
            &[
                "database",
                "recover",
                "--target-time",
                &target_time,
                "--region",
                PITR_REGION,
            ],
        )
        .await
        .expect_code(4);
        assert_eq!(
            read_pending_events(&host.path().join("from-region.db.wal-archive"))
                .restores
                .len(),
            1
        );
        assert_eq!(
            boxed(|| s3_manifest(&region_sdk, &region_s3))
                .await
                .timeline_breaks
                .len(),
            1
        );
        let config = config_with_db(&host.path().join("from-region.db"));
        let mut env = boxed(|| assert_state_at_target(config)).await;
        env.core_handle.shutdown().await;

        // The latest point from the primary.
        let latest = server_toml("latest.db");
        kubidmd(&latest, &["database", "recover", "--latest"])
            .await
            .expect_code(0);
        boxed(|| assert_latest_state(host.path().join("latest.db"))).await;

        // Restores of the base from the primary and from the region.
        for (db, region_args) in [
            ("restored.db", vec![]),
            ("restored-region.db", vec!["--region", PITR_REGION]),
        ] {
            let restored = server_toml(db);
            let mut args = vec!["database", "restore-s3", "--key", base.as_str()];
            args.extend(region_args);
            kubidmd(&restored, &args).await.expect_code(0);
            boxed(|| assert_base_state(host.path().join(db))).await;
        }

        // The region loses its archive index: the replication is no longer healthy.
        region_sdk
            .delete_object()
            .bucket(&region_s3.bucket)
            .key(full_key(&region_s3, PITR_MANIFEST_KEY))
            .send()
            .await
            .expect("Failed to delete the region manifest");
        kubidmd(&listing, &["database", "replicate-status"])
            .await
            .expect_code(1);

        boxed(|| delete_prefix(&sdk, &s3_config)).await;
        boxed(|| delete_prefix(&region_sdk, &region_s3)).await;
    }));
}
