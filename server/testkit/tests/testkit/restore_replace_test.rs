//! End to end tests of `kubidmd database restore` over a database that this version can not
//! load, as after going back to it from a newer version.
//!
//! The backup is restored into a new file that takes the place of the database, and the old
//! one is kept. A restore that fails, and a database that can not be read for any other
//! reason, change nothing.

use std::path::{Path, PathBuf};

use kubidm_proto::backup::{BackupCompression, BackupEncryptionConfig};
use kubidm_proto::internal::OperationError;
use kubidmd_core::config::OnlineBackup;
use kubidmd_core::{restore_server_core, verify_database, RestoreStatus};
use kubidmd_testkit::login_put_admin_idm_admins;
use serde_json::{json, Value};

use super::backup_common::{
    assert_directory_state_restored, backup_via_production_path, boxed, config_with_db,
    copy_as_unloadable, files_beside, make_unloadable, populate, run, start_server, stored_entries,
    Unloadable,
};

/// The database of a populated server that was shut down, and a plain backup of it.
async fn populated_database(workdir: &Path) -> (PathBuf, PathBuf) {
    let source = workdir.join("source.db");
    let mut env = start_server(&source).await;
    populate(&env).await;
    let backup = backup_via_production_path(
        &env,
        &workdir.join("backups"),
        BackupCompression::NoCompression,
        &BackupEncryptionConfig::default(),
    )
    .await;
    env.core_handle.shutdown().await;
    (source, backup)
}

/// The database at `db_path` still holds `entries` and is sound, and nothing was left next to
/// it.
fn assert_not_replaced(db_path: &Path, entries: &[(i64, Vec<u8>)], case: &str) {
    assert!(
        stored_entries(db_path) == entries,
        "{case}: the entries changed"
    );
    let conn = rusqlite::Connection::open(db_path).expect("Failed to open the database");
    let check: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .expect("Failed to check the database");
    assert_eq!(check, "ok", "{case}");
    assert_no_files_left(db_path, case);
}

fn assert_no_files_left(db_path: &Path, case: &str) {
    for suffix in [".restoring", ".replaced-"] {
        let files = files_beside(db_path, suffix);
        assert!(files.is_empty(), "{case}: {files:?}");
    }
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::metadata(path).expect("Failed to read the mode");
    metadata.permissions().mode() & 0o777
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .expect("Failed to set the mode");
}

/// The restore works without moving a file by hand, the server starts on the result, and the
/// old database is kept as it was. A restore over a database that loads works as ever: into
/// it, with nothing kept.
#[test]
fn test_restore_replaces_a_database_it_can_not_load() {
    run(async {
        let workdir = tempfile::tempdir().expect("Failed to create workdir");
        let (source, backup) = boxed(|| populated_database(workdir.path())).await;

        for unloadable in [Unloadable::UnknownValueKind, Unloadable::InvalidEntry] {
            let db_path = workdir.path().join(format!("{unloadable:?}.db"));
            copy_as_unloadable(&source, &db_path, unloadable);
            #[cfg(unix)]
            set_mode(&db_path, 0o640);
            let old = stored_entries(&db_path);
            // What a restore that was killed half way leaves behind.
            for suffix in ["restoring", "restoring-wal"] {
                let mut left = db_path.clone().into_os_string();
                left.push(format!(".{suffix}"));
                std::fs::write(left, b"half a database").expect("Failed to write");
            }

            // And one that was killed right before the new file took the place of the database.
            let mut second_name = db_path.clone().into_os_string();
            second_name.push(".replaced-20260101T000000Z");
            std::fs::hard_link(&db_path, second_name).expect("Failed to link the database");

            let config = config_with_db(&db_path);
            assert!(
                verify_database(&config).await.is_err(),
                "The server must not be able to load {unloadable:?}"
            );
            let status = boxed(|| restore_server_core(&config, &backup, false))
                .await
                .expect("Restore failed");
            assert_eq!(status, RestoreStatus::Complete);

            let kept = files_beside(&db_path, ".replaced-");
            assert_eq!(kept.len(), 2, "{kept:?}");
            for path in &kept {
                assert!(stored_entries(path) == old, "{}", path.display());
            }
            let left = files_beside(&db_path, ".restoring");
            assert!(left.is_empty(), "{left:?}");
            #[cfg(unix)]
            assert_eq!((mode(&db_path), mode(&kept[0])), (0o640, 0o640));
            let errors = boxed(|| verify_database(&config))
                .await
                .expect("The restored database can not be opened");
            assert!(errors.is_empty(), "{errors:?}");

            // It loads now, so nothing more is replaced.
            let status = boxed(|| restore_server_core(&config, &backup, false))
                .await
                .expect("The second restore failed");
            assert_eq!(status, RestoreStatus::Complete);
            assert_eq!(files_beside(&db_path, ".replaced-"), kept);

            let mut env = boxed(|| start_server(&db_path)).await;
            login_put_admin_idm_admins(&env.rsclient).await;
            boxed(|| assert_directory_state_restored(&env.rsclient)).await;
            env.core_handle.shutdown().await;
        }
    });
}

/// A backup that can not be restored leaves the old database in place, whether it is refused
/// before the database is opened, when it is parsed, or once it was written.
#[test]
fn test_failed_restore_keeps_a_database_it_can_not_load() {
    run(async {
        let workdir = tempfile::tempdir().expect("Failed to create workdir");
        let (source, backup) = boxed(|| populated_database(workdir.path())).await;
        let db_path = workdir.path().join("newer.db");
        copy_as_unloadable(&source, &db_path, Unloadable::UnknownValueKind);
        let old = stored_entries(&db_path);
        let config = config_with_db(&db_path);

        let good: Value =
            serde_json::from_slice(&std::fs::read(&backup).expect("Failed to read the backup"))
                .expect("The backup is not JSON");
        let write = |name: &str, change: &dyn Fn(&mut Value)| {
            let mut changed = good.clone();
            change(&mut changed);
            let path = workdir.path().join(name);
            let data = serde_json::to_vec(&changed).expect("Failed to encode the backup");
            std::fs::write(&path, data).expect("Failed to write the backup");
            path
        };
        let unloadable = |backup: &mut Value, unloadable: Unloadable| {
            let entries = backup["entries"].as_array_mut().expect("No entries");
            make_unloadable(entries, unloadable);
        };

        let missing = workdir.path().join("missing.json");
        let refused = restore_server_core(&config, &missing, false).await;
        assert_eq!(refused, Err(OperationError::FsError));
        assert_not_replaced(&db_path, &old, "missing backup");

        let mut encrypted = config.clone();
        encrypted.online_backup = Some(OnlineBackup {
            encryption: BackupEncryptionConfig {
                enabled: true,
                ..BackupEncryptionConfig::default()
            },
            ..OnlineBackup::default()
        });
        let refused = restore_server_core(&encrypted, &backup, false).await;
        assert_eq!(refused, Err(OperationError::FsError));
        assert_not_replaced(&db_path, &old, "plain backup with encryption enabled");

        let other_series = write("series.json", &|backup| backup["version"] = json!("0.1"));
        let refused = boxed(|| restore_server_core(&config, &other_series, false)).await;
        assert_eq!(refused, Err(OperationError::DB0001MismatchedRestoreVersion));
        assert_not_replaced(&db_path, &old, "backup of another series");

        let newer = write("newer.json", &|backup| {
            unloadable(backup, Unloadable::UnknownValueKind)
        });
        let refused = boxed(|| restore_server_core(&config, &newer, false)).await;
        assert_eq!(refused, Err(OperationError::SerdeJsonError));
        assert_not_replaced(&db_path, &old, "backup with an unknown value");

        // Written into the new file, and found out later.
        let invalid = write("invalid.json", &|backup| {
            unloadable(backup, Unloadable::InvalidEntry)
        });
        let refused = boxed(|| restore_server_core(&config, &invalid, false)).await;
        assert!(refused.is_err(), "{refused:?}");
        assert_not_replaced(&db_path, &old, "backup with an invalid entry");

        // The new file can not be created.
        let blocked = workdir.path().join("newer.db.restoring");
        std::fs::create_dir(&blocked).expect("Failed to create a directory");
        let refused = boxed(|| restore_server_core(&config, &backup, false)).await;
        assert_eq!(refused, Err(OperationError::FsError));
        std::fs::remove_dir(&blocked).expect("The directory is gone");
        assert_not_replaced(&db_path, &old, "no new file");

        // Nothing of that is in the way of the good backup.
        boxed(|| restore_server_core(&config, &backup, false))
            .await
            .expect("Restore failed");
        assert_eq!(files_beside(&db_path, ".replaced-").len(), 1);
    });
}

/// Only what the database holds makes the restore replace it: never a lock, another user of
/// the file, its permissions, a damaged file, or a file that is no database.
#[test]
fn test_restore_does_not_replace_a_database_for_another_reason() {
    run(async {
        let workdir = tempfile::tempdir().expect("Failed to create workdir");
        let (source, backup) = boxed(|| populated_database(workdir.path())).await;
        let db_path = workdir.path().join("newer.db");
        copy_as_unloadable(&source, &db_path, Unloadable::UnknownValueKind);
        let old = stored_entries(&db_path);
        let config = config_with_db(&db_path);

        // Locked: sqlite can not read it.
        let lock = rusqlite::Connection::open(&db_path).expect("Failed to open the database");
        lock.execute_batch("BEGIN EXCLUSIVE")
            .expect("Failed to lock the database");
        let refused = boxed(|| restore_server_core(&config, &backup, false)).await;
        assert_eq!(refused, Err(OperationError::SqliteError));
        drop(lock);
        assert_not_replaced(&db_path, &old, "locked");

        // Open in another program that does nothing at the moment: sqlite can read it, but the
        // file must not be moved away.
        let reader = rusqlite::Connection::open(&db_path).expect("Failed to open the database");
        reader
            .execute_batch("PRAGMA journal_mode=WAL")
            .expect("Failed to turn on the write-ahead log");
        let count: i64 = reader
            .query_row("SELECT count(*) FROM id2entry", [], |row| row.get(0))
            .expect("Failed to count the entries");
        assert!(count > 0);
        let refused = boxed(|| restore_server_core(&config, &backup, false)).await;
        assert_eq!(refused, Err(OperationError::SqliteError));
        drop(reader);
        assert_not_replaced(&db_path, &old, "in use");

        // Read-only. Root may write to it all the same.
        #[cfg(unix)]
        {
            set_mode(&db_path, 0o400);
            let writable = std::fs::OpenOptions::new().write(true).open(&db_path);
            if writable.is_err() {
                let refused = boxed(|| restore_server_core(&config, &backup, false)).await;
                assert_eq!(refused, Err(OperationError::FsError));
            }
            set_mode(&db_path, 0o600);
            assert_not_replaced(&db_path, &old, "read-only");
        }

        // Damaged: the second half of the file is gone.
        let damaged = workdir.path().join("damaged.db");
        std::fs::copy(&db_path, &damaged).expect("Failed to copy the database");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&damaged)
            .expect("Failed to open the copy");
        let len = file.metadata().expect("Failed to read the size").len();
        file.set_len(len / 2).expect("Failed to cut the copy");
        drop(file);
        let config = config_with_db(&damaged);
        let refused = boxed(|| restore_server_core(&config, &backup, false)).await;
        assert_eq!(refused, Err(OperationError::SqliteError));
        assert_no_files_left(&damaged, "damaged");

        // A wrong path: some other file, and a directory that does not exist.
        let other = workdir.path().join("notes.txt");
        let notes = "not a database\n".repeat(100);
        std::fs::write(&other, &notes).expect("Failed to write");
        let config = config_with_db(&other);
        let refused = boxed(|| restore_server_core(&config, &backup, false)).await;
        assert_eq!(refused, Err(OperationError::SqliteError));
        assert_eq!(
            std::fs::read_to_string(&other).expect("Failed to read"),
            notes
        );
        assert_no_files_left(&other, "not a database");
        let config = config_with_db(&workdir.path().join("missing").join("kubidm.db"));
        let refused = boxed(|| restore_server_core(&config, &backup, false)).await;
        assert_eq!(refused, Err(OperationError::FsError));
    });
}
