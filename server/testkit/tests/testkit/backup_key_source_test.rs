//! End to end tests of the backup encryption key sources other than a passphrase, and of
//! rotating the key.
//!
//! The key comes from a key file and from an HTTP key endpoint served on loopback, exactly
//! as an operator configures them: neither has a `key_identifier`, so every artifact names
//! the fingerprint of the key it needs. The rotation swaps the key the endpoint serves
//! under a running server, as a key service does, and checks what the backup documentation
//! promises: retention counts the backups of both keys, the scheduled verification checks
//! the newest one, a backup or archived segment keeps needing the key it was written with,
//! and point-in-time recovery works on either side of the rotation with the key of that
//! side. A target between the rotation and the first backup under the new key needs both
//! keys, and `recover` decrypts with one: it is refused up front, naming them.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use kubidm_proto::backup::{
    BackupCompression, BackupEncryptionConfig, EncryptionKeySource, PITR_MANIFEST_KEY,
};
use kubidmd_core::backup::metrics::BackupDestination;
use kubidmd_core::backup::pitr::{
    pitr_recover_server_core, PitrError, RecoveryAllow, RecoveryTargetSpec,
};
use kubidmd_core::backup::verify::{BackupVerifyOutcome, BackupVerifyRun};
use kubidmd_core::backup::{
    is_backup_artifact_name, open_backup_file_with_config, read_encryption_header,
    BackupEncryptionError, BackupEncryptor, BackupOpenError,
};
use kubidmd_core::config::{Configuration, OnlineBackup};
use kubidmd_core::{restore_database, verify_backup_server_core, BackupVerifyLevel};
use kubidmd_testkit::{login_put_admin_idm_admins, setup_async_test};

use super::backup_common::{
    assert_directory_state_restored, backup_via_production_path, boxed, config_with_db, populate,
    run, start_server,
};
use super::pitr_test::{
    archive_now, now_rfc3339, person_exists, pitr_config, read_manifest, PITR_USER_AFTER,
    PITR_USER_BEFORE,
};

/// Two keys as a key file or key service holds them: raw, high entropy bytes.
const KEY_A: &[u8] = b"\x8a\x17\x52\xe0\x3c\x9d\x41\xb6\x0f\x7e\x25\xc8\x93\x6a\xd4\x1b\
\xe7\x58\x02\xaf\x36\xc1\x7d\x94\x4e\xbb\x60\x19\xf2\x85\x2d\x73";
const KEY_B: &[u8] = b"\x31\xd8\x6f\x0a\xc5\x92\x4b\xe3\x7c\x15\xa9\x56\x08\xfd\x3e\x81\
\x2b\x64\xd7\x9e\x40\xb3\x1f\xca\x75\x0c\xe8\x57\x96\x23\xba\x4d";

/// Written with key A, before the rotation.
const ROTATION_USER_KEY_A: &str = "rotation_user_key_a";
/// Written with key B after the rotation, before the first backup under key B.
const ROTATION_USER_WINDOW: &str = "rotation_user_window";

/// A key endpoint on loopback that serves the key it currently holds to every `GET`, and
/// answers 503 while it holds none. Stopped when dropped.
struct KeyEndpoint {
    addr: SocketAddr,
    key: Arc<Mutex<Option<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl KeyEndpoint {
    /// It runs on a thread of its own, so that it answers whatever the runtime of the test
    /// is busy with.
    fn start(key: &[u8]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("Failed to bind the key endpoint");
        let addr = listener
            .local_addr()
            .expect("The key endpoint has no address");
        let key = Arc::new(Mutex::new(Some(key.to_vec())));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let key = key.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(stream) = stream {
                        let served = key.lock().expect("key lock").clone();
                        Self::answer(stream, served);
                    }
                }
            })
        };
        Self {
            addr,
            key,
            stop,
            thread: Some(thread),
        }
    }

    fn answer(mut stream: TcpStream, key: Option<Vec<u8>>) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => request.extend_from_slice(&buf[..n]),
            }
        }
        assert!(
            request.starts_with(b"GET /backup-key "),
            "Unexpected request to the key endpoint: {}",
            String::from_utf8_lossy(&request)
        );
        let (status, body) = match key {
            Some(key) => ("200 OK", key),
            None => ("503 Service Unavailable", b"key service down".to_vec()),
        };
        let mut response = format!(
            "HTTP/1.1 {status}\r\ncontent-type: application/octet-stream\r\n\
             content-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        let _ = stream.write_all(&response);
    }

    fn url(&self) -> String {
        format!("http://{}/backup-key", self.addr)
    }

    /// Serve `key` from now on, or answer 503 with `None`.
    fn serve(&self, key: Option<&[u8]>) {
        *self.key.lock().expect("key lock") = key.map(<[u8]>::to_vec);
    }
}

impl Drop for KeyEndpoint {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the accept loop up so that it sees the flag.
        let _ = TcpStream::connect(self.addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Encryption with the key from `key_source`, the cheapest key derivation the server
/// accepts and no `key_identifier`: artifacts are named by the fingerprint of the key.
fn key_source_encryption(key_source: EncryptionKeySource) -> BackupEncryptionConfig {
    BackupEncryptionConfig {
        enabled: true,
        key_source,
        key_derivation: kubidm_proto::backup::KeyDerivationParams {
            m_cost: kubidmd_core::backup::MIN_KDF_M_COST,
            t_cost: 1,
            p_cost: 1,
        },
        key_identifier: None,
        passphrase_file: None,
        previous_keys: Vec::new(),
    }
}

fn key_file_encryption(workdir: &Path, name: &str, key: &[u8]) -> BackupEncryptionConfig {
    let path = workdir.join(name);
    std::fs::write(&path, key).expect("Failed to write the key file");
    key_source_encryption(EncryptionKeySource::File {
        path: path.to_string_lossy().to_string(),
    })
}

fn endpoint_encryption(endpoint: &KeyEndpoint) -> BackupEncryptionConfig {
    key_source_encryption(EncryptionKeySource::HttpEndpoint {
        url: endpoint.url(),
    })
}

/// The identifier artifacts written with `encryption` carry.
async fn key_identifier(encryption: &BackupEncryptionConfig) -> String {
    BackupEncryptor::from_config(encryption)
        .await
        .expect("Failed to obtain the key")
        .expect("Encryption is enabled")
        .key_identifier()
        .to_string()
}

/// The identifier in the header of the encrypted artifact `path`.
fn artifact_key(path: &Path) -> String {
    let raw = std::fs::read(path).expect("Failed to read the artifact");
    read_encryption_header(&raw)
        .expect("The artifact must be an encrypted container")
        .0
        .key_identifier
}

/// A restore host: the database to restore into and the key, the online backup task off.
fn restore_config(db_path: &Path, encryption: &BackupEncryptionConfig) -> Configuration {
    let mut config = config_with_db(db_path);
    config.online_backup = Some(OnlineBackup {
        enabled: false,
        encryption: encryption.clone(),
        ..OnlineBackup::default()
    });
    config
}

/// The backup artifacts in `dir`, oldest first.
fn backups(dir: &Path) -> Vec<PathBuf> {
    let mut backups: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("Failed to read the backup directory")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(is_backup_artifact_name)
        })
        .collect();
    backups.sort();
    backups
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .expect("The artifact has no file name")
        .to_string()
}

/// Boot `db` and check which of the people of the rotation scenario it holds.
async fn assert_people(db: PathBuf, present: &[&str], absent: &[&str]) {
    let mut env = boxed(|| setup_async_test(config_with_db(&db))).await;
    login_put_admin_idm_admins(&env.rsclient).await;
    assert_directory_state_restored(&env.rsclient).await;
    for name in present {
        assert!(
            person_exists(&env.rsclient, name).await,
            "{name} must be in {}",
            db.display()
        );
    }
    for name in absent {
        assert!(
            !person_exists(&env.rsclient, name).await,
            "{name} must not be in {}",
            db.display()
        );
    }
    env.core_handle.shutdown().await;
}

/// A key file and a key endpoint serving the same key are interchangeable: an online
/// backup sealed with either is verified and restored with the other, both name the key by
/// its fingerprint, and an endpoint that does not deliver the key fails the backup and the
/// restore without leaving anything behind.
#[test]
fn test_key_file_and_key_endpoint_sources_back_up_verify_and_restore() {
    run(Box::pin(async {
        let workdir = tempfile::tempdir().expect("Failed to create workdir");
        let key_file = key_file_encryption(workdir.path(), "backup.key", KEY_A);
        let endpoint = KeyEndpoint::start(KEY_A);
        let key_endpoint = endpoint_encryption(&endpoint);

        let fingerprint = key_identifier(&key_file).await;
        assert_eq!(
            key_identifier(&key_endpoint).await,
            fingerprint,
            "The same key must have the same identifier whatever its source"
        );
        assert_eq!(fingerprint.len(), 16, "{fingerprint}");
        assert!(
            !key_identifier(&key_file_encryption(workdir.path(), "other.key", KEY_B))
                .await
                .eq(&fingerprint),
            "Another key must have another identifier"
        );

        let source_db = workdir.path().join("source.db");
        let mut env = boxed(|| start_server(&source_db)).await;
        populate(&env).await;
        let from_file = backup_via_production_path(
            &env,
            &workdir.path().join("file-backups"),
            BackupCompression::Gzip,
            &key_file,
        )
        .await;
        let from_endpoint = backup_via_production_path(
            &env,
            &workdir.path().join("endpoint-backups"),
            BackupCompression::NoCompression,
            &key_endpoint,
        )
        .await;
        assert_eq!(artifact_key(&from_file), fingerprint);
        assert_eq!(artifact_key(&from_endpoint), fingerprint);

        // The endpoint does not deliver the key: the backup fails and writes nothing.
        endpoint.serve(None);
        let failed_dir = workdir.path().join("failed-backups");
        std::fs::create_dir(&failed_dir).expect("Failed to create the backup directory");
        assert!(
            env.core_handle
                .trigger_online_backup(&failed_dir, 1, BackupCompression::Gzip, &key_endpoint)
                .await
                .is_err(),
            "A backup must fail when the key endpoint does not deliver the key"
        );
        assert_eq!(
            std::fs::read_dir(&failed_dir)
                .expect("Failed to read the backup directory")
                .count(),
            0,
            "A backup without its key must leave nothing behind"
        );
        env.core_handle.shutdown().await;

        // Nor can anything be verified or restored with it.
        let unreachable_db = workdir.path().join("endpoint-down.db");
        let unreachable = restore_config(&unreachable_db, &key_endpoint);
        assert!(
            !verify_backup_server_core(&unreachable, &from_file, BackupVerifyLevel::Structural)
                .await
        );
        assert!(restore_database(&unreachable, &from_file).await.is_err());
        assert!(!unreachable_db.exists());
        endpoint.serve(Some(KEY_A));

        // Each artifact verifies and restores with the other source of the same key.
        for (artifact, encryption, db) in [
            (&from_file, &key_endpoint, "file-via-endpoint.db"),
            (&from_endpoint, &key_file, "endpoint-via-file.db"),
        ] {
            let db = workdir.path().join(db);
            let config = restore_config(&db, encryption);
            assert!(
                verify_backup_server_core(&config, artifact, BackupVerifyLevel::Full).await,
                "Full verification of {} failed",
                artifact.display()
            );
            assert!(!db.exists(), "Verification must not touch the database");
            restore_database(&config, artifact)
                .await
                .unwrap_or_else(|err| panic!("Restore of {} failed: {err:?}", artifact.display()));
            assert_people(db, &[], &[]).await;
        }

        // Another key in the same kind of source is tried and refused, naming both keys.
        let other = key_file_encryption(workdir.path(), "other.key", KEY_B);
        match open_backup_file_with_config(&from_endpoint, Some(&other)).await {
            Err(BackupOpenError::Decrypt(BackupEncryptionError::DecryptionFailed {
                artifact_key,
                configured_key,
            })) => {
                assert_eq!(artifact_key, fingerprint);
                assert_eq!(configured_key, key_identifier(&other).await);
            }
            other => panic!("Expected DecryptionFailed, got {other:?}"),
        }
    }));
}

/// Rotate the key the endpoint serves under a running server that archives its WAL and
/// keeps two backups.
#[test]
fn test_key_rotation_under_a_running_server() {
    run(Box::pin(async {
        let workdir = tempfile::tempdir().expect("Failed to create workdir");
        let backup_dir = workdir.path().join("backups");
        let wal_dir = workdir.path().join("wal");
        std::fs::create_dir(&backup_dir).expect("Failed to create the backup directory");
        let endpoint = KeyEndpoint::start(KEY_A);
        let key_endpoint = endpoint_encryption(&endpoint);
        let key_a = key_file_encryption(workdir.path(), "a.key", KEY_A);
        let key_b = key_file_encryption(workdir.path(), "b.key", KEY_B);
        let id_a = key_identifier(&key_a).await;
        let id_b = key_identifier(&key_b).await;

        let with_key = |db: &str, encryption: &BackupEncryptionConfig| {
            let mut config = pitr_config(&workdir.path().join(db), &backup_dir, &wal_dir, None);
            if let Some(online_backup) = config.online_backup.as_mut() {
                online_backup.versions = 2;
                online_backup.compression = BackupCompression::Gzip;
                online_backup.encryption = encryption.clone();
            }
            config
        };

        let mut env = boxed(|| setup_async_test(with_key("source.db", &key_endpoint))).await;
        populate(&env).await;
        let backup_now = || async {
            env.core_handle
                .trigger_configured_online_backup()
                .await
                .expect("Online backup failed");
            // Backups are named to the second.
            tokio::time::sleep(Duration::from_millis(1100)).await;
        };

        // Two backups and some history under key A.
        backup_now().await;
        env.rsclient
            .idm_person_account_create(ROTATION_USER_KEY_A, "Key A")
            .await
            .expect("Failed to create the person under key A");
        backup_now().await;
        archive_now(&env).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let before_rotation = now_rfc3339();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The key service rotates the key. History written from now on is sealed with B,
        // but no backup is taken under B yet.
        endpoint.serve(Some(KEY_B));
        env.rsclient
            .idm_person_account_create(PITR_USER_BEFORE, "Key B")
            .await
            .expect("Failed to create the person under key B");
        archive_now(&env).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let between_rotation_and_base = now_rfc3339();
        tokio::time::sleep(Duration::from_millis(200)).await;
        env.rsclient
            .idm_person_account_create(ROTATION_USER_WINDOW, "Window")
            .await
            .expect("Failed to create the second person under key B");
        archive_now(&env).await;

        // The first backup under B: retention keeps the newest two, whatever their key.
        backup_now().await;
        let kept = backups(&backup_dir);
        assert_eq!(kept.len(), 2, "{kept:?}");
        let (old, new) = (kept[0].clone(), kept[1].clone());
        assert_eq!(artifact_key(&old), id_a, "{}", old.display());
        assert_eq!(artifact_key(&new), id_b, "{}", new.display());

        // The scheduled verification checks the newest backup, with the key it was written
        // with.
        let verification = loop {
            match env.core_handle.trigger_backup_verification().await {
                BackupVerifyRun::Completed(results) => break results,
                BackupVerifyRun::Skipped(reason) => {
                    assert!(reason.contains("already running"), "{reason}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        };
        assert_eq!(verification.len(), 1, "{verification:?}");
        assert_eq!(verification[0].destination, BackupDestination::Local);
        assert_eq!(verification[0].outcome, BackupVerifyOutcome::Passed);
        assert_eq!(
            verification[0].artifact.as_deref(),
            Some(file_name(&new).as_str())
        );

        // While the key service is down, a backup fails and the kept backups stay.
        endpoint.serve(None);
        assert!(env
            .core_handle
            .trigger_configured_online_backup()
            .await
            .is_err());
        assert_eq!(backups(&backup_dir), kept);
        endpoint.serve(Some(KEY_B));

        env.rsclient
            .idm_person_account_create(PITR_USER_AFTER, "After")
            .await
            .expect("Failed to create the person after the backup under key B");
        env.core_handle.shutdown().await;

        // Every archived segment names the key it was sealed with: A up to the rotation,
        // B after it.
        let manifest = read_manifest(&wal_dir.join(PITR_MANIFEST_KEY));
        let segment_keys: Vec<&str> = manifest
            .segments
            .iter()
            .map(|segment| segment.encryption_key.as_deref().unwrap_or("plain"))
            .collect();
        let first_b = segment_keys
            .iter()
            .position(|key| *key == id_b)
            .unwrap_or_else(|| panic!("No segment sealed with key B: {segment_keys:?}"));
        assert!(first_b > 0, "{segment_keys:?}");
        assert!(
            segment_keys[..first_b].iter().all(|key| *key == id_a)
                && segment_keys[first_b..].iter().all(|key| *key == id_b),
            "{segment_keys:?}"
        );

        // The old backup needs key A: the current key is refused, naming both keys, and nothing is
        // created.
        let current_key_db = workdir.path().join("old-with-b.db");
        assert!(
            restore_database(&restore_config(&current_key_db, &key_endpoint), &old)
                .await
                .is_err()
        );
        assert!(!current_key_db.exists());
        match open_backup_file_with_config(&old, Some(&key_b)).await {
            Err(BackupOpenError::Decrypt(BackupEncryptionError::DecryptionFailed {
                artifact_key,
                configured_key,
            })) => {
                assert_eq!(artifact_key, id_a);
                assert_eq!(configured_key, id_b);
            }
            other => panic!("Expected DecryptionFailed, got {other:?}"),
        }
        let old_db = workdir.path().join("old-with-a.db");
        restore_database(&restore_config(&old_db, &key_a), &old)
            .await
            .expect("Restore of the old backup with key A failed");
        assert_people(
            old_db,
            &[ROTATION_USER_KEY_A],
            &[PITR_USER_BEFORE, ROTATION_USER_WINDOW],
        )
        .await;
        let new_db = workdir.path().join("new-with-b.db");
        restore_database(&restore_config(&new_db, &key_b), &new)
            .await
            .expect("Restore of the new backup with key B failed");
        assert_people(
            new_db,
            &[ROTATION_USER_KEY_A, PITR_USER_BEFORE, ROTATION_USER_WINDOW],
            &[PITR_USER_AFTER],
        )
        .await;

        // Point-in-time recovery, latest target first: an earlier one abandons the history
        // after it. After the backup under B, key B recovers everything.
        let latest_db = workdir.path().join("latest.db");
        pitr_recover_server_core(
            &with_key("latest.db", &key_b),
            &RecoveryTargetSpec::Latest,
            false,
            None,
            RecoveryAllow::NOTHING,
        )
        .await
        .expect("Recovery to the latest point with key B failed");
        assert_people(
            latest_db,
            &[
                ROTATION_USER_KEY_A,
                PITR_USER_BEFORE,
                ROTATION_USER_WINDOW,
                PITR_USER_AFTER,
            ],
            &[],
        )
        .await;

        // Between the rotation and the first backup under B, the base was sealed with A and
        // the segments after it with B, and the other key is not one of the previous keys.
        // Whichever key is configured, the plan is refused before anything is read or
        // changed, naming both keys, and so is its dry run.
        for (name, encryption) in [("window-a.db", &key_a), ("window-b.db", &key_b)] {
            for dry_run in [true, false] {
                let outcome = pitr_recover_server_core(
                    &with_key(name, encryption),
                    &RecoveryTargetSpec::Time(between_rotation_and_base.clone()),
                    dry_run,
                    None,
                    RecoveryAllow::NOTHING,
                )
                .await;
                assert!(
                    matches!(
                        &outcome,
                        Err(PitrError::Encryption(msg))
                            if msg.contains("more than one encryption key")
                                && msg.contains(&format!("key '{id_a}'"))
                                && msg.contains(&format!("key '{id_b}'"))
                    ),
                    "{outcome:?}"
                );
                assert!(!workdir.path().join(name).exists());
            }
        }

        // Before the rotation, key A recovers from the old backup.
        let before_db = workdir.path().join("before-rotation.db");
        pitr_recover_server_core(
            &with_key("before-rotation.db", &key_a),
            &RecoveryTargetSpec::Time(before_rotation),
            false,
            None,
            RecoveryAllow::NOTHING,
        )
        .await
        .expect("Recovery to before the rotation with key A failed");
        assert_people(
            before_db,
            &[ROTATION_USER_KEY_A],
            &[PITR_USER_BEFORE, ROTATION_USER_WINDOW],
        )
        .await;
    }));
}
