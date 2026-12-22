//! End to end test for `kubidmd database verify` on a cold database.
//!
//! A server is started on a fresh database, populated, and shut down. The database is
//! then opened the way the `kubidmd database verify` command does, without booting a
//! server and without running the startup migrations, and must verify clean. The same
//! is checked for a database produced by restoring a backup of such a server.

use kubidm_proto::backup::{BackupCompression, BackupEncryptionConfig};
use kubidmd_core::{
    dbscan_get_id2entry_core, dbscan_list_id2entry_core, dbscan_list_index_analysis_core,
    dbscan_list_index_core, dbscan_list_indexes_core, dbscan_list_quarantined_core,
    domain_rename_core, reindex_server_core, restore_database, verify_database,
};
use kubidmd_testkit::{login_put_admin_idm_admins, AsyncTestEnvironment};

use super::backup_common::{backup_via_production_path, config_with_db, run, start_server};

const VERIFY_TEST_USER: &str = "verify_test_user";
const VERIFY_TEST_GROUP: &str = "verify_test_group";

/// Create a person and a group that holds it, so the database carries references between
/// user created entries as well as the system entries.
async fn populate(env: &AsyncTestEnvironment) {
    let rsclient = &env.rsclient;
    login_put_admin_idm_admins(rsclient).await;

    rsclient
        .idm_person_account_create(VERIFY_TEST_USER, VERIFY_TEST_USER)
        .await
        .expect("Failed to create test user");
    rsclient
        .idm_group_create(VERIFY_TEST_GROUP, None)
        .await
        .expect("Failed to create test group");
    rsclient
        .idm_group_add_members(VERIFY_TEST_GROUP, &[VERIFY_TEST_USER])
        .await
        .expect("Failed to add member to test group");
}

#[test]
fn test_database_verify_passes_on_cold_database() {
    run(async {
        let workdir = tempfile::tempdir().expect("Failed to create workdir");
        let db_path = workdir.path().join("verify.db");

        let mut env = start_server(&db_path).await;
        populate(&env).await;
        env.core_handle.shutdown().await;

        // The database is now cold: no server holds it. Verification must open it as the
        // `kubidmd database verify` command does and find it consistent.
        let config = config_with_db(&db_path);
        let errors = verify_database(&config)
            .await
            .expect("Database verification could not open the database");
        assert!(
            errors.is_empty(),
            "A healthy cold database must pass verification, got: {errors:?}"
        );
    });
}

#[test]
fn test_database_verify_passes_on_cold_restored_database() {
    run(async {
        let workdir = tempfile::tempdir().expect("Failed to create workdir");
        let mut env = start_server(&workdir.path().join("source.db")).await;
        populate(&env).await;
        let backup = backup_via_production_path(
            &env,
            &workdir.path().join("backups"),
            BackupCompression::NoCompression,
            &BackupEncryptionConfig::default(),
        )
        .await;
        env.core_handle.shutdown().await;

        // Restore through the production restore path (restore + reindex) into a new,
        // empty database. No server has ever booted from it.
        let restored_db = workdir.path().join("restored.db");
        let config = config_with_db(&restored_db);
        restore_database(&config, &backup)
            .await
            .expect("Restore failed");

        // The restored database must verify clean when opened cold, as the
        // `kubidmd database verify` command does after a restore.
        let errors = verify_database(&config)
            .await
            .expect("Database verification could not open the restored database");
        assert!(
            errors.is_empty(),
            "A restored database must pass cold verification, got: {errors:?}"
        );
    });
}

/// The offline commands tell a failure from a success, so that `kubidmd` can exit non-zero.
#[test]
fn test_offline_commands_report_failure() {
    run(async {
        let workdir = tempfile::tempdir().expect("Failed to create workdir");

        // A database that can not be opened: its directory does not exist.
        let config = config_with_db(&workdir.path().join("missing").join("offline.db"));
        assert!(!dbscan_list_indexes_core(&config));
        assert!(!dbscan_list_id2entry_core(&config));
        assert!(!dbscan_list_index_analysis_core(&config));
        assert!(!dbscan_list_index_core(&config, "idx_eq_name"));
        assert!(!dbscan_get_id2entry_core(&config, 1));
        assert!(!dbscan_list_quarantined_core(&config));
        assert!(!reindex_server_core(&config).await);
        assert!(!domain_rename_core(&config).await);

        let db_path = workdir.path().join("offline.db");
        let mut env = start_server(&db_path).await;
        env.core_handle.shutdown().await;
        let config = config_with_db(&db_path);
        assert!(dbscan_list_indexes_core(&config));
        assert!(dbscan_list_id2entry_core(&config));
        assert!(dbscan_list_index_analysis_core(&config));
        assert!(dbscan_get_id2entry_core(&config, 1));
        assert!(dbscan_list_quarantined_core(&config));
        // The database opens, but holds no such index and no such entry.
        assert!(!dbscan_list_index_core(&config, "idx_eq_no_such_index"));
        assert!(!dbscan_get_id2entry_core(&config, 999_999));
        assert!(reindex_server_core(&config).await);
        // The domain already has the configured name: nothing to do is a success.
        assert!(domain_rename_core(&config).await);
    });
}
