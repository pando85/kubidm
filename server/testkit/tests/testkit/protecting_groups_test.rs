//! Kubidm: the built-in groups that protect others, on a running server: they are restored from
//! the recycle bin at start and while it runs, and counted on `/metrics`.

use std::time::Duration;

use kubidmd_core::config::{Configuration, OnlineBackup};
use kubidmd_lib::constants::{RECYCLEBIN_MAX_AGE, UUID_IDM_HIGH_PRIVILEGE};
use kubidmd_lib::prelude::duration_from_epoch_now;
use kubidmd_testkit::{setup_async_test, AsyncTestEnvironment};

use super::backup_common::{config_with_db, run};

const MISSING: &str = "kubidm_protecting_groups_missing";

/// Delete `idm_high_privilege`, and make it a tombstone if asked to.
async fn delete_group(env: &AsyncTestEnvironment, tombstone: bool) {
    let qs = env.core_handle.query_server();
    let ct = duration_from_epoch_now();
    let mut txn = qs.write(ct).await.expect("Unable to write");
    txn.internal_delete_uuid(UUID_IDM_HIGH_PRIVILEGE)
        .expect("Unable to delete the group");
    txn.commit().expect("Unable to commit");
    if tombstone {
        let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
        let mut txn = qs.write(ct).await.expect("Unable to write");
        txn.purge_recycled().expect("Unable to purge");
        txn.commit().expect("Unable to commit");
    }
}

async fn is_live(env: &AsyncTestEnvironment) -> bool {
    env.core_handle
        .query_server()
        .read()
        .await
        .expect("Unable to read")
        .kubidm_missing_protections()
        .expect("Unable to search")
        .is_empty()
}

async fn check(env: &AsyncTestEnvironment, can_restore: bool) -> usize {
    env.core_handle
        .protecting_groups_check_at(can_restore, duration_from_epoch_now())
        .await
        .expect("Unable to check the groups")
}

async fn missing_metric(env: &AsyncTestEnvironment) -> Option<String> {
    let text = env
        .rsclient
        .client()
        .get(env.rsclient.make_url("/metrics"))
        .send()
        .await
        .expect("Failed to request /metrics")
        .text()
        .await
        .expect("Failed to read /metrics");
    text.lines()
        .find_map(|line| line.strip_prefix(MISSING)?.strip_prefix(' '))
        .map(str::to_string)
}

#[kubidmd_testkit::test(with_test_env = true)]
async fn test_protecting_group_is_restored_while_running(test_env: &AsyncTestEnvironment) {
    assert_eq!(check(test_env, true).await, 0);
    delete_group(test_env, false).await;

    // A read-only replica only reports it.
    assert_eq!(check(test_env, false).await, 1);
    assert!(!is_live(test_env).await);

    // The fault injection only exists in debug builds.
    #[cfg(debug_assertions)]
    {
        let qs = test_env.core_handle.query_server();
        qs.inject_commit_failures(u32::MAX);
        assert_eq!(check(test_env, true).await, 1);
        qs.inject_commit_failures(0);
        assert!(!is_live(test_env).await);
    }

    assert_eq!(check(test_env, true).await, 0);
    assert!(is_live(test_env).await);
}

/// The first check is done before the server answers.
#[test]
fn test_protecting_group_is_restored_at_start() {
    run(async {
        let workdir = tempfile::tempdir().expect("Failed to create a directory");
        let config = || Configuration {
            online_backup: Some(OnlineBackup {
                metrics_endpoint: true,
                enabled: false,
                ..OnlineBackup::default()
            }),
            ..config_with_db(&workdir.path().join("kubidm.db"))
        };

        let mut env = setup_async_test(config()).await;
        assert_eq!(missing_metric(&env).await.as_deref(), Some("0"));
        delete_group(&env, false).await;
        env.core_handle.shutdown().await;

        let mut env = setup_async_test(config()).await;
        assert!(is_live(&env).await);
        assert_eq!(missing_metric(&env).await.as_deref(), Some("0"));

        // A tombstone is not restored, and the server starts without the group.
        delete_group(&env, true).await;
        env.core_handle.shutdown().await;

        let mut env = setup_async_test(config()).await;
        assert!(!is_live(&env).await);
        assert_eq!(missing_metric(&env).await.as_deref(), Some("1"));
        env.core_handle.shutdown().await;
    });
}
