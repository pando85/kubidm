//! Kubidm: the built-in groups that protect others, on a running server: they are restored from
//! the recycle bin at start and while it runs, and counted on `/metrics`.

use std::time::Duration;

use kubidmd_core::config::{Configuration, OnlineBackup};
use kubidmd_lib::prelude::*;
use kubidmd_lib::server::builtin_missing::ProtectionRestore;
use kubidmd_testkit::{setup_async_test, AsyncTestEnvironment};
use serde_json::json;
use tokio::time::Instant;

use super::backup_common::{config_with_db, run};
use super::replication_health_test::{
    admin_client, refresh_from, wait_readyz, Node, CONVERGE, POLL_INTERVAL,
};

const MISSING: &str = "kubidm_protecting_groups_missing";
const LAST_RESTORE: &str = "kubidm_protecting_groups_last_restore_timestamp_seconds";
/// A group that `idm_high_privilege` does not have by default.
const MEMBER: &str = "idm_people_self_name_write";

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

/// The number of groups that are missing after the check, and that it restored.
async fn check(env: &AsyncTestEnvironment, restore: ProtectionRestore) -> (usize, usize) {
    let check = env
        .core_handle
        .protecting_groups_check_at(restore, duration_from_epoch_now())
        .await
        .expect("Unable to check the groups");
    (check.missing, check.restored)
}

async fn metric(env: &AsyncTestEnvironment, name: &str) -> Option<String> {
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
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .map(str::to_string)
}

#[kubidmd_testkit::test(with_test_env = true)]
async fn test_protecting_group_is_restored_while_running(test_env: &AsyncTestEnvironment) {
    use ProtectionRestore::*;
    assert_eq!(test_env.core_handle.protecting_groups_restore(), Allowed);
    assert_eq!(check(test_env, Allowed).await, (0, 0));
    delete_group(test_env, false).await;

    // Such a server only reports it.
    for restore in [ReadOnlyReplica, NotReplicated] {
        assert_eq!(check(test_env, restore).await, (1, 0));
    }
    assert!(!is_live(test_env).await);

    // The fault injection only exists in debug builds.
    #[cfg(debug_assertions)]
    {
        let qs = test_env.core_handle.query_server();
        qs.inject_commit_failures(u32::MAX);
        assert_eq!(check(test_env, Allowed).await, (1, 0));
        qs.inject_commit_failures(0);
        assert!(!is_live(test_env).await);
    }

    assert_eq!(check(test_env, Allowed).await, (0, 1));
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
        assert_eq!(metric(&env, MISSING).await.as_deref(), Some("0"));
        assert_eq!(metric(&env, LAST_RESTORE).await.as_deref(), Some("0"));
        delete_group(&env, false).await;
        env.core_handle.shutdown().await;

        let mut env = setup_async_test(config()).await;
        assert!(is_live(&env).await);
        assert_eq!(metric(&env, MISSING).await.as_deref(), Some("0"));
        let last_restore = metric(&env, LAST_RESTORE).await;
        assert!(last_restore.is_some_and(|time| time != "0"));

        // A tombstone is not restored, and the server starts without the group.
        delete_group(&env, true).await;
        env.core_handle.shutdown().await;

        let mut env = setup_async_test(config()).await;
        assert!(!is_live(&env).await);
        assert_eq!(metric(&env, MISSING).await.as_deref(), Some("1"));
        env.core_handle.shutdown().await;
    });
}

/// Whether the group is live and has [MEMBER].
async fn has_member(env: &AsyncTestEnvironment) -> bool {
    admin_client(env)
        .await
        .idm_group_get_members("idm_high_privilege")
        .await
        .expect("Unable to read the group")
        .is_some_and(|members| members.iter().any(|name| name.starts_with(MEMBER)))
}

/// A server that was off still has the group in its recycle bin, while another one restored it
/// and got a new member since. The restore of the first one must not remove that member.
#[test]
fn test_protecting_group_restore_waits_for_replication() {
    run(async {
        use ProtectionRestore::*;
        let dir = tempfile::tempdir().expect("Failed to create a directory");
        let (a, b) = (Node::new(dir.path(), "a"), Node::new(dir.path(), "b"));
        let a_cert = a.bootstrap().await;
        let b_cert = b.bootstrap().await;
        let a_peers = json!({ b.origin(): { "type": "mutual-pull", "partner_cert": b_cert } });
        let b_peers = json!({ a.origin(): { "type": "mutual-pull", "partner_cert": a_cert } });

        let mut env_a = a.start(a_peers.clone()).await;
        let mut env_b = b.start(b_peers.clone()).await;
        refresh_from(&b.admin_socket, &a.origin()).await;
        for env in [&env_a, &env_b] {
            wait_readyz(&env.rsclient, "a and b to replicate", |status, body| {
                status == 200 && body["replication_state"] == "healthy"
            })
            .await;
        }
        assert!(!has_member(&env_a).await);

        // Without an answer from a, b doesn't restore the group, neither at start nor later.
        env_a.core_handle.shutdown().await;
        delete_group(&env_b, false).await;
        env_b.core_handle.shutdown().await;
        let mut env_b = b.start(b_peers).await;
        assert!(!is_live(&env_b).await);
        tokio::time::sleep(Duration::from_secs(3 * POLL_INTERVAL)).await;
        let restore = env_b.core_handle.protecting_groups_restore();
        assert_eq!(restore, NotReplicated);
        assert_eq!(check(&env_b, restore).await, (1, 0));

        // Meanwhile a restores it, and it gets a new member. It has no peers for now, so that b
        // doesn't get only a part of that.
        let mut env_a = a.start(json!({})).await;
        assert_eq!(env_a.core_handle.protecting_groups_restore(), Allowed);
        delete_group(&env_a, false).await;
        assert_eq!(check(&env_a, Allowed).await, (0, 1));
        let qs = env_a.core_handle.query_server();
        let mut txn = qs
            .write(duration_from_epoch_now())
            .await
            .expect("Unable to write");
        let member = Value::ReferN(UUID_IDM_PEOPLE_SELF_NAME_WRITE);
        txn.internal_modify_uuid(
            UUID_IDM_HIGH_PRIVILEGE,
            &ModifyList::new_append(Attribute::Member, member),
        )
        .expect("Unable to add the member");
        txn.commit().expect("Unable to commit");
        env_a.core_handle.shutdown().await;
        let mut env_a = a.start(a_peers).await;

        // Once b may restore the group, it has the one of a already.
        let deadline = Instant::now() + CONVERGE;
        while env_b.core_handle.protecting_groups_restore() != Allowed {
            assert!(Instant::now() < deadline, "b never replicated from a");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(has_member(&env_b).await);
        assert_eq!(check(&env_b, Allowed).await, (0, 0));

        // Nor does it get lost on a.
        let deadline = Instant::now() + CONVERGE;
        while env_a.core_handle.protecting_groups_restore() != Allowed {
            assert!(Instant::now() < deadline, "a never replicated from b");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(Duration::from_secs(3 * POLL_INTERVAL)).await;
        for env in [&env_a, &env_b] {
            assert!(has_member(env).await);
        }
        env_a.core_handle.shutdown().await;
        env_b.core_handle.shutdown().await;
    });
}
