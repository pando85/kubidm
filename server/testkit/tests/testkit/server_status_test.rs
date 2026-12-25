//! Kubidm: the state of the server on `/v1/server_status`, and who may see it.

use kubidm_client::{ClientError, KubidmClient, StatusCode};
use kubidm_proto::v1::{
    AuditSinkKind, AuditSinkState, BackupDestinationKind, BackupState, ReplicationPartnerState,
    ServerReplicationState,
};
use kubidmd_core::config::{Configuration, OnlineBackup, ServerRole};
use kubidmd_testkit::{
    login_put_admin_idm_admins, setup_async_test, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER,
    IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD,
};
use std::path::PathBuf;

use super::{health_endpoints::pull_replication, web_navigation::answer};

const PAGE: &str = "/ui/admin/server";
const PATHS: [&str; 3] = ["backup", "audit", "replication"];

async fn login(rsclient: &KubidmClient, user: &str, password: &str) {
    let res = rsclient.auth_simple_password(user, password).await;
    assert!(res.is_ok(), "{user}: {res:?}");
}

/// The page "This server".
async fn page(rsclient: &KubidmClient) -> String {
    let (status, html) = answer(rsclient, PAGE).await;
    assert_eq!(status, StatusCode::OK);
    html
}

fn is_denied<T>(result: &Result<T, ClientError>) -> bool {
    matches!(result, Err(ClientError::Http(StatusCode::FORBIDDEN, _, _)))
}

async fn assert_denied(rsclient: &KubidmClient) {
    assert!(is_denied(&rsclient.server_status_backup().await));
    assert!(is_denied(&rsclient.server_status_audit().await));
    assert!(is_denied(&rsclient.server_status_replication().await));
}

#[kubidmd_testkit::test]
async fn test_server_status_is_for_domain_admins(rsclient: &KubidmClient) {
    // Nobody signed in.
    for path in PATHS {
        let response = rsclient
            .client()
            .get(rsclient.make_url(&format!("/v1/server_status/{path}")))
            .send()
            .await
            .expect("a response");
        assert_eq!(response.status(), 401, "{path}");
    }

    rsclient.auth_anonymous().await.expect("anonymous");
    assert_denied(rsclient).await;

    // Administers people, not the server.
    login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    assert_denied(rsclient).await;

    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    let backup = rsclient.server_status_backup().await.expect("backup");
    assert!(!backup.scheduled);
    let replication = rsclient
        .server_status_replication()
        .await
        .expect("replication");
    assert_eq!(replication.state, ServerReplicationState::NotConfigured);
    assert_eq!(backup.source.server_uuid, replication.source.server_uuid);

    // The sign-ins above were written to the log. Whether it is kept is not known.
    let audit = rsclient.server_status_audit().await.expect("audit");
    assert_eq!(audit.sinks.len(), 1);
    assert_eq!(audit.sinks[0].kind, AuditSinkKind::Log);
    assert_eq!(audit.sinks[0].state, AuditSinkState::HandedOver);
    assert!(audit.sinks[0].delivered > 0);
    assert_eq!(audit.queue_dropped, 0);
}

#[kubidmd_testkit::test]
async fn test_server_status_with_a_read_only_token(rsclient: &KubidmClient) {
    login_put_admin_idm_admins(rsclient).await;
    rsclient
        .idm_service_account_create("status_reader", "Status reader", "admin")
        .await
        .expect("a service account");
    let token = rsclient
        .idm_service_account_generate_api_token("status_reader", "status", None, false, false)
        .await
        .expect("a token");
    let reader = rsclient.new_session().expect("a client");
    reader.set_token(token).await;
    assert_denied(&reader).await;

    rsclient
        .idm_group_add_members("domain_admins", &["status_reader"])
        .await
        .expect("a member");
    assert!(reader.server_status_backup().await.is_ok());

    rsclient
        .idm_group_remove_members("domain_admins", &["status_reader"])
        .await
        .expect("no member");
    assert_denied(&reader).await;
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica, repl_config = serde_json::from_value(pull_replication()).ok())]
async fn test_server_status_of_a_replica(rsclient: &KubidmClient) {
    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    let status = rsclient
        .server_status_replication()
        .await
        .expect("replication");
    assert_eq!(status.state, ServerReplicationState::CatchingUp);
    let partners = status.partners.as_deref().expect("partners");
    assert_eq!(partners.len(), 1);
    assert_eq!(partners[0].number, 1);
    assert_eq!(partners[0].last_in_sync, None);
    assert_eq!(partners[0].state, ReplicationPartnerState::Waiting);

    let html = page(rsclient).await;
    assert!(html.contains("waits for its first copy") && html.contains("Partner 1"));
    assert!(!html.contains("supplier.example.com"));
    assert!(!html.contains("repl://"));
}

/// Two rights: to operate the server, and to read the targets.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_server_page_and_its_scim_targets(rsclient: &KubidmClient) {
    const TOKEN: &str = "status-page-token";
    const URL: &str = "https://wiki.example.com/scim/v2";
    login_put_admin_idm_admins(rsclient).await;
    rsclient
        .idm_scim_target_create("status_wiki", &URL.parse().expect("a URL"), None)
        .await
        .expect("a target");
    rsclient
        .idm_scim_target_set_bearer_token("status_wiki", TOKEN)
        .await
        .expect("a secret");
    rsclient
        .idm_scim_target_set_attr("status_wiki", "scim_target_enabled", &["true"])
        .await
        .expect("switched on");
    let html = page(rsclient).await;
    assert!(html.contains("status_wiki") && html.contains("No run is known"));
    assert!(!html.contains(TOKEN) && !html.contains(URL));

    rsclient
        .idm_person_account_create("status_operator", "Status operator")
        .await
        .expect("a person");
    rsclient
        .idm_person_account_primary_credential_set_password(
            "status_operator",
            NOT_ADMIN_TEST_PASSWORD,
        )
        .await
        .expect("a password");
    let operator = rsclient.new_session().expect("a client");
    login(&operator, "status_operator", NOT_ADMIN_TEST_PASSWORD).await;
    let (status, html) = answer(&operator, PAGE).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!html.contains("status_wiki"));

    rsclient
        .idm_group_add_members("domain_admins", &["status_operator"])
        .await
        .expect("a member");
    let html = page(&operator).await;
    assert!(html.contains("None that you can see") && !html.contains("status_wiki"));
    assert!(html.contains("This server makes no backups on its own"));
}

#[tokio::test]
async fn test_server_status_of_scheduled_backups_names_no_path() {
    let workdir = tempfile::tempdir().expect("a directory");
    let path: PathBuf = workdir.path().join("backups");
    std::fs::create_dir(&path).expect("a directory");
    let mut env = setup_async_test(Configuration {
        online_backup: Some(OnlineBackup {
            path: Some(path),
            ..OnlineBackup::default()
        }),
        role: ServerRole::WriteReplica,
        ..Configuration::new_for_test()
    })
    .await;
    let rsclient = &env.rsclient;
    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;

    let before = rsclient.server_status_backup().await.expect("backup");
    assert!(before.scheduled);
    assert!(before.next_run > Some(before.source.as_of));
    assert_eq!(before.destinations.len(), 1);
    assert_eq!(before.destinations[0].kind, BackupDestinationKind::Local);
    assert_eq!(before.destinations[0].state, BackupState::NoneKnown);

    env.core_handle
        .trigger_configured_online_backup()
        .await
        .expect("a backup");
    let after = rsclient.server_status_backup().await.expect("backup");
    assert_eq!(after.destinations[0].state, BackupState::Ok);
    assert!(after.destinations[0].last_success.is_some());

    let text = serde_json::to_string(&after).expect("JSON");
    let dir = workdir.path().to_str().expect("a path");
    assert!(!text.contains(dir), "{text}");
    let html = page(rsclient).await;
    assert!(html.contains("The last backup worked") && !html.contains(dir));
    env.core_handle.shutdown().await;
}
