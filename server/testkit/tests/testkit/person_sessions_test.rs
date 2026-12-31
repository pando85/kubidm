//! Kubidm: who may see and end the sessions of a person, over HTTP with ordinary accounts.

use std::time::Duration;

use kubidm_client::{ClientError, KubidmClient, StatusCode};
use kubidm_proto::constants::ATTR_USER_AUTH_TOKEN_SESSION;
use kubidm_proto::v1::UatStatusState;
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD,
};
use uuid::Uuid;

const TARGET: &str = "session_target";
const PRIVILEGED: &str = "session_privileged";
const PEOPLE_ADMIN: &str = "session_people_admin";
const SERVICE_DESK: &str = "session_service_desk";
const ON_BOARDING: &str = "session_on_boarding";
const ORDINARY: &str = "session_ordinary";

/// Log in with a session of its own. That of a person is read-only until [reauth].
async fn login(rsclient: &KubidmClient, id: &str, password: &str) -> KubidmClient {
    let client = rsclient.new_session().expect("Failed to build a client");
    client
        .auth_simple_password(id, password)
        .await
        .expect("Failed to login");
    client
}

async fn login_person(rsclient: &KubidmClient, id: &str) -> KubidmClient {
    login(rsclient, id, NOT_ADMIN_TEST_PASSWORD).await
}

async fn reauth(client: &KubidmClient) {
    client
        .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to reauth");
}

/// People in each of the groups. Returns a client logged in as `idm_admin`.
async fn setup(rsclient: &KubidmClient) -> KubidmClient {
    let idm_admin = login(rsclient, IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD).await;
    for (name, group) in [
        (TARGET, None),
        (PRIVILEGED, None),
        (PEOPLE_ADMIN, Some("idm_people_admins")),
        (SERVICE_DESK, Some("idm_service_desk")),
        (ON_BOARDING, Some("idm_people_on_boarding")),
        (ORDINARY, None),
    ] {
        idm_admin
            .idm_person_account_create(name, name)
            .await
            .expect("Failed to create person");
        idm_admin
            .idm_person_account_primary_credential_set_password(name, NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to set password");
        if let Some(group) = group {
            idm_admin
                .idm_group_add_members(group, &[name])
                .await
                .expect("Failed to add to group");
        }
    }
    let admin = login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
    admin
        .idm_group_add_members("idm_high_privilege", &[PRIVILEGED])
        .await
        .expect("Failed to make the person high privilege");
    idm_admin
}

/// The sessions of `id` that are not revoked, as the person sees them, once there are `count`.
/// The server records a session just after the login.
async fn own_sessions(client: &KubidmClient, id: &str, count: usize) -> Vec<Uuid> {
    let mut sessions = Vec::new();
    for _ in 0..100 {
        sessions = client
            .idm_account_list_user_auth_token(id)
            .await
            .expect("Failed to list own sessions")
            .into_iter()
            .filter(|session| !matches!(session.state, UatStatusState::Revoked))
            .map(|session| session.session_id)
            .collect();
        if sessions.len() == count {
            return sessions;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("Expected {count} sessions of {id}, got {sessions:?}");
}

async fn own_session(client: &KubidmClient, id: &str) -> Uuid {
    own_sessions(client, id, 1).await[0]
}

async fn is_valid(client: &KubidmClient) -> bool {
    match client.auth_valid().await {
        Ok(()) => true,
        Err(ClientError::Http(StatusCode::UNAUTHORIZED, _, _)) => false,
        Err(err) => panic!("Unexpected error: {err:?}"),
    }
}

fn assert_status<T: std::fmt::Debug>(result: Result<T, ClientError>, expected: StatusCode) {
    match result {
        Err(ClientError::Http(status, _, _)) if status == expected => {}
        other => panic!("Expected {expected}, got {other:?}"),
    }
}

async fn end_all(actor: &KubidmClient, id: &str) -> Result<(), ClientError> {
    actor
        .idm_person_account_purge_attr(id, ATTR_USER_AUTH_TOKEN_SESSION)
        .await
}

/// See and end one session of [TARGET], then all of them. They end at once.
async fn check_can_end(rsclient: &KubidmClient, actor: &KubidmClient) {
    let ended = login_person(rsclient, TARGET).await;
    let session_id = own_session(&ended, TARGET).await;
    let kept = login_person(rsclient, TARGET).await;
    own_sessions(&kept, TARGET, 2).await;

    let sessions = actor
        .idm_account_list_user_auth_token(TARGET)
        .await
        .expect("Failed to list the sessions of the person");
    assert!(sessions.iter().any(|s| s.session_id == session_id));

    actor
        .idm_account_destroy_user_auth_token(TARGET, session_id)
        .await
        .expect("Failed to end the session of the person");
    assert!(!is_valid(&ended).await);
    assert!(is_valid(&kept).await);

    let sessions = actor
        .idm_account_list_user_auth_token(TARGET)
        .await
        .expect("Failed to list the sessions of the person");
    assert!(sessions
        .iter()
        .any(|s| s.session_id == session_id && matches!(s.state, UatStatusState::Revoked)));

    let other = login_person(rsclient, TARGET).await;
    own_sessions(&other, TARGET, 2).await;
    end_all(actor, TARGET)
        .await
        .expect("Failed to end all sessions of the person");
    assert!(!is_valid(&kept).await);
    assert!(!is_valid(&other).await);
}

/// Neither see nor end the sessions of `id`.
async fn check_can_not_end(rsclient: &KubidmClient, actor: &KubidmClient, id: &str) {
    let person = login_person(rsclient, id).await;
    let session_id = own_session(&person, id).await;

    // An empty list would say that there is no session.
    assert_status(
        actor.idm_account_list_user_auth_token(id).await,
        StatusCode::FORBIDDEN,
    );
    assert_status(
        actor
            .idm_account_destroy_user_auth_token(id, session_id)
            .await,
        StatusCode::NOT_FOUND,
    );
    assert!(end_all(actor, id).await.is_err());
    assert!(is_valid(&person).await);
    person.logout().await.expect("Failed to logout");
}

#[kubidmd_testkit::test]
async fn test_person_sessions_ended_by_administrators(rsclient: &KubidmClient) {
    let idm_admin = setup(rsclient).await;
    check_can_end(rsclient, &idm_admin).await;
    check_can_not_end(rsclient, &idm_admin, PRIVILEGED).await;

    // Those who may reset the credentials of the person.
    for name in [PEOPLE_ADMIN, SERVICE_DESK, ON_BOARDING] {
        let actor = login_person(rsclient, name).await;
        reauth(&actor).await;
        check_can_end(rsclient, &actor).await;
        check_can_not_end(rsclient, &actor, PRIVILEGED).await;
    }
}

#[kubidmd_testkit::test]
async fn test_person_sessions_not_ended_by_others(rsclient: &KubidmClient) {
    setup(rsclient).await;
    let actor = login_person(rsclient, ORDINARY).await;
    reauth(&actor).await;
    check_can_not_end(rsclient, &actor, TARGET).await;
}

/// Without a re-authentication, administrators see the sessions of others and don't end them.
/// Everyone can still end their own.
#[kubidmd_testkit::test]
async fn test_person_sessions_need_reauth_for_others_only(rsclient: &KubidmClient) {
    setup(rsclient).await;
    let target = login_person(rsclient, TARGET).await;
    let session_id = own_session(&target, TARGET).await;

    let actor = login_person(rsclient, SERVICE_DESK).await;
    let sessions = actor
        .idm_account_list_user_auth_token(TARGET)
        .await
        .expect("Failed to list the sessions of the person");
    assert!(sessions.iter().any(|s| s.session_id == session_id));
    assert_status(
        actor
            .idm_account_destroy_user_auth_token(TARGET, session_id)
            .await,
        StatusCode::FORBIDDEN,
    );
    assert_status(end_all(&actor, TARGET).await, StatusCode::FORBIDDEN);
    assert!(is_valid(&target).await);

    target
        .idm_account_destroy_user_auth_token(TARGET, session_id)
        .await
        .expect("Failed to end the own session");
    assert!(!is_valid(&target).await);

    // Also with high privilege.
    let privileged = login_person(rsclient, PRIVILEGED).await;
    let session_id = own_session(&privileged, PRIVILEGED).await;
    privileged
        .idm_account_destroy_user_auth_token(PRIVILEGED, session_id)
        .await
        .expect("Failed to end the own session");
    assert!(!is_valid(&privileged).await);
}
