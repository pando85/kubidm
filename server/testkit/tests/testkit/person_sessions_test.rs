//! Kubidm: who may see and end the sessions of a person, over HTTP with ordinary accounts.

use std::collections::BTreeMap;
use std::time::Duration;

use kubidm_client::{ClientError, KubidmClient, StatusCode};
use kubidm_proto::attribute::Attribute;
use kubidm_proto::constants::{ATTR_NAME, ATTR_USER_AUTH_TOKEN_SESSION};
use kubidm_proto::internal::{Filter, Modify, ModifyList};
use kubidm_proto::scim_v1::client::ScimEntryPutGeneric;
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
const NESTED_GROUP: &str = "session_nested_group";
const ROBOT: &str = "session_robot";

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
    make_high_privilege(rsclient, PRIVILEGED).await;
    idm_admin
}

async fn make_high_privilege(rsclient: &KubidmClient, id: &str) {
    login(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .idm_group_add_members("idm_high_privilege", &[id])
        .await
        .expect("Failed to make it high privilege");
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

async fn raw_modify(actor: &KubidmClient, id: &str, change: Modify) -> Result<(), ClientError> {
    actor
        .modify(
            Filter::Eq(ATTR_NAME.to_string(), id.to_string()),
            ModifyList::new_list(vec![change]),
        )
        .await
}

/// Set the sessions with a SCIM PUT, or remove them all without a value.
async fn scim_put(
    actor: &KubidmClient,
    id: Uuid,
    sessions: Option<serde_json::Value>,
) -> Result<(), ClientError> {
    actor
        .scim_v1_entry_update(ScimEntryPutGeneric {
            id,
            attrs: BTreeMap::from([(Attribute::UserAuthTokenSession, sessions)]),
            ..Default::default()
        })
        .await
        .map(|_| ())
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

/// Neither see nor end the sessions of `id`. `end_all_status` is the answer to ending them all:
/// 403, or 404 if the actor may not even read the name of the person.
async fn check_can_not_end(
    rsclient: &KubidmClient,
    actor: &KubidmClient,
    id: &str,
    end_all_status: StatusCode,
) {
    let person = login_person(rsclient, id).await;
    let session_id = own_session(&person, id).await;
    check_protected(actor, id, session_id, end_all_status).await;
    assert!(is_valid(&person).await);
    person.logout().await.expect("Failed to logout");
}

async fn check_protected(
    actor: &KubidmClient,
    id: &str,
    session_id: Uuid,
    end_all_status: StatusCode,
) {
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
    assert_status(end_all(actor, id).await, end_all_status);
}

#[kubidmd_testkit::test]
async fn test_person_sessions_ended_by_administrators(rsclient: &KubidmClient) {
    let idm_admin = setup(rsclient).await;
    check_can_end(rsclient, &idm_admin).await;
    check_can_not_end(rsclient, &idm_admin, PRIVILEGED, StatusCode::FORBIDDEN).await;

    // Those who may reset the credentials of the person.
    for (name, end_all_status) in [
        (PEOPLE_ADMIN, StatusCode::FORBIDDEN),
        (SERVICE_DESK, StatusCode::FORBIDDEN),
        (ON_BOARDING, StatusCode::NOT_FOUND),
    ] {
        let actor = login_person(rsclient, name).await;
        reauth(&actor).await;
        check_can_end(rsclient, &actor).await;
        check_can_not_end(rsclient, &actor, PRIVILEGED, end_all_status).await;
    }
}

#[kubidmd_testkit::test]
async fn test_person_sessions_not_ended_by_others(rsclient: &KubidmClient) {
    setup(rsclient).await;
    let actor = login_person(rsclient, ORDINARY).await;
    reauth(&actor).await;
    check_can_not_end(rsclient, &actor, TARGET, StatusCode::NOT_FOUND).await;

    // A UUID that does not exist gets the same answer as one that does.
    assert_status(
        actor
            .idm_account_list_user_auth_token(&Uuid::new_v4().to_string())
            .await,
        StatusCode::FORBIDDEN,
    );
}

/// High privilege through a group in `idm_high_privilege`, and from after the login.
#[kubidmd_testkit::test]
async fn test_person_sessions_high_privilege_nested_and_later(rsclient: &KubidmClient) {
    let idm_admin = setup(rsclient).await;
    let actor = login_person(rsclient, SERVICE_DESK).await;
    reauth(&actor).await;

    let target = login_person(rsclient, TARGET).await;
    let session_id = own_session(&target, TARGET).await;
    let sessions = actor
        .idm_account_list_user_auth_token(TARGET)
        .await
        .expect("Failed to list the sessions of the person");
    assert!(sessions.iter().any(|s| s.session_id == session_id));

    idm_admin
        .idm_group_create(NESTED_GROUP, None)
        .await
        .expect("Failed to create group");
    idm_admin
        .idm_group_add_members(NESTED_GROUP, &[TARGET])
        .await
        .expect("Failed to add to group");
    make_high_privilege(rsclient, NESTED_GROUP).await;

    // The session from before is protected, and a new one.
    check_protected(&actor, TARGET, session_id, StatusCode::FORBIDDEN).await;
    assert!(is_valid(&target).await);
    target.logout().await.expect("Failed to logout");
    check_can_not_end(rsclient, &actor, TARGET, StatusCode::FORBIDDEN).await;
}

/// The other ways to change an entry end sessions too. None of them adds or changes one.
#[kubidmd_testkit::test]
async fn test_person_sessions_raw_modify_and_scim(rsclient: &KubidmClient) {
    setup(rsclient).await;
    let actor = login_person(rsclient, SERVICE_DESK).await;
    reauth(&actor).await;
    let attr = ATTR_USER_AUTH_TOKEN_SESSION;

    let target = login_person(rsclient, TARGET).await;
    let session_id = own_session(&target, TARGET).await;
    let target_uuid = actor
        .idm_account_list_user_auth_token(TARGET)
        .await
        .expect("Failed to list the sessions of the person")[0]
        .account_id;
    for value in [session_id.to_string(), Uuid::new_v4().to_string()] {
        let present = Modify::Present(attr.to_string(), value.clone());
        for result in [
            raw_modify(&actor, TARGET, present).await,
            actor
                .idm_person_account_add_attr(TARGET, attr, &[&value])
                .await,
            actor
                .idm_person_account_set_attr(TARGET, attr, &[&value])
                .await,
            scim_put(&actor, target_uuid, Some(serde_json::json!([value]))).await,
        ] {
            assert_status(result, StatusCode::BAD_REQUEST);
        }
    }
    assert_eq!(own_session(&target, TARGET).await, session_id);

    let removed = Modify::Removed(attr.to_string(), session_id.to_string());
    raw_modify(&actor, TARGET, removed)
        .await
        .expect("Failed to end the session with a raw modify");
    assert!(!is_valid(&target).await);

    let target = login_person(rsclient, TARGET).await;
    own_session(&target, TARGET).await;
    raw_modify(&actor, TARGET, Modify::Purged(attr.to_string()))
        .await
        .expect("Failed to end all sessions with a raw modify");
    assert!(!is_valid(&target).await);

    let target = login_person(rsclient, TARGET).await;
    own_session(&target, TARGET).await;
    scim_put(&actor, target_uuid, None)
        .await
        .expect("Failed to end all sessions with SCIM");
    assert!(!is_valid(&target).await);

    // Not with high privilege.
    let privileged = login_person(rsclient, PRIVILEGED).await;
    let session_id = own_session(&privileged, PRIVILEGED).await;
    let privileged_uuid = privileged
        .idm_account_list_user_auth_token(PRIVILEGED)
        .await
        .expect("Failed to list own sessions")[0]
        .account_id;
    for result in [
        raw_modify(
            &actor,
            PRIVILEGED,
            Modify::Removed(attr.to_string(), session_id.to_string()),
        )
        .await,
        raw_modify(&actor, PRIVILEGED, Modify::Purged(attr.to_string())).await,
        scim_put(&actor, privileged_uuid, None).await,
    ] {
        assert_status(result, StatusCode::FORBIDDEN);
    }
    assert!(is_valid(&privileged).await);
}

/// A service account in the service desk needs a read-write API token.
#[kubidmd_testkit::test]
async fn test_person_sessions_ended_with_api_token(rsclient: &KubidmClient) {
    let idm_admin = setup(rsclient).await;
    idm_admin
        .idm_service_account_create(ROBOT, ROBOT, IDM_ADMIN_TEST_USER)
        .await
        .expect("Failed to create service account");
    idm_admin
        .idm_group_add_members("idm_service_desk", &[ROBOT])
        .await
        .expect("Failed to add to group");

    let target = login_person(rsclient, TARGET).await;
    let session_id = own_session(&target, TARGET).await;
    for read_write in [false, true] {
        let token = idm_admin
            .idm_service_account_generate_api_token(ROBOT, "test", None, read_write, false)
            .await
            .expect("Failed to create the token");
        let robot = rsclient.new_session().expect("Failed to build a client");
        robot.set_token(token).await;

        let sessions = robot
            .idm_account_list_user_auth_token(TARGET)
            .await
            .expect("Failed to list the sessions of the person");
        assert!(sessions.iter().any(|s| s.session_id == session_id));
        let result = robot
            .idm_account_destroy_user_auth_token(TARGET, session_id)
            .await;
        if read_write {
            result.expect("Failed to end the session of the person");
        } else {
            assert_status(result, StatusCode::FORBIDDEN);
        }
        assert_eq!(is_valid(&target).await, !read_write);
    }
}

/// Whoever manages a service account re-authenticates to end its sessions.
#[kubidmd_testkit::test]
async fn test_service_account_sessions_ended_by_manager(rsclient: &KubidmClient) {
    let idm_admin = setup(rsclient).await;
    idm_admin
        .idm_service_account_create(ROBOT, ROBOT, ORDINARY)
        .await
        .expect("Failed to create service account");
    let manager = login_person(rsclient, ORDINARY).await;
    reauth(&manager).await;
    let password = manager
        .idm_service_account_generate_password(ROBOT)
        .await
        .expect("Failed to generate a password");
    let robot = login(rsclient, ROBOT, &password).await;
    let session_id = own_session(&robot, ROBOT).await;

    let read_only = login_person(rsclient, ORDINARY).await;
    let sessions = read_only
        .idm_account_list_user_auth_token(ROBOT)
        .await
        .expect("Failed to list the sessions of the service account");
    assert!(sessions.iter().any(|s| s.session_id == session_id));
    assert_status(
        read_only
            .idm_account_destroy_user_auth_token(ROBOT, session_id)
            .await,
        StatusCode::FORBIDDEN,
    );
    assert!(is_valid(&robot).await);

    manager
        .idm_account_destroy_user_auth_token(ROBOT, session_id)
        .await
        .expect("Failed to end the session of the service account");
    assert!(!is_valid(&robot).await);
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
