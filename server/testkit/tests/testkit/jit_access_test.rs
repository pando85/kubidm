//! Kubidm: end to end test of just-in-time privileged access over HTTP: the group is opened,
//! requested, approved, used, revoked, and ends by itself.
#![deny(warnings)]
use std::time::Duration;

use kubidm_client::{ClientError, KubidmClient};
use kubidm_proto::internal::OperationError;
use kubidm_proto::v1::{
    ApprovalOperationType, ApprovalPattern, ApprovalPolicyCreateRequest, JitAccessRequestCreate,
    JitAccessStatus,
};
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD,
};
use reqwest::StatusCode;
use uuid::Uuid;

const REQUESTER: &str = "jit_requester";
const APPROVER: &str = "jit_approver";
const MANAGER: &str = "jit_manager";
const GROUP: &str = "jit_group";

async fn person_session(rsclient: &KubidmClient, id: &str) -> KubidmClient {
    let session = rsclient.new_session().expect("Failed to create a session");
    session
        .auth_simple_password(id, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login");
    session
        .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to reauth");
    session
}

async fn is_memberof(rsclient: &KubidmClient) -> bool {
    rsclient
        .idm_person_account_get(REQUESTER)
        .await
        .expect("Failed to get the person")
        .expect("No such person")
        .attrs
        .get("memberof")
        .is_some_and(|groups| groups.iter().any(|group| group.starts_with(GROUP)))
}

fn is_status(err: &ClientError, status: StatusCode) -> bool {
    matches!(err, ClientError::Http(code, _, _) if *code == status)
}

fn ask(duration_seconds: u32) -> JitAccessRequestCreate {
    JitAccessRequestCreate {
        group: GROUP.to_string(),
        duration_seconds,
        justification: "incident 42".to_string(),
    }
}

#[kubidmd_testkit::test]
async fn test_jit_access_lifecycle(rsclient: &KubidmClient) {
    let admin = rsclient.new_session().expect("Failed to create a session");
    admin
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as admin");
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as idm_admin");
    for name in [REQUESTER, APPROVER, MANAGER] {
        rsclient
            .idm_person_account_create(name, name)
            .await
            .expect("Failed to create person");
        rsclient
            .idm_person_account_primary_credential_set_password(name, NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to set person password");
    }
    let approver_uuid = person_uuid(rsclient, APPROVER).await;
    rsclient
        .idm_group_create(GROUP, Some(MANAGER))
        .await
        .expect("Failed to create the group");
    admin
        .idm_group_add_members("idm_high_privilege", &[APPROVER, GROUP])
        .await
        .expect("Failed to make them high privilege");
    rsclient
        .approval_policy_create(&ApprovalPolicyCreateRequest {
            name: "jit_policy".to_string(),
            description: None,
            operation_types: vec![ApprovalOperationType::GroupMembershipJustInTime],
            approvers: vec![approver_uuid],
            backup_approvers: vec![],
            pattern: ApprovalPattern::AnyOne,
            timeout_seconds: 3600,
            escalation_timeout_seconds: None,
            target_groups: vec![],
        })
        .await
        .expect("Failed to create the policy");

    let requester = person_session(rsclient, REQUESTER).await;
    let approver = person_session(rsclient, APPROVER).await;
    let manager = person_session(rsclient, MANAGER).await;

    // Closed until its manager sets a maximum.
    let err = requester
        .jit_access_request(&ask(600))
        .await
        .expect_err("The group is not open to requests");
    assert!(is_status(&err, StatusCode::NOT_FOUND), "{err:?}");
    manager
        .idm_group_time_bounded_enable(GROUP, Some(900))
        .await
        .expect("The entry manager sets the maximum");

    let access = requester
        .jit_access_request(&ask(3600))
        .await
        .expect("Failed to request");
    assert_eq!(access.status, JitAccessStatus::Pending);
    assert_eq!(access.duration_seconds, 900);
    let request = access.uuid.to_string();

    // The approver sees it, the group manager does not, and the requester can not decide.
    let listed = approver.jit_access_list().await.expect("Failed to list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].justification, "incident 42");
    assert!(manager
        .jit_access_list()
        .await
        .expect("Failed to list")
        .is_empty());
    let err = manager
        .jit_access_get(access.uuid)
        .await
        .expect_err("Not a party to this request");
    assert!(is_status(&err, StatusCode::FORBIDDEN), "{err:?}");
    let err = requester
        .approval_request_approve(&request, None)
        .await
        .expect_err("No self approval");
    assert!(is_status(&err, StatusCode::FORBIDDEN), "{err:?}");
    assert!(!is_memberof(rsclient).await);

    approver
        .approval_request_approve(&request, None)
        .await
        .expect("Failed to approve");
    assert!(is_memberof(rsclient).await);
    let access = requester
        .jit_access_get(access.uuid)
        .await
        .expect("Failed to get");
    assert_eq!(access.status, JitAccessStatus::Active);
    assert!(access.valid_until.is_some());

    // The group manager can end it, as they can remove any member.
    manager
        .jit_access_revoke(access.uuid)
        .await
        .expect("Failed to revoke");
    assert!(!is_memberof(rsclient).await);
    let err = manager
        .jit_access_revoke(access.uuid)
        .await
        .expect_err("Already revoked");
    assert!(
        matches!(
            err,
            ClientError::Http(
                StatusCode::CONFLICT,
                Some(OperationError::AP0003ApprovalNotUsable),
                _
            )
        ),
        "{err:?}"
    );

    // A short one ends by itself, through the server's own refresh.
    let access = requester
        .jit_access_request(&ask(3))
        .await
        .expect("Failed to request again");
    approver
        .approval_request_approve(&access.uuid.to_string(), None)
        .await
        .expect("Failed to approve");
    let mut ended = false;
    for _ in 0..60 {
        if !is_memberof(rsclient).await {
            ended = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(ended, "the membership did not end");
    let access = requester
        .jit_access_get(access.uuid)
        .await
        .expect("Failed to get");
    assert_eq!(access.status, JitAccessStatus::Ended);
}

async fn person_uuid(rsclient: &KubidmClient, id: &str) -> Uuid {
    rsclient
        .idm_person_account_get(id)
        .await
        .expect("Failed to get the person")
        .and_then(|entry| entry.attrs.get("uuid").and_then(|v| v.first().cloned()))
        .and_then(|uuid| Uuid::parse_str(&uuid).ok())
        .expect("No person uuid")
}

async fn group_uuid(rsclient: &KubidmClient, id: &str) -> Uuid {
    rsclient
        .idm_group_get(id)
        .await
        .expect("Failed to get the group")
        .and_then(|entry| entry.attrs.get("uuid").and_then(|v| v.first().cloned()))
        .and_then(|uuid| Uuid::parse_str(&uuid).ok())
        .expect("No group uuid")
}

/// The steps of "Set It Up" and "Use It" in `book/src/access_control/just_in_time_access.md`,
/// in their order, by the accounts it names and with its values. Keep them in step.
#[kubidmd_testkit::test]
async fn test_jit_access_guide(rsclient: &KubidmClient) {
    let admin = rsclient.new_session().expect("Failed to create a session");
    admin
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as admin");
    let idm_admin = rsclient;
    idm_admin
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as idm_admin");
    for name in ["alice", "bob", "carol"] {
        idm_admin
            .idm_person_account_create(name, name)
            .await
            .expect("Failed to create person");
        idm_admin
            .idm_person_account_primary_credential_set_password(name, NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to set person password");
    }

    // 1. The groups.
    for name in ["prod_admins", "jit_approvers"] {
        idm_admin
            .idm_group_create(name, Some("idm_admins"))
            .await
            .expect("Failed to create the group");
    }
    idm_admin
        .idm_group_add_members("jit_approvers", &["alice", "carol"])
        .await
        .expect("Failed to add the approvers");
    admin
        .idm_group_add_members("idm_high_privilege", &["prod_admins", "jit_approvers"])
        .await
        .expect("Failed to make them high privilege");
    // 2. The maximum.
    idm_admin
        .idm_group_time_bounded_enable("prod_admins", Some(4 * 3600))
        .await
        .expect("Failed to set the maximum");
    // 3. The policy.
    let mut policy = ApprovalPolicyCreateRequest {
        name: "jit_access".to_string(),
        description: None,
        operation_types: vec![
            ApprovalOperationType::GroupMembershipJustInTime,
            ApprovalOperationType::GroupMembershipHighPrivilege,
        ],
        approvers: vec![group_uuid(idm_admin, "jit_approvers").await],
        backup_approvers: vec![],
        pattern: ApprovalPattern::AnyOne,
        timeout_seconds: 3600,
        escalation_timeout_seconds: None,
        target_groups: vec![],
    };
    idm_admin
        .approval_policy_create(&policy)
        .await
        .expect("Failed to create the policy");
    let created = idm_admin
        .approval_policy_get("jit_access")
        .await
        .expect("Failed to get the policy");
    assert!(created.warnings.is_empty(), "{:?}", created.warnings);

    let bob = person_session(rsclient, "bob").await;
    let alice = person_session(rsclient, "alice").await;
    let carol = person_session(rsclient, "carol").await;
    let ask = JitAccessRequestCreate {
        group: "prod_admins".to_string(),
        duration_seconds: 3600,
        justification: "INC-42: replace the certificate".to_string(),
    };
    let access = bob
        .jit_access_request(&ask)
        .await
        .expect("Failed to request");
    assert_eq!(access.duration_seconds, 3600);
    assert_eq!(alice.jit_access_list().await.expect("list").len(), 1);
    alice
        .approval_request_approve(&access.uuid.to_string(), None)
        .await
        .expect("Failed to approve");
    let active = bob.jit_access_get(access.uuid).await.expect("get");
    assert_eq!(active.status, JitAccessStatus::Active);
    bob.jit_access_revoke(access.uuid)
        .await
        .expect("Failed to revoke");

    // The policy that names the group, and needs both.
    policy.name = "jit_prod_admins".to_string();
    policy.operation_types = vec![ApprovalOperationType::GroupMembershipJustInTime];
    policy.target_groups = vec![group_uuid(idm_admin, "prod_admins").await];
    policy.approvers = vec![
        person_uuid(idm_admin, "alice").await,
        person_uuid(idm_admin, "carol").await,
    ];
    policy.pattern = ApprovalPattern::All;
    idm_admin
        .approval_policy_create(&policy)
        .await
        .expect("Failed to create the policy that names the group");
    let access = bob
        .jit_access_request(&ask)
        .await
        .expect("Failed to request again");
    for (approver, status) in [
        (&alice, JitAccessStatus::Pending),
        (&carol, JitAccessStatus::Active),
    ] {
        approver
            .approval_request_approve(&access.uuid.to_string(), None)
            .await
            .expect("Failed to approve");
        let access = bob.jit_access_get(access.uuid).await.expect("get");
        assert_eq!(access.status, status);
    }
}
