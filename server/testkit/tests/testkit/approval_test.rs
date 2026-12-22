//! End to end tests for approval workflows over HTTP: the policy, request and decision
//! cycle, and the opt-in gate on high privilege group membership with its execute step.
#![deny(warnings)]
use std::collections::BTreeMap;
use std::time::Duration;

use kubidm_client::{ClientError, KubidmClient};
use kubidm_proto::internal::OperationError;
use kubidm_proto::v1::{
    ApprovalOperationType, ApprovalPattern, ApprovalPolicyCreateRequest,
    ApprovalRequestCreateRequest, ApprovalRequestState,
};
use kubidmd_lib::prelude::duration_from_epoch_now;
use kubidmd_testkit::{
    AsyncTestEnvironment, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD,
    IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD,
};
use reqwest::StatusCode;
use uuid::Uuid;

const REQUESTER: &str = "appr_requester";
const APPROVER_A: &str = "appr_approver_a";
const APPROVER_B: &str = "appr_approver_b";
const TARGET_GROUP: &str = "appr_target_group";

/// The uuid of a person account, as seen by the current session.
async fn person_uuid(rsclient: &KubidmClient, id: &str) -> Uuid {
    rsclient
        .idm_person_account_get(id)
        .await
        .expect("Unable to get person")
        .expect("Person not found")
        .attrs
        .get("uuid")
        .and_then(|v| v.first())
        .and_then(|s| Uuid::parse_str(s).ok())
        .expect("Unable to parse person uuid")
}

async fn login_idm_admin(rsclient: &KubidmClient) {
    let _ = rsclient.logout().await;
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as idm_admin");
}

/// Log in as a person with an interactive, privileged (read-write) session.
async fn login_person(rsclient: &KubidmClient, id: &str) {
    let _ = rsclient.logout().await;
    rsclient
        .auth_simple_password(id, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as person");
    rsclient
        .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to reauth as person");
}

/// Approvers must be high privilege: as admin, add `names` to idm_high_privilege. Leaves
/// the client logged in as idm_admin.
async fn make_high_privilege(rsclient: &KubidmClient, names: &[&str]) {
    let _ = rsclient.logout().await;
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as admin");
    rsclient
        .idm_group_add_members("idm_high_privilege", names)
        .await
        .expect("Failed to make the approvers high privilege");
    login_idm_admin(rsclient).await;
}

/// As idm_admin (an approval admin), create the people and the target group, and make the
/// approvers high privilege. Leaves the client logged in as idm_admin.
async fn setup_directory(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;

    for name in [REQUESTER, APPROVER_A, APPROVER_B] {
        rsclient
            .idm_person_account_create(name, name)
            .await
            .expect("Failed to create person");
        rsclient
            .idm_person_account_primary_credential_set_password(name, NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to set person password");
    }
    rsclient
        .idm_group_create(TARGET_GROUP, None)
        .await
        .expect("Failed to create target group");
    make_high_privilege(rsclient, &[APPROVER_A, APPROVER_B]).await;
}

fn policy_request(
    name: &str,
    pattern: ApprovalPattern,
    approvers: Vec<Uuid>,
) -> ApprovalPolicyCreateRequest {
    ApprovalPolicyCreateRequest {
        name: name.to_string(),
        description: None,
        operation_types: vec![ApprovalOperationType::PrivilegeGrant],
        approvers,
        backup_approvers: vec![],
        pattern,
        timeout_seconds: 3600,
        escalation_timeout_seconds: None,
        target_groups: vec![],
    }
}

fn create_request(policy: &str) -> ApprovalRequestCreateRequest {
    ApprovalRequestCreateRequest {
        policy_name: policy.to_string(),
        operation_type: ApprovalOperationType::PrivilegeGrant,
        // By name, to cover resolving the target. A person can read their own entry, but
        // not the target group.
        target: REQUESTER.to_string(),
        operation_details: BTreeMap::from([("group".to_string(), "idm_admins".to_string())]),
    }
}

#[kubidmd_testkit::test]
async fn test_approval_request_create_and_approve(rsclient: &KubidmClient) {
    setup_directory(rsclient).await;
    let approver_a = person_uuid(rsclient, APPROVER_A).await;
    let approver_b = person_uuid(rsclient, APPROVER_B).await;
    let requester = person_uuid(rsclient, REQUESTER).await;
    // An approval admin creates a policy that needs both approvers.
    rsclient
        .approval_policy_create(&policy_request(
            "appr_all_policy",
            ApprovalPattern::All,
            vec![approver_a, approver_b],
        ))
        .await
        .expect("Failed to create approval policy");

    // A person creates a request.
    login_person(rsclient, REQUESTER).await;
    let request_uuid = rsclient
        .approval_request_create(&create_request("appr_all_policy"))
        .await
        .expect("Failed to create approval request");

    // The first decision leaves it pending, the second reaches the quorum.
    login_person(rsclient, APPROVER_A).await;
    rsclient
        .approval_request_approve(&request_uuid.to_string(), Some("ok"))
        .await
        .expect("Approver A failed to approve");

    login_idm_admin(rsclient).await;
    let request = rsclient
        .approval_request_get(&request_uuid.to_string())
        .await
        .expect("Failed to get approval request");
    assert_eq!(request.state, ApprovalRequestState::Pending);

    login_person(rsclient, APPROVER_B).await;
    rsclient
        .approval_request_approve(&request_uuid.to_string(), None)
        .await
        .expect("Approver B failed to approve");

    login_idm_admin(rsclient).await;
    let request = rsclient
        .approval_request_get(&request_uuid.to_string())
        .await
        .expect("Failed to get approval request");
    assert_eq!(request.uuid, request_uuid);
    assert_eq!(request.state, ApprovalRequestState::Approved);
    assert_eq!(request.policy_name.as_deref(), Some("appr_all_policy"));
    assert_eq!(
        request.operation_type,
        ApprovalOperationType::PrivilegeGrant
    );
    assert_eq!(request.target_uuid, Some(requester));
    assert_eq!(request.requestor_uuid, Some(requester));
    assert_eq!(
        request.operation_details.get("group").map(String::as_str),
        Some("idm_admins")
    );
    assert_eq!(request.decisions.len(), 2);
}

#[kubidmd_testkit::test]
async fn test_approval_request_create_unknown_policy(rsclient: &KubidmClient) {
    setup_directory(rsclient).await;

    login_person(rsclient, REQUESTER).await;
    let err = rsclient
        .approval_request_create(&create_request("appr_no_such_policy"))
        .await
        .expect_err("A request under an unknown policy must be rejected");
    assert!(
        matches!(
            err,
            ClientError::Http(
                StatusCode::NOT_FOUND,
                Some(OperationError::NoMatchingEntries),
                _
            )
        ),
        "unexpected error: {err:?}"
    );
}

#[kubidmd_testkit::test]
async fn test_approval_request_create_quorum_unreachable(rsclient: &KubidmClient) {
    setup_directory(rsclient).await;
    let requester = person_uuid(rsclient, REQUESTER).await;
    let approver_a = person_uuid(rsclient, APPROVER_A).await;
    make_high_privilege(rsclient, &[REQUESTER]).await;

    // The requester is the only approver, and never counts as one of their own request.
    rsclient
        .approval_policy_create(&policy_request(
            "appr_self_policy",
            ApprovalPattern::AnyOne,
            vec![requester],
        ))
        .await
        .expect("Failed to create approval policy");
    rsclient
        .approval_policy_create(&policy_request(
            "appr_other_policy",
            ApprovalPattern::AnyOne,
            vec![requester, approver_a],
        ))
        .await
        .expect("Failed to create approval policy");

    login_person(rsclient, REQUESTER).await;
    let err = rsclient
        .approval_request_create(&create_request("appr_self_policy"))
        .await
        .expect_err("An unreachable quorum must be rejected");
    assert!(
        matches!(
            err,
            ClientError::Http(
                StatusCode::UNPROCESSABLE_ENTITY,
                Some(OperationError::AP0001ApprovalQuorumUnreachable),
                _
            )
        ),
        "unexpected error: {err:?}"
    );

    // With another approver the same requester can file.
    rsclient
        .approval_request_create(&create_request("appr_other_policy"))
        .await
        .expect("A reachable quorum must be accepted");
}

/// The failure a request for `target` gets, which must be an error.
async fn create_target_error(rsclient: &KubidmClient, policy: &str, target: &str) -> ClientError {
    let mut request = create_request(policy);
    request.target = target.to_string();
    rsclient
        .approval_request_create(&request)
        .await
        .expect_err("A request for a target the requester can not see must be rejected")
}

/// A requester can not tell an entry they may not read from one that does not exist.
#[kubidmd_testkit::test]
async fn test_approval_request_create_target_not_visible(rsclient: &KubidmClient) {
    setup_directory(rsclient).await;
    let requester = person_uuid(rsclient, REQUESTER).await;
    let approver_a = person_uuid(rsclient, APPROVER_A).await;

    // idm_admin is a service account the person can not read, and it exists.
    let hidden_uuid = rsclient
        .idm_service_account_get(IDM_ADMIN_TEST_USER)
        .await
        .expect("Failed to get idm_admin")
        .and_then(|e| e.attrs.get("uuid").and_then(|v| v.first().cloned()))
        .expect("Unable to read the idm_admin uuid");

    rsclient
        .approval_policy_create(&policy_request(
            "appr_target_policy",
            ApprovalPattern::AnyOne,
            vec![approver_a],
        ))
        .await
        .expect("Failed to create approval policy");

    login_person(rsclient, REQUESTER).await;
    assert!(
        rsclient
            .idm_service_account_get(IDM_ADMIN_TEST_USER)
            .await
            .map(|e| e.is_none())
            .unwrap_or(true),
        "the requester must not be able to read the hidden entry"
    );

    // Hidden entries by name, spn and uuid, against names and uuids that do not exist.
    let hidden = [
        IDM_ADMIN_TEST_USER.to_string(),
        format!("{IDM_ADMIN_TEST_USER}@localhost"),
        hidden_uuid,
        // A group is not readable by a person either.
        TARGET_GROUP.to_string(),
    ];
    let missing = [
        "appr_no_such_entry".to_string(),
        "appr_no_such_entry@localhost".to_string(),
        Uuid::new_v4().to_string(),
    ];
    let missing_error = create_target_error(rsclient, "appr_target_policy", &missing[0]).await;
    let ClientError::Http(missing_status, missing_op, _) = missing_error else {
        panic!("unexpected error: {missing_error:?}");
    };
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_op, Some(OperationError::NoMatchingEntries));

    for target in hidden.iter().chain(missing.iter()) {
        let error = create_target_error(rsclient, "appr_target_policy", target).await;
        let ClientError::Http(status, op, body) = error else {
            panic!("unexpected error for {target}: {error:?}");
        };
        assert_eq!(status, missing_status, "{target}");
        assert_eq!(op, missing_op, "{target}");
        // The body is only the id of the request, which differs on every call.
        assert!(Uuid::parse_str(&body).is_ok(), "{target}: {body}");
    }

    // A visible target, the requester themselves, still works.
    let mut request = create_request("appr_target_policy");
    request.target = requester.to_string();
    rsclient
        .approval_request_create(&request)
        .await
        .expect("A visible target must be accepted");
}

/// A group nested in idm_high_privilege (through idm_approval_admins), managed by
/// `REQUESTER`.
const HP_GROUP: &str = "appr_hp_group";
const GATE_POLICY: &str = "appr_hp_members";

fn is_approval_required(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::Http(
            StatusCode::FORBIDDEN,
            Some(OperationError::AP0002ApprovalRequired),
            _
        )
    )
}

fn is_not_usable(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::Http(
            StatusCode::CONFLICT,
            Some(OperationError::AP0003ApprovalNotUsable),
            _
        )
    )
}

async fn hp_group_members(rsclient: &KubidmClient) -> Vec<String> {
    login_idm_admin(rsclient).await;
    rsclient
        .idm_group_get_members(HP_GROUP)
        .await
        .expect("Failed to get members")
        .unwrap_or_default()
}

/// Opt-in gate on high privilege membership, end to end: no gate without a policy; with
/// one, the direct add is refused, the requester files a request, an approver approves,
/// and the requester executes it once; disabling the policy turns the gate off.
#[kubidmd_testkit::test]
async fn test_approval_gate_high_privilege_member(rsclient: &KubidmClient) {
    setup_directory(rsclient).await;
    let approver_a = person_uuid(rsclient, APPROVER_A).await;
    let approver_b = person_uuid(rsclient, APPROVER_B).await;

    rsclient
        .idm_group_create(HP_GROUP, Some(REQUESTER))
        .await
        .expect("Failed to create the high privilege group");
    rsclient
        .idm_group_add_members("idm_approval_admins", &[HP_GROUP])
        .await
        .expect("Failed to nest the group into a high privilege group");
    let hp_group_uuid = rsclient
        .idm_group_get(HP_GROUP)
        .await
        .expect("Failed to get the group")
        .and_then(|e| e.attrs.get("uuid").and_then(|v| v.first().cloned()))
        .expect("Unable to read the group uuid");

    // No policy: the manager adds and removes members as before.
    login_person(rsclient, REQUESTER).await;
    rsclient
        .idm_group_add_members(HP_GROUP, &[APPROVER_B])
        .await
        .expect("Without a policy the add must work");
    rsclient
        .idm_group_remove_members(HP_GROUP, &[APPROVER_B])
        .await
        .expect("Failed to remove the member");

    // An approval admin enables the gate.
    login_idm_admin(rsclient).await;
    let mut policy = policy_request(GATE_POLICY, ApprovalPattern::AnyOne, vec![approver_a]);
    policy.operation_types = vec![ApprovalOperationType::GroupMembershipHighPrivilege];
    rsclient
        .approval_policy_create(&policy)
        .await
        .expect("Failed to create approval policy");

    login_person(rsclient, REQUESTER).await;
    let err = rsclient
        .idm_group_add_members(HP_GROUP, &[APPROVER_B])
        .await
        .expect_err("The add must be gated");
    assert!(is_approval_required(&err), "unexpected error: {err:?}");

    // File a request, which needs well formed details.
    let mut request = ApprovalRequestCreateRequest {
        policy_name: GATE_POLICY.to_string(),
        operation_type: ApprovalOperationType::GroupMembershipHighPrivilege,
        target: hp_group_uuid.clone(),
        operation_details: BTreeMap::from([("member".to_string(), APPROVER_B.to_string())]),
    };
    let err = rsclient
        .approval_request_create(&request)
        .await
        .expect_err("A member that is not a uuid must be refused");
    assert!(
        matches!(
            err,
            ClientError::Http(
                StatusCode::BAD_REQUEST,
                Some(OperationError::InvalidAttribute(_)),
                _
            )
        ),
        "unexpected error: {err:?}"
    );
    request.operation_details = BTreeMap::from([("member".to_string(), approver_b.to_string())]);
    let request_uuid = rsclient
        .approval_request_create(&request)
        .await
        .expect("Failed to create approval request")
        .to_string();

    // Not approved yet: 409.
    let err = rsclient
        .approval_request_execute(&request_uuid)
        .await
        .expect_err("A pending request can not be executed");
    assert!(is_not_usable(&err), "unexpected error: {err:?}");
    // A malformed uuid is a bad request.
    let err = rsclient
        .approval_request_execute("not-a-uuid")
        .await
        .expect_err("A malformed uuid must be refused");
    assert!(
        matches!(err, ClientError::Http(StatusCode::BAD_REQUEST, _, _)),
        "unexpected error: {err:?}"
    );
    // The requester can read their own request.
    let own = rsclient
        .approval_request_get(&request_uuid)
        .await
        .expect("The requester may read their request");
    assert_eq!(own.state, ApprovalRequestState::Pending);

    login_person(rsclient, APPROVER_A).await;
    rsclient
        .approval_request_approve(&request_uuid, None)
        .await
        .expect("Failed to approve");

    // Only the requester may execute it.
    login_person(rsclient, APPROVER_B).await;
    let err = rsclient
        .approval_request_execute(&request_uuid)
        .await
        .expect_err("Only the requester may execute");
    assert!(
        matches!(
            err,
            ClientError::Http(StatusCode::FORBIDDEN, Some(OperationError::AccessDenied), _)
        ),
        "unexpected error: {err:?}"
    );
    assert!(!hp_group_members(rsclient)
        .await
        .iter()
        .any(|m| m.starts_with(APPROVER_B)));

    login_person(rsclient, REQUESTER).await;
    rsclient
        .approval_request_execute(&request_uuid)
        .await
        .expect("Failed to execute the approved request");
    // Once only.
    let err = rsclient
        .approval_request_execute(&request_uuid)
        .await
        .expect_err("A consumed request can not be executed again");
    assert!(is_not_usable(&err), "unexpected error: {err:?}");

    assert!(hp_group_members(rsclient)
        .await
        .iter()
        .any(|m| m.starts_with(APPROVER_B)));
    let request = rsclient
        .approval_request_get(&request_uuid)
        .await
        .expect("Failed to get approval request");
    assert_eq!(request.state, ApprovalRequestState::Consumed);
    // Approval admins see what the member is.
    let member = request
        .operation_member
        .expect("The member is described to approval admins");
    assert_eq!(member.uuid, approver_b);
    assert_eq!(member.name.as_deref(), Some(APPROVER_B));

    // Break-glass: disabling the policy turns the gate off.
    rsclient
        .approval_policy_disable(GATE_POLICY)
        .await
        .expect("Failed to disable the policy");
    login_person(rsclient, REQUESTER).await;
    rsclient
        .idm_group_add_members(HP_GROUP, &[APPROVER_A])
        .await
        .expect("With the policy disabled the add must work");

    // A request can not be filed under a disabled policy: 409, not 500.
    let err = rsclient
        .approval_request_create(&ApprovalRequestCreateRequest {
            policy_name: GATE_POLICY.to_string(),
            operation_type: ApprovalOperationType::GroupMembershipHighPrivilege,
            target: hp_group_uuid.clone(),
            operation_details: BTreeMap::from([("member".to_string(), approver_b.to_string())]),
        })
        .await
        .expect_err("A disabled policy accepts no requests");
    assert!(is_not_usable(&err), "unexpected error: {err:?}");
}

const APPROVER_C: &str = "appr_approver_c";
const OUTSIDER: &str = "appr_outsider";

/// As idm_admin, create the extra people of the negative path tests, and make
/// `APPROVER_C` high privilege. Leaves the client logged in as idm_admin.
async fn setup_extra_people(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    for name in [APPROVER_C, OUTSIDER] {
        rsclient
            .idm_person_account_create(name, name)
            .await
            .expect("Failed to create person");
        rsclient
            .idm_person_account_primary_credential_set_password(name, NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to set person password");
    }
    make_high_privilege(rsclient, &[APPROVER_C]).await;
}

fn is_denied(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::Http(StatusCode::FORBIDDEN, Some(OperationError::AccessDenied), _)
    )
}

async fn request_state(rsclient: &KubidmClient, request_uuid: &str) -> ApprovalRequestState {
    login_idm_admin(rsclient).await;
    rsclient
        .approval_request_get(request_uuid)
        .await
        .expect("Failed to get approval request")
        .state
}

/// The uuids of the requests the logged in account lists, optionally only in `state`.
async fn listed_uuids(rsclient: &KubidmClient, state: Option<ApprovalRequestState>) -> Vec<String> {
    rsclient
        .approval_request_list(state)
        .await
        .expect("Failed to list")
        .iter()
        .map(|r| r.uuid.to_string())
        .collect()
}

/// As `requester`, file a privilege grant request under `policy`.
async fn file_request(rsclient: &KubidmClient, policy: &str) -> String {
    login_person(rsclient, REQUESTER).await;
    rsclient
        .approval_request_create(&create_request(policy))
        .await
        .expect("Failed to create approval request")
        .to_string()
}

/// Negative paths of the decision over HTTP: rejecting, deciding twice, deciding without
/// being an approver, deciding on one's own request, cancelling, and a quorum that is not
/// met yet.
#[kubidmd_testkit::test]
async fn test_approval_decision_negative_paths(rsclient: &KubidmClient) {
    setup_directory(rsclient).await;
    setup_extra_people(rsclient).await;
    let requester = person_uuid(rsclient, REQUESTER).await;
    let approver_a = person_uuid(rsclient, APPROVER_A).await;
    let approver_b = person_uuid(rsclient, APPROVER_B).await;
    let approver_c = person_uuid(rsclient, APPROVER_C).await;
    make_high_privilege(rsclient, &[REQUESTER]).await;
    rsclient
        .approval_policy_create(&policy_request(
            "appr_all",
            ApprovalPattern::All,
            vec![approver_a, approver_b],
        ))
        .await
        .expect("Failed to create approval policy");
    rsclient
        .approval_policy_create(&policy_request(
            "appr_majority",
            ApprovalPattern::Majority,
            vec![requester, approver_a, approver_b, approver_c],
        ))
        .await
        .expect("Failed to create approval policy");

    // Reject: under `all` a single rejection rejects the request, which is final.
    let rejected = file_request(rsclient, "appr_all").await;
    login_person(rsclient, APPROVER_A).await;
    rsclient
        .approval_request_reject(&rejected, Some("no"))
        .await
        .expect("Failed to reject");
    // Deciding twice is refused, whatever the decision.
    for err in [
        rsclient.approval_request_reject(&rejected, None).await,
        rsclient.approval_request_approve(&rejected, None).await,
    ] {
        let err = err.expect_err("A second decision must be refused");
        assert!(is_not_usable(&err), "unexpected error: {err:?}");
    }
    login_person(rsclient, APPROVER_B).await;
    let err = rsclient
        .approval_request_approve(&rejected, None)
        .await
        .expect_err("A rejected request can not be approved");
    assert!(is_not_usable(&err), "unexpected error: {err:?}");
    assert_eq!(
        request_state(rsclient, &rejected).await,
        ApprovalRequestState::Rejected
    );
    let request = rsclient
        .approval_request_get(&rejected)
        .await
        .expect("Failed to get approval request");
    assert_eq!(request.decisions.len(), 1);
    // The requester can not cancel a decided request either.
    login_person(rsclient, REQUESTER).await;
    let err = rsclient
        .approval_request_cancel(&rejected)
        .await
        .expect_err("A rejected request can not be cancelled");
    assert!(is_not_usable(&err), "unexpected error: {err:?}");

    // Quorum: a majority of four approver slots, one of them the requester, is three.
    let pending = file_request(rsclient, "appr_majority").await;
    // The requester is listed as an approver, but never decides on their own request.
    let err = rsclient
        .approval_request_approve(&pending, None)
        .await
        .expect_err("The requester can not approve their own request");
    assert!(is_denied(&err), "unexpected error: {err:?}");
    // Someone who is not an approver gets 403, for an existing request and for a request
    // that does not exist alike.
    login_person(rsclient, OUTSIDER).await;
    for uuid in [pending.clone(), Uuid::new_v4().to_string()] {
        for err in [
            rsclient.approval_request_approve(&uuid, None).await,
            rsclient.approval_request_reject(&uuid, None).await,
        ] {
            let err = err.expect_err("A non approver can not decide");
            assert!(is_denied(&err), "unexpected error: {err:?}");
        }
        let err = rsclient
            .approval_request_get(&uuid)
            .await
            .expect_err("A non approver can not read the request");
        assert!(is_denied(&err), "unexpected error: {err:?}");
        let err = rsclient
            .approval_request_cancel(&uuid)
            .await
            .expect_err("A non approver can not cancel the request");
        assert!(is_denied(&err), "unexpected error: {err:?}");
    }
    // A person lists the requests they are an approver of: none here.
    assert!(rsclient
        .approval_request_list(None)
        .await
        .expect("A person may list the requests they approve")
        .is_empty());

    // An approver reads the requests they are an approver of, and only those, with what
    // they decide on, and the state filter applies to them.
    login_person(rsclient, APPROVER_A).await;
    let mut listed = listed_uuids(rsclient, None).await;
    listed.sort();
    let mut expected = vec![rejected.clone(), pending.clone()];
    expected.sort();
    assert_eq!(listed, expected);
    assert_eq!(
        listed_uuids(rsclient, Some(ApprovalRequestState::Pending)).await,
        vec![pending.clone()]
    );
    assert_eq!(
        listed_uuids(rsclient, Some(ApprovalRequestState::Rejected)).await,
        vec![rejected.clone()]
    );
    let request = rsclient
        .approval_request_get(&pending)
        .await
        .expect("An approver may read the request");
    assert_eq!(request.requestor_uuid, Some(requester));
    assert_eq!(request.state, ApprovalRequestState::Pending);
    assert!(request.expires_at.is_some());
    // Approver C is only an approver of the pending request.
    login_person(rsclient, APPROVER_C).await;
    assert_eq!(listed_uuids(rsclient, None).await, vec![pending.clone()]);
    rsclient
        .approval_request_get(&pending)
        .await
        .expect("An approver may read the request");
    let err = rsclient
        .approval_request_get(&rejected)
        .await
        .expect_err("An approver can not read a request they do not approve");
    assert!(is_denied(&err), "unexpected error: {err:?}");

    login_person(rsclient, APPROVER_A).await;
    rsclient
        .approval_request_approve(&pending, None)
        .await
        .expect("Failed to approve");
    login_person(rsclient, APPROVER_B).await;
    rsclient
        .approval_request_reject(&pending, None)
        .await
        .expect("Failed to reject");
    // One approval and one rejection: the quorum is not met, and is still reachable.
    let request = {
        login_idm_admin(rsclient).await;
        rsclient
            .approval_request_get(&pending)
            .await
            .expect("Failed to get approval request")
    };
    assert_eq!(request.state, ApprovalRequestState::Pending);
    assert_eq!(request.decisions.len(), 2);
    assert_eq!(
        rsclient
            .approval_request_list(Some(ApprovalRequestState::Pending))
            .await
            .expect("Failed to list")
            .iter()
            .map(|r| r.uuid.to_string())
            .collect::<Vec<_>>(),
        vec![pending.clone()]
    );
    // An unknown state filter is refused, rather than ignored.
    let err = rsclient
        .perform_get_request::<Vec<kubidm_proto::v1::ApprovalRequest>>(
            "/v1/approval/request?state=appr_no_such_state",
        )
        .await
        .expect_err("An unknown state filter must be refused");
    assert!(
        matches!(err, ClientError::Http(StatusCode::BAD_REQUEST, _, _)),
        "unexpected error: {err:?}"
    );
    // The requester's self decision was never recorded, and can not be made now either.
    login_person(rsclient, REQUESTER).await;
    let err = rsclient
        .approval_request_reject(&pending, None)
        .await
        .expect_err("The requester can not reject their own request");
    assert!(is_denied(&err), "unexpected error: {err:?}");
    assert_eq!(
        request_state(rsclient, &pending).await,
        ApprovalRequestState::Pending
    );

    // The requester cancels it: no decision is accepted after that.
    login_person(rsclient, REQUESTER).await;
    rsclient
        .approval_request_cancel(&pending)
        .await
        .expect("The requester may cancel their pending request");
    login_person(rsclient, APPROVER_C).await;
    let err = rsclient
        .approval_request_approve(&pending, None)
        .await
        .expect_err("A cancelled request can not be decided");
    assert!(is_not_usable(&err), "unexpected error: {err:?}");
    assert_eq!(
        request_state(rsclient, &pending).await,
        ApprovalRequestState::Cancelled
    );
}

/// The gate's execute step after the approval: disabling the policy makes the approval
/// unusable, and so does deleting it; a decision under a disabled policy is refused.
#[kubidmd_testkit::test]
async fn test_approval_execute_after_policy_change(rsclient: &KubidmClient) {
    setup_directory(rsclient).await;
    let requester = person_uuid(rsclient, REQUESTER).await;
    let approver_a = person_uuid(rsclient, APPROVER_A).await;
    let approver_b = person_uuid(rsclient, APPROVER_B).await;

    rsclient
        .idm_group_create(HP_GROUP, Some(REQUESTER))
        .await
        .expect("Failed to create the high privilege group");
    rsclient
        .idm_group_add_members("idm_approval_admins", &[HP_GROUP])
        .await
        .expect("Failed to nest the group into a high privilege group");
    let hp_group_uuid = rsclient
        .idm_group_get(HP_GROUP)
        .await
        .expect("Failed to get the group")
        .and_then(|e| e.attrs.get("uuid").and_then(|v| v.first().cloned()))
        .expect("Unable to read the group uuid");
    let mut policy = policy_request(GATE_POLICY, ApprovalPattern::AnyOne, vec![approver_a]);
    policy.operation_types = vec![ApprovalOperationType::GroupMembershipHighPrivilege];
    rsclient
        .approval_policy_create(&policy)
        .await
        .expect("Failed to create approval policy");

    let gate_request = |member: Uuid| ApprovalRequestCreateRequest {
        policy_name: GATE_POLICY.to_string(),
        operation_type: ApprovalOperationType::GroupMembershipHighPrivilege,
        target: hp_group_uuid.clone(),
        operation_details: BTreeMap::from([("member".to_string(), member.to_string())]),
    };

    login_person(rsclient, REQUESTER).await;
    let approved = rsclient
        .approval_request_create(&gate_request(approver_b))
        .await
        .expect("Failed to create approval request")
        .to_string();
    // Kubidm: not approver_a, the only approver, who can't decide on a request that adds
    // them.
    let undecided = rsclient
        .approval_request_create(&gate_request(requester))
        .await
        .expect("Failed to create approval request")
        .to_string();
    login_person(rsclient, APPROVER_A).await;
    rsclient
        .approval_request_approve(&approved, None)
        .await
        .expect("Failed to approve");

    // The policy is disabled after the approval: the approval can not be executed, and
    // the pending request can not be decided.
    login_idm_admin(rsclient).await;
    rsclient
        .approval_policy_disable(GATE_POLICY)
        .await
        .expect("Failed to disable the policy");
    login_person(rsclient, REQUESTER).await;
    let err = rsclient
        .approval_request_execute(&approved)
        .await
        .expect_err("An approval under a disabled policy can not be executed");
    assert!(is_not_usable(&err), "unexpected error: {err:?}");
    login_person(rsclient, APPROVER_A).await;
    let err = rsclient
        .approval_request_approve(&undecided, None)
        .await
        .expect_err("A request under a disabled policy can not be decided");
    assert!(is_not_usable(&err), "unexpected error: {err:?}");
    assert!(!hp_group_members(rsclient)
        .await
        .iter()
        .any(|m| m.starts_with(APPROVER_B)));

    // Deleting the policy invalidates its requests for good.
    rsclient
        .approval_policy_delete(GATE_POLICY)
        .await
        .expect("Failed to delete the policy");
    login_person(rsclient, REQUESTER).await;
    let err = rsclient
        .approval_request_execute(&approved)
        .await
        .expect_err("An approval under a deleted policy can not be executed");
    assert!(is_not_usable(&err), "unexpected error: {err:?}");
    assert!(!hp_group_members(rsclient)
        .await
        .iter()
        .any(|m| m.starts_with(APPROVER_B)));

    // A new policy with the same name does not revive the old approval: the request names
    // the policy it was filed under, by uuid.
    let mut policy = policy_request(GATE_POLICY, ApprovalPattern::AnyOne, vec![approver_a]);
    policy.operation_types = vec![ApprovalOperationType::GroupMembershipHighPrivilege];
    rsclient
        .approval_policy_create(&policy)
        .await
        .expect("Failed to create approval policy");
    login_person(rsclient, REQUESTER).await;
    let err = rsclient
        .approval_request_execute(&approved)
        .await
        .expect_err("An approval under a replaced policy can not be executed");
    assert!(is_not_usable(&err), "unexpected error: {err:?}");
    assert!(!hp_group_members(rsclient)
        .await
        .iter()
        .any(|m| m.starts_with(APPROVER_B)));
}

/// Log a new session of `rsclient` in as a person, with a privileged session.
async fn person_session(rsclient: &KubidmClient, id: &str) -> KubidmClient {
    let session = rsclient.new_session().expect("Failed to create a session");
    login_person(&session, id).await;
    session
}

/// Expiry and escalation through the server's own approval sweep (the interval task's
/// path), with the time injected for the expiry.
#[kubidmd_testkit::test(with_test_env = true)]
async fn test_approval_sweep_escalates_and_expires(test_env: &AsyncTestEnvironment) {
    let rsclient = &test_env.rsclient;
    let sweep_at = |ct: Duration| test_env.core_handle.approval_sweep_at(ct);
    setup_directory(rsclient).await;
    setup_extra_people(rsclient).await;
    let approver_a = person_uuid(rsclient, APPROVER_A).await;
    let approver_b = person_uuid(rsclient, APPROVER_B).await;
    let backup = person_uuid(rsclient, APPROVER_C).await;

    const ESCALATION_SECONDS: u64 = 2;
    const TIMEOUT_SECONDS: u64 = 3600;
    let mut policy = policy_request(
        "appr_escalating",
        ApprovalPattern::All,
        vec![approver_a, approver_b],
    );
    policy.backup_approvers = vec![backup];
    policy.timeout_seconds = TIMEOUT_SECONDS as u32;
    policy.escalation_timeout_seconds = Some(ESCALATION_SECONDS as u32);
    rsclient
        .approval_policy_create(&policy)
        .await
        .expect("Failed to create approval policy");

    // Log everyone in first, so that the requests are decided right after they are made.
    let requester = person_session(rsclient, REQUESTER).await;
    let approver_a_client = person_session(rsclient, APPROVER_A).await;
    let backup_client = person_session(rsclient, APPROVER_C).await;
    let get = |uuid: String| async move {
        rsclient
            .approval_request_get(&uuid)
            .await
            .expect("Failed to get approval request")
    };

    let escalating = requester
        .approval_request_create(&create_request("appr_escalating"))
        .await
        .expect("Failed to create approval request")
        .to_string();
    let expiring = requester
        .approval_request_create(&create_request("appr_escalating"))
        .await
        .expect("Failed to create approval request")
        .to_string();
    // The (whole second) creation time of the later request.
    let created_at = get(expiring.clone()).await.created_at;
    let created = Duration::from_secs(created_at.unix_timestamp() as u64);

    // Before the escalation timeout, the sweep changes nothing and the backup approver can
    // not decide.
    assert_eq!(sweep_at(created).await, Ok(0));
    let err = backup_client
        .approval_request_approve(&escalating, None)
        .await
        .expect_err("A backup approver can not decide before the escalation");
    assert!(is_denied(&err), "unexpected error: {err:?}");
    // Nor read the requests.
    let err = backup_client
        .approval_request_get(&escalating)
        .await
        .expect_err("A backup approver can not read before the escalation");
    assert!(is_denied(&err), "unexpected error: {err:?}");
    assert!(listed_uuids(&backup_client, None).await.is_empty());
    let request = get(escalating.clone()).await;
    assert_eq!(request.state, ApprovalRequestState::Pending);
    assert_eq!(request.escalation_level, 0);
    assert_eq!(request.decisions.len(), 0);

    approver_a_client
        .approval_request_approve(&escalating, None)
        .await
        .expect("Failed to approve");

    // Past the escalation timeout, the sweep records the escalation of both pending
    // requests, once.
    let escalated_at = created + Duration::from_secs(ESCALATION_SECONDS + 2);
    let wait = escalated_at.saturating_sub(duration_from_epoch_now());
    tokio::time::sleep(wait).await;
    let now = duration_from_epoch_now();
    assert_eq!(sweep_at(now).await, Ok(2));
    assert_eq!(sweep_at(now).await, Ok(0));
    for uuid in [&escalating, &expiring] {
        let request = get(uuid.clone()).await;
        assert_eq!(request.state, ApprovalRequestState::Pending);
        assert_eq!(request.escalation_level, 1);
        // Once escalated, the backup approver reads the request they may now decide on.
        let request = backup_client
            .approval_request_get(uuid)
            .await
            .expect("A backup approver reads an escalated request");
        assert_eq!(request.escalation_level, 1);
    }
    let mut listed = listed_uuids(&backup_client, Some(ApprovalRequestState::Pending)).await;
    listed.sort();
    let mut expected = vec![escalating.clone(), expiring.clone()];
    expected.sort();
    assert_eq!(listed, expected);

    // The backup approver fills the open slot of approver B: with approver A's earlier
    // approval the quorum of `all` is met.
    backup_client
        .approval_request_approve(&escalating, Some("standing in"))
        .await
        .expect("The backup approver decides once escalated");
    let request = get(escalating.clone()).await;
    assert_eq!(request.state, ApprovalRequestState::Approved);
    assert_eq!(request.decisions.len(), 2);

    // Past the timeout, the sweep expires the pending request, and only it.
    let expired_at = created + Duration::from_secs(TIMEOUT_SECONDS + 2);
    assert_eq!(sweep_at(expired_at).await, Ok(1));
    assert_eq!(
        get(expiring.clone()).await.state,
        ApprovalRequestState::Expired
    );
    assert_eq!(
        get(escalating.clone()).await.state,
        ApprovalRequestState::Approved
    );
    assert_eq!(sweep_at(expired_at).await, Ok(0));

    // An expired request is final.
    let err = approver_a_client
        .approval_request_approve(&expiring, None)
        .await
        .expect_err("An expired request can not be decided");
    assert!(is_not_usable(&err), "unexpected error: {err:?}");
    let err = requester
        .approval_request_cancel(&expiring)
        .await
        .expect_err("An expired request can not be cancelled");
    assert!(is_not_usable(&err), "unexpected error: {err:?}");
    let expired: Vec<_> = rsclient
        .approval_request_list(Some(ApprovalRequestState::Expired))
        .await
        .expect("Failed to list")
        .into_iter()
        .map(|r| r.uuid.to_string())
        .collect();
    assert_eq!(expired, vec![expiring]);
}
