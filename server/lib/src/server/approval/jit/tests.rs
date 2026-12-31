use super::jit_memberships;
use crate::audit::{AuditEvent, AuditEventType, AuditReceiver};
use crate::event::{CreateEvent, DeleteEvent, ReviveRecycledEvent};
use crate::prelude::*;
use crate::schema::SchemaTransaction;
use crate::server::batch_modify::BatchModifyEvent;
use crate::server::my_access::my_access_at;
use kubidm_proto::v1::{
    ApprovalDecisionAction, ApprovalDecisionRequest, ApprovalOperationType, ApprovalPattern,
    ApprovalPolicyCreateRequest, JitAccess, JitAccessRequestCreate, JitAccessStatus,
};
use std::collections::BTreeMap;
use std::time::Duration;
use time::OffsetDateTime;

mod independence;
mod policies;
mod reviews;

type Txn<'a> = QueryServerWriteTransaction<'a>;

const POLICY: &str = "jit_policy";
const GROUP_NAME: &str = "jit_group";
const MAX: u32 = 3600;

struct Fixture {
    requester: Uuid,
    approver_a: Uuid,
    approver_b: Uuid,
    /// Manages both groups as their entry manager.
    manager: Uuid,
    outsider: Uuid,
    /// High privilege, open to requests of up to [MAX] seconds.
    group: Uuid,
    /// High privilege, without a maximum.
    closed: Uuid,
}

fn secs(secs: u64) -> Duration {
    Duration::from_secs(secs)
}

fn odt(ct: Duration) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + ct
}

fn ident(txn: &mut Txn<'_>, uuid: Uuid) -> Identity {
    Identity::from_impersonate_entry_readwrite(
        txn.internal_search_uuid(uuid).expect("no such entry"),
    )
}

fn person(txn: &mut Txn<'_>, name: &str) -> Uuid {
    let uuid = Uuid::new_v4();
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )])
    .expect("failed to create person");
    uuid
}

fn group(txn: &mut Txn<'_>, name: &str, manager: Uuid, max: Option<u32>) -> Uuid {
    let uuid = Uuid::new_v4();
    let mut entry: EntryInitNew = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Uuid, Value::Uuid(uuid)),
        (Attribute::EntryManagedBy, Value::Refer(manager))
    );
    if let Some(max) = max {
        entry.add_ava(Attribute::Class, EntryClass::TimeBoundedGrant.to_value());
        entry.add_ava(Attribute::MaxGrantDuration, Value::Uint32(max));
    }
    txn.internal_create(vec![entry])
        .expect("failed to create group");
    uuid
}

fn add_member(txn: &mut Txn<'_>, group: Uuid, member: Uuid) {
    txn.internal_modify_uuid(
        group,
        &ModifyList::new_append(Attribute::Member, Value::ReferN(member)),
    )
    .expect("failed to add member");
}

fn policy(
    name: &str,
    pattern: ApprovalPattern,
    approvers: Vec<Uuid>,
) -> ApprovalPolicyCreateRequest {
    ApprovalPolicyCreateRequest {
        name: name.to_string(),
        description: None,
        operation_types: vec![ApprovalOperationType::GroupMembershipJustInTime],
        approvers,
        backup_approvers: vec![],
        pattern,
        timeout_seconds: 600,
        escalation_timeout_seconds: None,
        target_groups: vec![],
    }
}

/// The fixture that an earlier transaction [setup].
fn fixture(txn: &mut Txn<'_>) -> Fixture {
    let mut uuid = |name: &str| txn.name_to_uuid(name).expect("no such entry");
    Fixture {
        requester: uuid("jit_requester"),
        approver_a: uuid("jit_approver_a"),
        approver_b: uuid("jit_approver_b"),
        manager: uuid("jit_manager"),
        outsider: uuid("jit_outsider"),
        group: uuid(GROUP_NAME),
        closed: uuid("jit_closed"),
    }
}

fn setup(txn: &mut Txn<'_>, pattern: ApprovalPattern) -> Fixture {
    let requester = person(txn, "jit_requester");
    let approver_a = person(txn, "jit_approver_a");
    let approver_b = person(txn, "jit_approver_b");
    let manager = person(txn, "jit_manager");
    let outsider = person(txn, "jit_outsider");
    let group_uuid = group(txn, GROUP_NAME, manager, Some(MAX));
    let closed = group(txn, "jit_closed", manager, None);
    for member in [approver_a, approver_b, group_uuid, closed] {
        add_member(txn, UUID_IDM_HIGH_PRIVILEGE, member);
    }
    let admin = ident(txn, UUID_IDM_ADMIN);
    txn.approval_policy_create(
        &admin,
        &policy(POLICY, pattern, vec![approver_a, approver_b]),
    )
    .expect("failed to create policy");
    Fixture {
        requester,
        approver_a,
        approver_b,
        manager,
        outsider,
        group: group_uuid,
        closed,
    }
}

fn ask(group: &str, duration_seconds: u32) -> JitAccessRequestCreate {
    JitAccessRequestCreate {
        group: group.to_string(),
        duration_seconds,
        justification: " incident 42 ".to_string(),
    }
}

fn request_as(
    txn: &mut Txn<'_>,
    who: Uuid,
    create: &JitAccessRequestCreate,
    ct: Duration,
) -> Result<JitAccess, OperationError> {
    let who = ident(txn, who);
    txn.jit_access_request(&who, create, ct)
}

fn decide(
    txn: &mut Txn<'_>,
    who: Uuid,
    request: Uuid,
    action: ApprovalDecisionAction,
    ct: Duration,
) -> Result<(), OperationError> {
    let who = ident(txn, who);
    txn.approval_request_decision(
        &who,
        request,
        ApprovalDecisionRequest {
            action,
            comment: None,
        },
        ct,
    )
}

fn approve(
    txn: &mut Txn<'_>,
    who: Uuid,
    request: Uuid,
    ct: Duration,
) -> Result<(), OperationError> {
    decide(txn, who, request, ApprovalDecisionAction::Approve, ct)
}

/// Request [GROUP_NAME] for `duration` seconds and have approver A approve it, at `ct`.
fn activate(txn: &mut Txn<'_>, f: &Fixture, duration: u32, ct: Duration) -> Uuid {
    let request = request_as(txn, f.requester, &ask(GROUP_NAME, duration), ct)
        .expect("failed to request")
        .uuid;
    approve(txn, f.approver_a, request, ct).expect("failed to approve");
    assert!(is_memberof(txn, f.requester, f.group));
    request
}

fn is_memberof(txn: &mut Txn<'_>, member: Uuid, group: Uuid) -> bool {
    let entry = txn.internal_search_uuid(member).expect("no such entry");
    let memberof = entry.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(group));
    let direct = entry.attribute_equality(Attribute::DirectMemberOf, &PartialValue::Refer(group));
    assert_eq!(memberof, direct);
    memberof
}

fn status(txn: &mut Txn<'_>, request: Uuid) -> JitAccessStatus {
    let now = txn.get_curtime_odt();
    super::jit_access_get_at(txn, &Identity::from_internal(), request, now)
        .expect("failed to read the request")
        .status
}

fn grant_events(audit_rx: &mut AuditReceiver) -> Vec<AuditEvent> {
    audit_rx
        .drain()
        .into_iter()
        .filter(|event| {
            matches!(
                event.event_type,
                AuditEventType::GrantStarted
                    | AuditEventType::GrantExpired
                    | AuditEventType::GrantRevoked
            )
        })
        .collect()
}

#[qs_test]
async fn test_jit_request_approve_expire(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut audit_rx = server.take_audit_receiver().expect("audit receiver");
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);

    let access = request_as(&mut txn, f.requester, &ask(GROUP_NAME, 1800), ct).expect("request");
    assert_eq!(access.status, JitAccessStatus::Pending);
    assert_eq!(access.duration_seconds, 1800);
    assert_eq!(access.justification, "incident 42");
    assert_eq!(access.valid_until, None);
    assert_eq!(access.group, Some(f.group));
    assert_eq!(access.requester, Some(f.requester));
    // Asking grants nothing.
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    txn.commit().expect("commit");
    let events = audit_rx.drain();
    let created = events
        .iter()
        .find(|event| event.details.action.as_deref() == Some("request_created"))
        .expect("no event for the request");
    assert_eq!(
        created.details.extra.get("group"),
        Some(&f.group.to_string())
    );
    assert!(!format!("{created:?}").contains("incident 42"));

    // The window starts at the approval, not at the request.
    let approved = ct + secs(300);
    let end = approved + secs(1800);
    let mut txn = server.write(approved).await.unwrap();
    approve(&mut txn, f.approver_a, access.uuid, approved).expect("approve");
    assert!(is_memberof(&mut txn, f.requester, f.group));
    // Nested memberships follow, and nothing is written to the group.
    let requester = txn.internal_search_uuid(f.requester).unwrap();
    assert!(requester.attribute_equality(
        Attribute::MemberOf,
        &PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE)
    ));
    let group = txn.internal_search_uuid(f.group).unwrap();
    assert!(!group.attribute_pres(Attribute::Member));
    assert!(!group.attribute_pres(Attribute::TimeBoundedMemberAttr));
    let now = txn.get_curtime_odt();
    let grants = jit_memberships(&mut txn, now).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].until, odt(end));
    assert_eq!(status(&mut txn, access.uuid), JitAccessStatus::Active);
    txn.commit().expect("commit");

    let events = audit_rx.drain();
    let decision = events
        .iter()
        .find(|event| event.details.action.as_deref() == Some("decision_submitted"))
        .expect("no event for the decision");
    assert_eq!(
        decision.details.extra.get("decision").map(String::as_str),
        Some("approve")
    );
    let started = events
        .iter()
        .find(|event| event.event_type == AuditEventType::GrantStarted)
        .expect("no event for the activation");
    assert_eq!(
        started.details.extra.get("approval_request"),
        Some(&access.uuid.to_string())
    );
    assert_eq!(started.details.expires_at, Some(odt(end)));

    // Unrelated writes keep it, and the refresh has nothing to do before the end.
    let mut txn = server.write(end - secs(1)).await.unwrap();
    txn.internal_modify_uuid(
        f.requester,
        &ModifyList::new_purge_and_set(Attribute::DisplayName, Value::new_utf8s("changed")),
    )
    .expect("modify");
    assert!(is_memberof(&mut txn, f.requester, f.group));
    txn.commit().expect("commit");
    let mut read_txn = server.read().await.unwrap();
    assert_eq!(
        read_txn.time_bounded_refresh_needed(end - secs(1)),
        Ok(false)
    );
    assert_eq!(read_txn.time_bounded_refresh_needed(end), Ok(true));
    drop(read_txn);

    let mut txn = server.write(end).await.unwrap();
    txn.refresh_time_bounded_memberships().expect("refresh");
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    assert_eq!(status(&mut txn, access.uuid), JitAccessStatus::Ended);
    txn.commit().expect("commit");
    let events = grant_events(&mut audit_rx);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event_type, AuditEventType::GrantExpired);

    let mut read_txn = server.read().await.unwrap();
    assert_eq!(
        read_txn.time_bounded_refresh_needed(end + secs(60)),
        Ok(false)
    );
    drop(read_txn);

    // Setting the clock back does not bring it back, and it can be asked for again.
    let mut txn = server.write(end + secs(1)).await.unwrap();
    assert_eq!(
        jit_memberships(&mut txn, odt(approved)).unwrap(),
        Vec::new()
    );
    activate(&mut txn, &f, 60, end + secs(1));
}

#[qs_test]
async fn test_jit_request_refusals(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);

    let invalid = |result: Result<JitAccess, OperationError>| {
        assert!(
            matches!(result, Err(OperationError::InvalidAttribute(_))),
            "{result:?}"
        );
    };

    // A high privilege group without a maximum can not be requested. The requester can not
    // read it, so it is reported as missing, exactly as one that does not exist.
    assert_eq!(
        request_as(&mut txn, f.requester, &ask("jit_closed", 60), ct).err(),
        Some(OperationError::NoMatchingEntries)
    );
    assert_eq!(
        request_as(&mut txn, f.requester, &ask("jit_missing", 60), ct).err(),
        Some(OperationError::NoMatchingEntries)
    );
    // Nor through the generic approval endpoint, whoever asks. The same goes for a stored
    // maximum of 0, that an older version accepted.
    let requester = ident(&mut txn, f.requester);
    let details = BTreeMap::from([
        ("duration_seconds".to_string(), "60".to_string()),
        ("justification".to_string(), "why".to_string()),
    ]);
    let jit = ApprovalOperationType::GroupMembershipJustInTime;
    assert!(matches!(
        txn.approval_request_create(&requester, POLICY, &jit, f.closed, &details, ct),
        Err(OperationError::InvalidAttribute(_))
    ));
    // A group that is not high privilege has direct time-bounded grants.
    let plain = group(&mut txn, "jit_plain", f.manager, Some(MAX));
    assert!(matches!(
        txn.approval_request_create(&requester, POLICY, &jit, plain, &details, ct),
        Err(OperationError::InvalidAttribute(_))
    ));

    // Details.
    invalid(request_as(&mut txn, f.requester, &ask(GROUP_NAME, 0), ct));
    for justification in ["", "  ", "two\nlines", &"x".repeat(1025)] {
        let mut create = ask(GROUP_NAME, 60);
        create.justification = justification.to_string();
        invalid(request_as(&mut txn, f.requester, &create, ct));
    }
    let mut extra = details.clone();
    extra.insert("member".to_string(), f.outsider.to_string());
    assert!(matches!(
        txn.approval_request_create(&requester, POLICY, &jit, f.group, &extra, ct),
        Err(OperationError::InvalidAttribute(_))
    ));

    // Only persons, with a read-write session, and only under a policy that covers it.
    let readonly =
        Identity::from_impersonate_entry_readonly(txn.internal_search_uuid(f.requester).unwrap());
    assert_eq!(
        txn.jit_access_request(&readonly, &ask(GROUP_NAME, 60), ct)
            .err(),
        Some(OperationError::AccessDenied)
    );
    for account in [UUID_IDM_ADMIN, UUID_ANONYMOUS] {
        assert_eq!(
            request_as(&mut txn, account, &ask(GROUP_NAME, 60), ct).err(),
            Some(OperationError::AccessDenied)
        );
    }

    // The duration is capped before the approvers see it.
    let access = request_as(&mut txn, f.requester, &ask(GROUP_NAME, u32::MAX), ct).unwrap();
    assert_eq!(access.duration_seconds, MAX);
    // One open request at a time.
    assert_eq!(
        request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct).err(),
        Some(OperationError::AP0003ApprovalNotUsable)
    );
    approve(&mut txn, f.approver_a, access.uuid, ct).unwrap();
    // Not even to renew an active one before its end.
    invalid(request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct));

    // With several policies that name no group, none decides.
    let admin = ident(&mut txn, UUID_IDM_ADMIN);
    txn.approval_policy_create(
        &admin,
        &policy("jit_other", ApprovalPattern::AnyOne, vec![f.approver_b]),
    )
    .unwrap();
    assert_eq!(
        request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 60), ct).err(),
        Some(OperationError::AP0003ApprovalNotUsable)
    );

    // Without one there is nothing to request.
    for name in [POLICY, "jit_other"] {
        txn.approval_policy_enable(&admin, name, false).unwrap();
    }
    assert_eq!(
        request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 60), ct).err(),
        Some(OperationError::AP0003ApprovalNotUsable)
    );
}

/// The existing approver rules hold: no self-approval, not by someone who is no approver, a
/// rejection is final, and the quorum of the policy must be reached.
#[qs_test]
async fn test_jit_decisions(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut audit_rx = server.take_audit_receiver().expect("audit receiver");
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::All);

    // An approver asking for themselves could never be approved under `all`.
    assert_eq!(
        request_as(&mut txn, f.approver_a, &ask(GROUP_NAME, 60), ct).err(),
        Some(OperationError::AP0001ApprovalQuorumUnreachable)
    );

    let request = request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    for who in [f.requester, f.outsider, f.manager, UUID_IDM_ADMIN] {
        assert_eq!(
            approve(&mut txn, who, request, ct),
            Err(OperationError::AccessDenied)
        );
    }
    // Reauthentication is needed, as for any decision.
    let readonly =
        Identity::from_impersonate_entry_readonly(txn.internal_search_uuid(f.approver_a).unwrap());
    assert_eq!(
        txn.approval_request_decision(
            &readonly,
            request,
            ApprovalDecisionRequest {
                action: ApprovalDecisionAction::Approve,
                comment: None
            },
            ct
        ),
        Err(OperationError::AccessDenied)
    );
    approve(&mut txn, f.approver_a, request, ct).unwrap();
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    assert_eq!(status(&mut txn, request), JitAccessStatus::Pending);
    approve(&mut txn, f.approver_b, request, ct + secs(10)).unwrap();
    assert!(is_memberof(&mut txn, f.requester, f.group));
    // The deciding approval starts the window.
    assert_eq!(
        jit_memberships(&mut txn, odt(ct)).unwrap()[0].until,
        odt(ct + secs(70))
    );

    let rejected = request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    decide(
        &mut txn,
        f.approver_a,
        rejected,
        ApprovalDecisionAction::Reject,
        ct,
    )
    .unwrap();
    assert_eq!(status(&mut txn, rejected), JitAccessStatus::Rejected);
    assert_eq!(
        approve(&mut txn, f.approver_b, rejected, ct),
        Err(OperationError::AP0003ApprovalNotUsable)
    );
    assert!(!is_memberof(&mut txn, f.outsider, f.group));

    // A request that was not approved in time can not be approved.
    let late = request_as(&mut txn, f.manager, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    txn.commit().expect("commit");
    assert!(audit_rx.drain().iter().any(|event| {
        event.details.extra.get("decision").map(String::as_str) == Some("reject")
    }));
    let ct = ct + secs(600);
    let mut txn = server.write(ct).await.unwrap();
    assert_eq!(status(&mut txn, late), JitAccessStatus::Expired);
    assert_eq!(
        approve(&mut txn, f.approver_a, late, ct),
        Err(OperationError::AP0003ApprovalNotUsable)
    );
    txn.approval_sweep().unwrap();
    assert_eq!(status(&mut txn, late), JitAccessStatus::Expired);
}

/// What was asked for is checked again when it is approved.
#[qs_test]
async fn test_jit_activation_rechecks(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);

    // A maximum lowered since the request caps the grant.
    let request = request_as(&mut txn, f.requester, &ask(GROUP_NAME, 1800), ct)
        .unwrap()
        .uuid;
    let set_max = |txn: &mut Txn<'_>, max| {
        txn.internal_modify_uuid(
            f.group,
            &ModifyList::new_purge_and_set(Attribute::MaxGrantDuration, Value::Uint32(max)),
        )
        .unwrap()
    };
    set_max(&mut txn, 120);
    approve(&mut txn, f.approver_a, request, ct).unwrap();
    assert_eq!(
        jit_memberships(&mut txn, odt(ct)).unwrap()[0].until,
        odt(ct + secs(120))
    );
    // One raised later does not extend it.
    set_max(&mut txn, MAX);
    assert_eq!(
        jit_memberships(&mut txn, odt(ct)).unwrap()[0].until,
        odt(ct + secs(120))
    );
    txn.commit().expect("commit");

    // A maximum removed since the request refuses the approval, and keeps nothing of it.
    let mut txn = server.write(ct).await.unwrap();
    let request = request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    txn.internal_modify_uuid(f.group, &ModifyList::new_purge(Attribute::MaxGrantDuration))
        .unwrap();
    txn.commit().expect("commit");
    let mut txn = server.write(ct).await.unwrap();
    assert_eq!(
        approve(&mut txn, f.approver_a, request, ct),
        Err(OperationError::AP0003ApprovalNotUsable)
    );
    drop(txn);
    let mut txn = server.write(ct).await.unwrap();
    assert_eq!(status(&mut txn, request), JitAccessStatus::Pending);
    assert!(!is_memberof(&mut txn, f.outsider, f.group));
}

#[qs_test]
async fn test_jit_revoke(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut audit_rx = server.take_audit_receiver().expect("audit receiver");
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);

    // The requester, an approver, an approval admin and whoever may remove members.
    for who in [f.requester, f.approver_b, UUID_IDM_ADMIN, f.manager] {
        let request = activate(&mut txn, &f, 600, ct);

        let outsider = ident(&mut txn, f.outsider);
        assert_eq!(
            txn.jit_access_revoke(&outsider, request),
            Err(OperationError::AccessDenied)
        );
        // Indistinguishable from a request that does not exist.
        assert_eq!(
            txn.jit_access_revoke(&outsider, Uuid::new_v4()),
            Err(OperationError::AccessDenied)
        );
        let readonly =
            Identity::from_impersonate_entry_readonly(txn.internal_search_uuid(who).unwrap());
        assert_eq!(
            txn.jit_access_revoke(&readonly, request),
            Err(OperationError::AccessDenied)
        );
        assert!(is_memberof(&mut txn, f.requester, f.group));

        let who = ident(&mut txn, who);
        txn.jit_access_revoke(&who, request).expect("revoke");
        assert!(!is_memberof(&mut txn, f.requester, f.group));
        assert_eq!(status(&mut txn, request), JitAccessStatus::Revoked);
        // Once.
        assert_eq!(
            txn.jit_access_revoke(&who, request),
            Err(OperationError::AP0003ApprovalNotUsable)
        );
        // It can not be approved or executed back.
        assert_eq!(
            approve(&mut txn, f.approver_b, request, ct),
            Err(OperationError::AP0003ApprovalNotUsable)
        );
        let requester = ident(&mut txn, f.requester);
        assert_eq!(
            txn.approval_request_execute(&requester, request),
            Err(OperationError::AP0003ApprovalNotUsable)
        );
    }

    // A pending request is cancelled, not revoked.
    let request = request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    let requester = ident(&mut txn, f.requester);
    assert_eq!(
        txn.jit_access_revoke(&requester, request),
        Err(OperationError::AP0003ApprovalNotUsable)
    );
    txn.approval_request_cancel(&requester, request).unwrap();
    assert_eq!(status(&mut txn, request), JitAccessStatus::Cancelled);
    assert_eq!(
        approve(&mut txn, f.approver_a, request, ct),
        Err(OperationError::AP0003ApprovalNotUsable)
    );
    txn.commit().expect("commit");

    let events = grant_events(&mut audit_rx);
    assert_eq!(events.len(), 8);
    assert_eq!(
        events
            .iter()
            .filter(|event| event.event_type == AuditEventType::GrantRevoked)
            .count(),
        4
    );
}

/// Nobody can forge or extend a grant by writing attributes, whatever their rights.
#[qs_test]
async fn test_jit_grant_not_forgeable(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let active = activate(&mut txn, &f, 60, ct);
    let pending = request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;

    // Even an access control profile that allows everything on requests is not enough.
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessControlProfile.to_value()
        ),
        (Attribute::Class, EntryClass::AccessControlModify.to_value()),
        (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessControlTargetScope.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::AccessControlReceiverGroup.to_value()
        ),
        (Attribute::Name, Value::new_iname("jit_too_much")),
        (
            Attribute::AcpReceiverGroup,
            Value::ReferN(UUID_IDM_HIGH_PRIVILEGE)
        ),
        (
            Attribute::AcpTargetScope,
            Value::new_json_filter_s("{\"pres\":\"class\"}").expect("filter")
        ),
        (
            Attribute::AcpSearchAttr,
            Value::new_iutf8n(Attribute::Uuid.as_str())
        ),
        (
            Attribute::AcpSearchAttr,
            Value::new_iutf8n(Attribute::Class.as_str())
        ),
        (
            Attribute::AcpModifyPresentAttr,
            Value::new_iutf8n(Attribute::ApprovalGrantUntil.as_str())
        ),
        (
            Attribute::AcpModifyPresentAttr,
            Value::new_iutf8n(Attribute::ApprovalState.as_str())
        ),
        (
            Attribute::AcpModifyRemovedAttr,
            Value::new_iutf8n(Attribute::ApprovalGrantUntil.as_str())
        ),
        (
            Attribute::AcpModifyRemovedAttr,
            Value::new_iutf8n(Attribute::ApprovalState.as_str())
        )
    )])
    .expect("failed to create profile");
    txn.commit().expect("commit");

    let forged = ModifyList::new_list(vec![
        Modify::Purged(Attribute::ApprovalGrantUntil),
        Modify::Present(
            Attribute::ApprovalGrantUntil,
            Value::DateTime(odt(ct + secs(86400))),
        ),
        Modify::Purged(Attribute::ApprovalState),
        Modify::Present(Attribute::ApprovalState, Value::new_iutf8("approved")),
    ]);
    for request in [active, pending] {
        for who in [f.approver_a, f.manager, UUID_IDM_ADMIN, UUID_ADMIN] {
            let mut txn = server.write(ct).await.unwrap();
            let who = ident(&mut txn, who);
            let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(request)));
            let result = txn.impersonate_modify(&filter, &filter, &forged, &who);
            assert!(result.is_err());
            if who.get_uuid() == f.approver_a {
                // The access control profile let this one through to the plugin.
                assert_eq!(result, Err(OperationError::SystemProtectedObject));
            }
        }
    }

    // Should such values be stored anyway, the decision records still decide: a request
    // without them grants nothing, and one with them ends when they say.
    let mut txn = server.write(ct).await.unwrap();
    for request in [active, pending] {
        txn.internal_modify_uuid(request, &forged).unwrap();
    }
    let grants = jit_memberships(&mut txn, odt(ct)).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].request, active);
    assert_eq!(grants[0].until, odt(ct + secs(60)));
    assert!(!is_memberof(&mut txn, f.outsider, f.group));
    txn.refresh_time_bounded_memberships().unwrap();
    assert_eq!(status(&mut txn, pending), JitAccessStatus::Rejected);
    drop(txn);

    // Direct time-bounded grants stay refused on the group.
    let mut txn = server.write(ct).await.unwrap();
    for (who, err) in [
        (
            f.manager,
            OperationError::InvalidAttribute(
                "time-bounded grants are not allowed on high privilege groups".to_string(),
            ),
        ),
        (UUID_ADMIN, OperationError::AccessDenied),
    ] {
        let who = ident(&mut txn, who);
        assert_eq!(
            txn.grant_time_bounded_member(&who, f.group, f.outsider, None, odt(ct + secs(60))),
            Err(err)
        );
    }
}

/// The other ways to write an entry: creating one, a batch modify, and reviving one.
#[qs_test]
async fn test_jit_grant_not_forgeable_otherwise(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let pending = request_as(&mut txn, f.requester, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    let active = activate(
        &mut txn,
        &Fixture {
            requester: f.outsider,
            ..f
        },
        60,
        ct,
    );
    let snapshot = |txn: &mut Txn<'_>, request: Uuid| {
        txn.internal_search_uuid(request)
            .unwrap()
            .get_ava_single_utf8(Attribute::ApprovalQuorumSnapshot)
            .map(str::to_string)
            .expect("snapshot")
    };
    let snapshot = snapshot(&mut txn, pending);
    let decision = txn
        .internal_search(filter!(f_eq(
            Attribute::ApprovalRecordRequest,
            PartialValue::Refer(active)
        )))
        .unwrap()[0]
        .get_ava_single_utf8(Attribute::ApprovalDecision)
        .map(str::to_string)
        .expect("decision");

    // Whoever is high privilege may create and modify all of it, for the access controls.
    let mut profile: EntryInitNew = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessControlProfile.to_value()
        ),
        (Attribute::Class, EntryClass::AccessControlCreate.to_value()),
        (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
        (Attribute::Class, EntryClass::AccessControlModify.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessControlTargetScope.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::AccessControlReceiverGroup.to_value()
        ),
        (Attribute::Name, Value::new_iname("jit_too_much")),
        (
            Attribute::AcpReceiverGroup,
            Value::ReferN(UUID_IDM_HIGH_PRIVILEGE)
        ),
        (
            Attribute::AcpTargetScope,
            Value::new_json_filter_s("{\"pres\":\"class\"}").expect("filter")
        )
    );
    for class in [
        EntryClass::Object,
        EntryClass::ApprovalRequest,
        EntryClass::ApprovalDecisionRecord,
    ] {
        profile.add_ava(Attribute::AcpCreateClass, Value::new_iutf8n(class.into()));
    }
    for attr in [
        Attribute::Class,
        Attribute::Uuid,
        Attribute::ApprovalOperationType,
        Attribute::ApprovalState,
        Attribute::ApprovalTarget,
        Attribute::ApprovalRequestor,
        Attribute::ApprovalQuorumSnapshot,
        Attribute::ApprovalOperationDetails,
        Attribute::ApprovalGrantUntil,
        Attribute::ApprovalRecordRequest,
        Attribute::ApprovalDecision,
    ] {
        profile.add_ava(Attribute::AcpSearchAttr, Value::new_iutf8n(attr.as_str()));
        profile.add_ava(Attribute::AcpCreateAttr, Value::new_iutf8n(attr.as_str()));
        if attr != Attribute::Class && attr != Attribute::Uuid {
            profile.add_ava(
                Attribute::AcpModifyPresentAttr,
                Value::new_iutf8n(attr.as_str()),
            );
        }
    }
    txn.internal_create(vec![profile])
        .expect("failed to create profile");
    txn.commit().expect("commit");

    let until = Value::DateTime(odt(ct + secs(3600)));
    let request: EntryInitNew = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::ApprovalRequest.to_value()),
        (
            Attribute::ApprovalOperationType,
            Value::new_iutf8n("group_membership_just_in_time")
        ),
        (Attribute::ApprovalState, Value::new_iutf8("approved")),
        (Attribute::ApprovalTarget, Value::Refer(f.group)),
        (Attribute::ApprovalRequestor, Value::Refer(f.manager)),
        (
            Attribute::ApprovalQuorumSnapshot,
            Value::new_utf8s(&snapshot)
        ),
        (Attribute::ApprovalGrantUntil, until.clone())
    );
    // An approval of the pending request, copied from one that was given for another.
    let record: EntryInitNew = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (
            Attribute::Class,
            EntryClass::ApprovalDecisionRecord.to_value()
        ),
        (Attribute::ApprovalRecordRequest, Value::Refer(pending)),
        (Attribute::ApprovalDecision, Value::new_utf8s(&decision))
    );
    for entry in [request, record] {
        let mut txn = server.write(ct).await.unwrap();
        let ident = ident(&mut txn, f.approver_a);
        let create = CreateEvent {
            ident,
            entries: vec![entry],
            return_created_uuids: false,
        };
        assert_eq!(
            txn.create(&create),
            Err(OperationError::SystemProtectedObject)
        );
    }

    for request in [active, pending] {
        let mut txn = server.write(ct).await.unwrap();
        let modlist = ModifyList::new_append(Attribute::ApprovalGrantUntil, until.clone())
            .validate(txn.get_schema())
            .expect("modlist");
        let ident = ident(&mut txn, f.approver_a);
        assert_eq!(
            txn.batch_modify(&BatchModifyEvent {
                ident,
                modset: BTreeMap::from([(request, modlist)]),
            }),
            Err(OperationError::SystemProtectedObject)
        );
    }

    // A deleted request, or the policy it needs, does not come back from the recycle bin.
    let mut txn = server.write(ct).await.unwrap();
    let policy = txn
        .internal_search(filter!(f_eq(
            Attribute::ApprovalPolicyName,
            PartialValue::new_iname(POLICY)
        )))
        .unwrap()[0]
        .get_uuid();
    for uuid in [active, policy] {
        txn.internal_delete_uuid(uuid).expect("delete");
    }
    assert!(!is_memberof(&mut txn, f.outsider, f.group));
    txn.commit().expect("commit");
    for uuid in [active, policy] {
        let mut txn = server.write(ct).await.unwrap();
        let admin = ident(&mut txn, UUID_ADMIN);
        let filter = filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)));
        let revive = ReviveRecycledEvent::from_parts(admin, &filter, &txn).expect("revive event");
        assert_eq!(
            txn.revive_recycled(&revive),
            Err(OperationError::SystemProtectedObject)
        );
    }
}

/// Under `any_one` a listed approver may ask, and then needs one of the others.
#[qs_test]
async fn test_jit_approver_requests(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let request = request_as(&mut txn, f.approver_a, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    assert_eq!(
        approve(&mut txn, f.approver_a, request, ct),
        Err(OperationError::AccessDenied)
    );
    assert_eq!(status(&mut txn, request), JitAccessStatus::Pending);
    assert!(!is_memberof(&mut txn, f.approver_a, f.group));
    approve(&mut txn, f.approver_b, request, ct).expect("someone else");
    assert!(is_memberof(&mut txn, f.approver_a, f.group));
}

/// The entry managers of a high privilege group, and only they, set its maximum.
#[qs_test]
async fn test_jit_maximum_access(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let set = ModifyList::new_list(vec![
        Modify::Present(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
        Modify::Purged(Attribute::MaxGrantDuration),
        Modify::Present(Attribute::MaxGrantDuration, Value::Uint32(60)),
    ]);
    let set_as = |txn: &mut Txn<'_>, who: Uuid, group: Uuid| {
        let who = ident(txn, who);
        let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(group)));
        txn.impersonate_modify(&filter, &filter, &set, &who)
    };
    let max_of = |txn: &mut Txn<'_>, group: Uuid| {
        txn.internal_search_uuid(group)
            .unwrap()
            .get_ava_single_uint32(Attribute::MaxGrantDuration)
    };

    for who in [f.requester, f.approver_a, f.outsider, UUID_IDM_ADMIN] {
        let _ = set_as(&mut txn, who, f.closed);
        assert_eq!(max_of(&mut txn, f.closed), None);
    }
    set_as(&mut txn, f.manager, f.closed).expect("the entry manager sets the maximum");
    assert_eq!(max_of(&mut txn, f.closed), Some(60));

    // Built-in groups too, which are otherwise protected. Admin manages system_admins.
    set_as(&mut txn, UUID_ADMIN, UUID_SYSTEM_ADMINS).expect("a built-in group");
    assert_eq!(max_of(&mut txn, UUID_SYSTEM_ADMINS), Some(60));
}

/// Disabling the policy ends what was granted under it, for good.
#[qs_test]
async fn test_jit_policy_disabled_or_deleted(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let admin = ident(&mut txn, UUID_IDM_ADMIN);

    let request = activate(&mut txn, &f, 600, ct);
    txn.approval_policy_enable(&admin, POLICY, false).unwrap();
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    assert_eq!(status(&mut txn, request), JitAccessStatus::Cancelled);
    txn.approval_policy_enable(&admin, POLICY, true).unwrap();
    assert!(!is_memberof(&mut txn, f.requester, f.group));

    let request = activate(&mut txn, &f, 600, ct);
    txn.approval_policy_disable_break_glass(Some(POLICY))
        .unwrap();
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    assert_eq!(status(&mut txn, request), JitAccessStatus::Cancelled);
    txn.approval_policy_enable(&admin, POLICY, true).unwrap();

    activate(&mut txn, &f, 600, ct);
    txn.approval_policy_delete(&admin, POLICY).unwrap();
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    txn.refresh_time_bounded_memberships().unwrap();
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    assert_eq!(super::jit_live_members(&mut txn).unwrap().len(), 0);
}

/// Deleting and reviving the member, or deleting the group, does not make a temporary
/// membership permanent.
#[qs_test]
async fn test_jit_delete_and_revive(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    activate(&mut txn, &f, 600, ct);
    let plain = group(&mut txn, "jit_kept", f.manager, None);
    add_member(&mut txn, plain, f.requester);

    let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(f.requester)));
    txn.delete(&DeleteEvent::new_internal_invalid(filter))
        .expect("delete");
    txn.commit().expect("commit");

    let mut txn = server.write(ct + secs(1)).await.unwrap();
    txn.refresh_time_bounded_memberships().unwrap();
    let admin = ident(&mut txn, UUID_ADMIN);
    let filter = filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(f.requester)));
    let revive = ReviveRecycledEvent::from_parts(admin, &filter, &txn).expect("revive event");
    txn.revive_recycled(&revive).expect("revive");
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    // An ordinary membership is restored, as always.
    assert!(is_memberof(&mut txn, f.requester, plain));
    let group = txn.internal_search_uuid(f.group).unwrap();
    assert!(!group.attribute_equality(Attribute::Member, &PartialValue::Refer(f.requester)));

    activate(&mut txn, &f, 600, ct + secs(1));
    let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(f.group)));
    txn.delete(&DeleteEvent::new_internal_invalid(filter))
        .expect("delete");
    assert!(!is_memberof(&mut txn, f.requester, f.group));
    txn.refresh_time_bounded_memberships().unwrap();
    assert!(super::jit_live_members(&mut txn).unwrap().is_empty());
}

/// Who may read a request.
#[qs_test]
async fn test_jit_read_access(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let request = activate(&mut txn, &f, 600, ct);
    let mut allowed = Vec::new();
    for who in [f.requester, f.approver_b, UUID_IDM_ADMIN] {
        allowed.push(ident(&mut txn, who));
    }
    let outsider = ident(&mut txn, f.outsider);
    let anonymous = ident(&mut txn, UUID_ANONYMOUS);
    txn.commit().expect("commit");

    let mut txn = server.read().await.unwrap();
    for who in allowed {
        let access = txn.jit_access_get(&who, request).expect("get");
        assert_eq!(access.uuid, request);
        assert!(access
            .group_spn
            .is_some_and(|spn| spn.starts_with(GROUP_NAME)));
        let listed = txn.jit_access_list(&who).expect("list");
        assert_eq!(listed.len(), 1);
    }
    for uuid in [request, Uuid::new_v4()] {
        assert_eq!(
            txn.jit_access_get(&outsider, uuid).err(),
            Some(OperationError::AccessDenied)
        );
    }
    assert!(txn.jit_access_list(&outsider).expect("list").is_empty());
    assert_eq!(
        txn.jit_access_list(&anonymous).err(),
        Some(OperationError::AccessDenied)
    );
}

/// The person sees the end of what was approved for them, and nobody else does.
#[qs_test]
async fn test_jit_own_end(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let own = |txn: &mut Txn<'_>, who: Uuid, ct: Duration| {
        let who = ident(txn, who);
        my_access_at(txn, &who, odt(ct))
            .expect("my access")
            .into_iter()
            .filter(|group| group.name == GROUP_NAME || group.name == "idm_high_privilege")
            .map(|group| (group.nested, group.until))
            .collect::<Vec<_>>()
    };

    let no_end: Option<OffsetDateTime> = None;

    // Asking gives nothing.
    request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 600), ct).expect("request");
    activate(&mut txn, &f, 1800, ct);
    assert!(own(&mut txn, f.outsider, ct).is_empty());

    let end = ct + secs(1800);
    let expected = [(true, Some(odt(end))), (false, Some(odt(end)))];
    assert_eq!(own(&mut txn, f.requester, ct), expected);
    // An approver is in the first of these groups for good.
    assert_eq!(own(&mut txn, f.approver_a, ct), [(false, no_end)]);
    // Over is over, also before `memberof` is refreshed.
    assert!(own(&mut txn, f.requester, end).is_empty());

    // A permanent membership wins.
    add_member(&mut txn, f.group, f.requester);
    assert_eq!(
        own(&mut txn, f.requester, ct),
        [(true, no_end), (false, no_end)]
    );
}

/// Outbound provisioning computes memberships itself: it must follow just-in-time ones, and
/// wake up when they end.
#[qs_test]
async fn test_jit_scim_provisioning(server: &QueryServer) {
    use crate::server::scim_provisioning::ScimTargetConfig;
    use std::collections::BTreeSet;

    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    activate(&mut txn, &f, 600, ct);
    txn.commit().expect("commit");

    let target = ScimTargetConfig {
        uuid: Uuid::new_v4(),
        name: "target".to_string(),
        url: Url::parse("https://scim.example.com").expect("url"),
        bearer_token: None,
        scope_groups: BTreeSet::from([f.group]),
        groups: BTreeSet::from([f.group]),
        push_scope_groups: false,
        enabled: true,
        dry_run: false,
        deprovision_delete: false,
        reconcile_interval: secs(3600),
        reconcile_request: None,
        last_success: None,
        last_error: None,
        pending: None,
        switched_at: None,
        has_result: false,
    };
    let mut txn = server.read().await.unwrap();
    let state = txn
        .scim_provisioning_desired_state(&target, ct)
        .expect("desired state");
    assert!(state.users.contains_key(&f.requester));
    assert!(state.groups[&f.group].members.contains(&f.requester));
    assert_eq!(state.next_boundary, Some(ct + secs(600)));
    let state = txn
        .scim_provisioning_desired_state(&target, ct + secs(600))
        .expect("desired state");
    assert!(state.users.is_empty());
}

/// A server that does not know just-in-time access yet, simulated by taking its attributes
/// off the schema. There, an approved request and a policy that names groups do not pass the
/// check that replication applies to what it receives, which makes them conflicts (see
/// `Entry::validate_repl`), and entries without these attributes do. That is why every
/// server must be upgraded first.
#[qs_test]
async fn test_jit_unknown_to_older_schema(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.unwrap();
    let f = setup(&mut txn, ApprovalPattern::AnyOne);
    let admin = ident(&mut txn, UUID_IDM_ADMIN);
    txn.approval_policy_create(
        &admin,
        &ApprovalPolicyCreateRequest {
            target_groups: vec![f.closed],
            ..policy("jit_bound", ApprovalPattern::AnyOne, vec![f.approver_a])
        },
    )
    .unwrap();
    let pending = request_as(&mut txn, f.outsider, &ask(GROUP_NAME, 60), ct)
        .unwrap()
        .uuid;
    let active = activate(&mut txn, &f, 60, ct);
    let mut policy_uuid = |name: &str| {
        txn.internal_search(filter!(f_eq(
            Attribute::ApprovalPolicyName,
            PartialValue::new_iname(name)
        )))
        .unwrap()[0]
            .get_uuid()
    };
    let bound = policy_uuid("jit_bound");
    let unbound = policy_uuid(POLICY);
    let entries: Vec<_> = [pending, unbound, active, bound]
        .into_iter()
        .map(|uuid| txn.internal_search_uuid(uuid).unwrap())
        .collect();
    let passes = |txn: &Txn<'_>| -> Vec<bool> {
        entries
            .iter()
            .map(|entry| {
                let cid = *entry.get_changestate().get_max_cid();
                entry
                    .as_ref()
                    .clone()
                    .invalidate(cid, &cid)
                    .validate(txn.get_schema())
                    .is_ok()
            })
            .collect()
    };
    assert_eq!(passes(&txn), [true, true, true, true]);

    let new = [
        Attribute::ApprovalGrantUntil,
        Attribute::ApprovalGrantEnded,
        Attribute::ApprovalPolicyTarget,
    ];
    let schema = txn.get_schema();
    let mut attributes: Vec<_> = schema.get_attributes().values().cloned().collect();
    attributes.retain(|attribute| !new.contains(&attribute.name));
    let mut classes: Vec<_> = schema.get_classes().values().cloned().collect();
    for class in &mut classes {
        class.systemmay.retain(|attr| !new.contains(attr));
    }
    txn.schema
        .update_attributes(attributes.into_iter())
        .unwrap();
    txn.schema.update_classes(classes.into_iter()).unwrap();
    assert_eq!(passes(&txn), [true, true, false, false]);
}
