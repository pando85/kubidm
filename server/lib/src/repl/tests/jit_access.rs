//! Kubidm: just-in-time privileged access (`server::approval::jit`) across replicas.

use super::stale_memberof::wrong_memberships;
use super::{repl_incremental, repl_initialise};
use crate::audit::{AuditEventType, AuditReceiver};
use crate::prelude::*;
use kubidm_proto::v1::{
    ApprovalDecisionAction, ApprovalDecisionRequest, ApprovalOperationType, ApprovalPattern,
    ApprovalPolicyCreateRequest, ApprovalRequestState, JitAccessRequestCreate, JitAccessStatus,
};
use std::time::Duration;

struct Fixture {
    ct: Duration,
    requester: Uuid,
    approver_a: Uuid,
    approver_b: Uuid,
    group: Uuid,
    /// Pending on both replicas, for 1800 seconds.
    request: Uuid,
}

async fn replicate(from: &QueryServer, to: &QueryServer, ct: Duration) {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    repl_incremental(&mut from_txn, &mut to_txn);
    to_txn.commit().expect("commit");
}

/// Replicate both ways, starting with `a` to `b`, then once more so both have settled.
async fn converge(a: &QueryServer, b: &QueryServer, ct: Duration) {
    replicate(a, b, ct).await;
    replicate(b, a, ct).await;
    refresh(a, ct).await;
    refresh(b, ct).await;
    replicate(a, b, ct).await;
    replicate(b, a, ct).await;
}

async fn refresh(server: &QueryServer, ct: Duration) {
    let mut txn = server.write(ct).await.unwrap();
    txn.approval_sweep().expect("sweep");
    txn.refresh_time_bounded_memberships().expect("refresh");
    txn.commit().expect("commit");
}

fn ident(txn: &mut QueryServerWriteTransaction<'_>, uuid: Uuid) -> Identity {
    Identity::from_impersonate_entry_readwrite(txn.internal_search_uuid(uuid).unwrap())
}

async fn setup(a: &QueryServer, b: &QueryServer, pattern: ApprovalPattern) -> Fixture {
    let ct = duration_from_epoch_now();
    let mut a_txn = a.write(ct).await.unwrap();
    let mut b_txn = b.read().await.unwrap();
    repl_initialise(&mut b_txn, &mut a_txn)
        .and_then(|_| a_txn.commit())
        .expect("initialise");
    drop(b_txn);

    let requester = Uuid::new_v4();
    let approver_a = Uuid::new_v4();
    let approver_b = Uuid::new_v4();
    let group = Uuid::new_v4();
    let mut txn = a.write(ct).await.unwrap();
    for (uuid, name) in [
        (requester, "requester"),
        (approver_a, "approver_a"),
        (approver_b, "approver_b"),
    ] {
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::DisplayName, Value::new_utf8s(name)),
            (Attribute::Uuid, Value::Uuid(uuid))
        )])
        .expect("person");
    }
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
        (Attribute::Name, Value::new_iname("jit_group")),
        (Attribute::Uuid, Value::Uuid(group)),
        (Attribute::MaxGrantDuration, Value::Uint32(3600))
    )])
    .expect("group");
    txn.internal_modify_uuid(
        UUID_IDM_HIGH_PRIVILEGE,
        &ModifyList::new_list(
            [approver_a, approver_b, group]
                .into_iter()
                .map(|uuid| Modify::Present(Attribute::Member, Value::ReferN(uuid)))
                .collect(),
        ),
    )
    .expect("high privilege");
    let admin = ident(&mut txn, UUID_IDM_ADMIN);
    txn.approval_policy_create(
        &admin,
        &ApprovalPolicyCreateRequest {
            name: "jit".to_string(),
            description: None,
            operation_types: vec![ApprovalOperationType::GroupMembershipJustInTime],
            approvers: vec![approver_a, approver_b],
            backup_approvers: vec![],
            pattern,
            timeout_seconds: 600,
            escalation_timeout_seconds: None,
            target_groups: vec![],
        },
    )
    .expect("policy");
    let who = ident(&mut txn, requester);
    let request = txn
        .jit_access_request(
            &who,
            &JitAccessRequestCreate {
                group: "jit_group".to_string(),
                duration_seconds: 1800,
                justification: "why".to_string(),
            },
            ct,
        )
        .expect("request")
        .uuid;
    txn.commit().expect("commit");
    replicate(a, b, ct).await;
    Fixture {
        ct,
        requester,
        approver_a,
        approver_b,
        group,
        request,
    }
}

async fn decide(
    server: &QueryServer,
    f: &Fixture,
    who: Uuid,
    action: ApprovalDecisionAction,
    ct: Duration,
) {
    let mut txn = server.write(ct).await.unwrap();
    let who = ident(&mut txn, who);
    txn.approval_request_decision(
        &who,
        f.request,
        ApprovalDecisionRequest {
            action,
            comment: None,
        },
        ct,
    )
    .expect("decision");
    txn.commit().expect("commit");
}

async fn is_member(server: &QueryServer, f: &Fixture) -> bool {
    let mut txn = server.read().await.unwrap();
    txn.internal_search_uuid(f.requester)
        .unwrap()
        .attribute_equality(Attribute::MemberOf, &PartialValue::Refer(f.group))
}

/// Whether the requester is in the dynamic group `dynamic`, which both entries must agree on.
async fn is_follower(server: &QueryServer, f: &Fixture, dynamic: Uuid) -> bool {
    let mut txn = server.read().await.unwrap();
    let reflected = txn
        .internal_search_uuid(f.requester)
        .unwrap()
        .attribute_equality(Attribute::MemberOf, &PartialValue::Refer(dynamic));
    let listed = txn
        .internal_search_uuid(dynamic)
        .unwrap()
        .attribute_equality(Attribute::DynMember, &PartialValue::Refer(f.requester));
    assert_eq!(listed, reflected);
    listed
}

async fn status(server: &QueryServer, f: &Fixture, ct: Duration) -> JitAccessStatus {
    let mut txn = server.write(ct).await.unwrap();
    let requester = ident(&mut txn, f.requester);
    drop(txn);
    let mut txn = server.read().await.unwrap();
    txn.jit_access_get(&requester, f.request).unwrap().status
}

/// Approved on A: B grants the membership once it hears of it, and each ends it by its own
/// clock while they are partitioned.
#[qs_pair_test]
async fn test_repl_jit_expiry_while_partitioned(server_a: &QueryServer, server_b: &QueryServer) {
    let f = setup(server_a, server_b, ApprovalPattern::AnyOne).await;
    decide(
        server_a,
        &f,
        f.approver_a,
        ApprovalDecisionAction::Approve,
        f.ct,
    )
    .await;
    assert!(is_member(server_a, &f).await);
    assert!(!is_member(server_b, &f).await);
    replicate(server_a, server_b, f.ct).await;
    assert!(is_member(server_b, &f).await);

    let end = f.ct + Duration::from_secs(1800);
    refresh(server_b, end - Duration::from_secs(1)).await;
    assert!(is_member(server_b, &f).await);
    refresh(server_b, end).await;
    assert!(!is_member(server_b, &f).await);
    // A has not heard anything, and ends it too.
    assert!(is_member(server_a, &f).await);
    refresh(server_a, end).await;
    assert!(!is_member(server_a, &f).await);

    converge(server_a, server_b, end + Duration::from_secs(1)).await;
    for server in [server_a, server_b] {
        assert!(!is_member(server, &f).await);
        assert_eq!(
            status(server, &f, end + Duration::from_secs(2)).await,
            JitAccessStatus::Ended
        );
    }
}

/// The group is deleted on A, or goes to the recycle bin on B, which finds that another group has
/// the same name. The member also loses what the parents of the group grant.
async fn group_goes_to_recycle_bin(a: &QueryServer, b: &QueryServer, conflict: bool) {
    let f = setup(a, b, ApprovalPattern::AnyOne).await;
    decide(a, &f, f.approver_a, ApprovalDecisionAction::Approve, f.ct).await;
    replicate(a, b, f.ct).await;
    assert!(is_member(b, &f).await);

    let ct = f.ct + Duration::from_secs(1);
    if conflict {
        let mut txn = b.write(ct).await.unwrap();
        txn.internal_create(vec![super::repl_group(Uuid::new_v4(), "same")])
            .expect("group");
        txn.commit().expect("commit");
    }
    let mut txn = a.write(ct).await.unwrap();
    if conflict {
        let rename = ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname("same"));
        txn.internal_modify_uuid(f.group, &rename).expect("rename");
    } else {
        txn.internal_delete_uuid(f.group).expect("delete");
    }
    txn.commit().expect("commit");

    let ct = ct + Duration::from_secs(1);
    replicate(a, b, ct).await;
    // Nothing else has corrected it.
    assert_eq!(wrong_memberships(b, ct).await, Vec::<String>::new());
    assert!(!super::repl_entry(b, f.requester).await.attribute_equality(
        Attribute::MemberOf,
        &PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE)
    ));
}

#[qs_pair_test]
async fn test_repl_jit_group_deleted(server_a: &QueryServer, server_b: &QueryServer) {
    group_goes_to_recycle_bin(server_a, server_b, false).await;
}

#[qs_pair_test]
async fn test_repl_jit_group_name_conflict(server_a: &QueryServer, server_b: &QueryServer) {
    group_goes_to_recycle_bin(server_a, server_b, true).await;
}

/// A dynamic group whose rule refers to the group follows the membership on each replica: when
/// it is replicated, and when both end it at the same time.
#[qs_pair_test]
async fn test_repl_dynamic_group_follows_jit(server_a: &QueryServer, server_b: &QueryServer) {
    let f = setup(server_a, server_b, ApprovalPattern::AnyOne).await;
    let dynamic = Uuid::new_v4();
    let mut txn = server_a.write(f.ct).await.unwrap();
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Class, EntryClass::DynGroup.to_value()),
        (Attribute::Name, Value::new_iname("jit_followers")),
        (Attribute::Uuid, Value::Uuid(dynamic)),
        (
            Attribute::DynGroupFilter,
            Value::new_json_filter_s(r#"{"eq":["memberof","jit_group"]}"#).expect("rule")
        )
    )])
    .expect("dynamic group");
    txn.commit().expect("commit");
    replicate(server_a, server_b, f.ct).await;

    decide(
        server_a,
        &f,
        f.approver_a,
        ApprovalDecisionAction::Approve,
        f.ct,
    )
    .await;
    assert!(is_follower(server_a, &f, dynamic).await);
    assert!(!is_follower(server_b, &f, dynamic).await);
    replicate(server_a, server_b, f.ct).await;
    assert!(is_follower(server_b, &f, dynamic).await);

    let end = f.ct + Duration::from_secs(1800);
    for server in [server_a, server_b] {
        assert!(is_follower(server, &f, dynamic).await);
        refresh(server, end).await;
        assert!(!is_follower(server, &f, dynamic).await);
    }
    converge(server_a, server_b, end + Duration::from_secs(1)).await;
    for server in [server_a, server_b] {
        assert!(!is_follower(server, &f, dynamic).await);
    }
}

/// A group with `members`.
fn followed_group(name: &str, uuid: Uuid, members: &[Uuid]) -> EntryInitNew {
    let mut entry = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    );
    for member in members {
        entry.add_ava(Attribute::Member, Value::ReferN(*member));
    }
    entry
}

/// A dynamic group with the rule `rule`.
fn following_group(name: &str, uuid: Uuid, rule: &str) -> EntryInitNew {
    let mut entry = followed_group(name, uuid, &[]);
    entry.add_ava(Attribute::Class, EntryClass::DynGroup.to_value());
    entry.add_ava(
        Attribute::DynGroupFilter,
        Value::new_json_filter_s(rule).expect("rule"),
    );
    entry
}

/// A replicated rename or delete of the group that a rule names takes everyone out of the
/// dynamic group, also when the rule excludes the group, and a rename back brings them back.
#[qs_pair_test]
async fn test_repl_dynamic_group_follows_rename_and_delete(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let f = setup(server_a, server_b, ApprovalPattern::AnyOne).await;
    let secs = Duration::from_secs;
    let [outer, nested, within, without] = [(); 4].map(|()| Uuid::new_v4());
    let mut txn = server_a.write(f.ct).await.unwrap();
    txn.internal_create(vec![
        followed_group("followed_nested", nested, &[f.requester]),
        followed_group("followed", outer, &[nested]),
    ])
    .expect("groups");
    txn.internal_create(vec![
        following_group("within", within, r#"{"eq":["memberof","followed"]}"#),
        following_group(
            "without",
            without,
            r#"{"and":[{"eq":["class","person"]},{"andnot":{"eq":["memberof","followed"]}}]}"#,
        ),
    ])
    .expect("dynamic groups");
    txn.commit().expect("commit");
    replicate(server_a, server_b, f.ct).await;
    for server in [server_a, server_b] {
        assert!(is_follower(server, &f, within).await);
        assert!(!is_follower(server, &f, without).await);
    }

    for (at, name, resolves) in [(1, "followed_b", false), (2, "followed", true)] {
        let ct = f.ct + secs(at);
        let mut txn = server_a.write(ct).await.unwrap();
        txn.internal_modify_uuid(
            outer,
            &ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname(name)),
        )
        .expect("rename");
        txn.commit().expect("commit");
        replicate(server_a, server_b, ct).await;
        for (server, replica) in [(server_a, "a"), (server_b, "b")] {
            assert_eq!(
                is_follower(server, &f, within).await,
                resolves,
                "{name} on {replica}"
            );
            assert!(
                !is_follower(server, &f, without).await,
                "{name} on {replica}"
            );
        }
    }

    // Without the nested group the requester is no longer in the outer one, on both.
    let ct = f.ct + secs(3);
    let mut txn = server_a.write(ct).await.unwrap();
    txn.internal_delete_uuid(nested).expect("delete");
    txn.commit().expect("commit");
    replicate(server_a, server_b, ct).await;
    for server in [server_a, server_b] {
        assert!(!is_follower(server, &f, within).await);
        assert!(is_follower(server, &f, without).await);
    }

    let ct = f.ct + secs(4);
    let mut txn = server_a.write(ct).await.unwrap();
    txn.internal_delete_uuid(outer).expect("delete");
    txn.commit().expect("commit");
    replicate(server_a, server_b, ct).await;
    for server in [server_a, server_b] {
        assert!(!is_follower(server, &f, within).await);
        assert!(!is_follower(server, &f, without).await);
    }
}

/// A rule that is replicated before the group that it names is accepted, and matches nobody
/// until the group arrives.
#[qs_pair_test]
async fn test_repl_dynamic_group_before_its_group(server_a: &QueryServer, server_b: &QueryServer) {
    let f = setup(server_a, server_b, ApprovalPattern::AnyOne).await;
    let [within, without] = [(); 2].map(|()| Uuid::new_v4());
    let mut txn = server_a.write(f.ct).await.unwrap();
    txn.internal_create(vec![
        following_group("within", within, r#"{"eq":["memberof","followed"]}"#),
        following_group(
            "without",
            without,
            r#"{"and":[{"eq":["class","person"]},{"andnot":{"eq":["memberof","followed"]}}]}"#,
        ),
    ])
    .expect("dynamic groups");
    txn.commit().expect("commit");
    replicate(server_a, server_b, f.ct).await;
    for server in [server_a, server_b] {
        assert!(!is_follower(server, &f, within).await);
        assert!(!is_follower(server, &f, without).await);
    }

    let ct = f.ct + Duration::from_secs(1);
    let mut txn = server_a.write(ct).await.unwrap();
    txn.internal_create(vec![followed_group(
        "followed",
        Uuid::new_v4(),
        &[f.requester],
    )])
    .expect("group");
    txn.commit().expect("commit");
    replicate(server_a, server_b, ct).await;
    for server in [server_a, server_b] {
        assert!(is_follower(server, &f, within).await);
        assert!(!is_follower(server, &f, without).await);
    }
}

/// Two replicas create a group with the same UUID. The members of the one that loses leave the
/// dynamic groups whose rule names the UUID, which still exists.
#[qs_pair_test]
async fn test_repl_dynamic_group_follows_conflict(server_a: &QueryServer, server_b: &QueryServer) {
    let f = setup(server_a, server_b, ApprovalPattern::AnyOne).await;
    let secs = Duration::from_secs;
    let [group, dynamic] = [(); 2].map(|()| Uuid::new_v4());
    let mut txn = server_a.write(f.ct).await.unwrap();
    txn.internal_create(vec![following_group(
        "within",
        dynamic,
        &format!(r#"{{"eq":["memberof","{group}"]}}"#),
    )])
    .expect("dynamic group");
    txn.commit().expect("commit");
    replicate(server_a, server_b, f.ct).await;

    // The older one wins.
    let mut txn = server_a.write(f.ct + secs(1)).await.unwrap();
    txn.internal_create(vec![followed_group("followed_a", group, &[])])
        .expect("group");
    txn.commit().expect("commit");
    let mut txn = server_b.write(f.ct + secs(2)).await.unwrap();
    txn.internal_create(vec![followed_group("followed_b", group, &[f.requester])])
        .expect("group");
    txn.commit().expect("commit");
    assert!(!is_follower(server_a, &f, dynamic).await);
    assert!(is_follower(server_b, &f, dynamic).await);

    converge(server_a, server_b, f.ct + secs(3)).await;
    for server in [server_a, server_b] {
        assert!(!is_follower(server, &f, dynamic).await);
    }
}

/// Revoked on B while A keeps writing to the request's member: the revocation wins.
#[qs_pair_test]
async fn test_repl_jit_revoke_on_other_replica(server_a: &QueryServer, server_b: &QueryServer) {
    let f = setup(server_a, server_b, ApprovalPattern::AnyOne).await;
    decide(
        server_a,
        &f,
        f.approver_a,
        ApprovalDecisionAction::Approve,
        f.ct,
    )
    .await;
    replicate(server_a, server_b, f.ct).await;

    let ct = f.ct + Duration::from_secs(60);
    let mut txn = server_b.write(ct).await.unwrap();
    let who = ident(&mut txn, f.requester);
    txn.jit_access_revoke(&who, f.request).expect("revoke");
    txn.commit().expect("commit");
    assert!(!is_member(server_b, &f).await);
    assert!(is_member(server_a, &f).await);

    replicate(server_b, server_a, ct).await;
    assert!(!is_member(server_a, &f).await);
    converge(server_a, server_b, ct + Duration::from_secs(1)).await;
    for server in [server_a, server_b] {
        assert!(!is_member(server, &f).await);
        assert_eq!(
            status(server, &f, ct + Duration::from_secs(2)).await,
            JitAccessStatus::Revoked
        );
    }
}

/// Cancelled on B, then approved on A before it heard: the approval is the later write of
/// the request's state, and still grants nothing once they have replicated.
#[qs_pair_test]
async fn test_repl_jit_cancel_beats_later_approval(server_a: &QueryServer, server_b: &QueryServer) {
    let f = setup(server_a, server_b, ApprovalPattern::AnyOne).await;
    let ct = f.ct + Duration::from_secs(10);
    let mut txn = server_b.write(ct).await.unwrap();
    let who = ident(&mut txn, f.requester);
    txn.approval_request_cancel(&who, f.request)
        .expect("cancel");
    txn.commit().expect("commit");

    let ct = f.ct + Duration::from_secs(20);
    decide(
        server_a,
        &f,
        f.approver_a,
        ApprovalDecisionAction::Approve,
        ct,
    )
    .await;
    assert!(is_member(server_a, &f).await);

    replicate(server_a, server_b, ct).await;
    assert!(!is_member(server_b, &f).await);
    replicate(server_b, server_a, ct).await;
    assert!(!is_member(server_a, &f).await);
    converge(server_a, server_b, ct + Duration::from_secs(1)).await;
    for server in [server_a, server_b] {
        assert!(!is_member(server, &f).await);
    }
}

/// One approver rejects on B, and later approves on A before the rejection arrives. Only the
/// first decision of an approver counts, so the membership that A started ends.
#[qs_pair_test]
async fn test_repl_jit_earlier_rejection(server_a: &QueryServer, server_b: &QueryServer) {
    let f = setup(server_a, server_b, ApprovalPattern::All).await;
    decide(
        server_a,
        &f,
        f.approver_a,
        ApprovalDecisionAction::Approve,
        f.ct,
    )
    .await;
    replicate(server_a, server_b, f.ct).await;
    // Approver B rejects on B and, from another session, approves on A.
    let ct = f.ct + Duration::from_secs(10);
    decide(
        server_b,
        &f,
        f.approver_b,
        ApprovalDecisionAction::Reject,
        ct,
    )
    .await;
    let ct = f.ct + Duration::from_secs(20);
    decide(
        server_a,
        &f,
        f.approver_b,
        ApprovalDecisionAction::Approve,
        ct,
    )
    .await;
    assert!(is_member(server_a, &f).await);

    replicate(server_b, server_a, ct).await;
    assert!(!is_member(server_a, &f).await);
    converge(server_a, server_b, ct + Duration::from_secs(1)).await;
    for server in [server_a, server_b] {
        assert!(!is_member(server, &f).await);
        assert_eq!(
            status(server, &f, ct + Duration::from_secs(2)).await,
            JitAccessStatus::Rejected
        );
    }
}

/// The quorum is completed by decisions made on different replicas. Neither replica saw it
/// when deciding, so the sweep starts the membership, with the same end on both.
#[qs_pair_test]
async fn test_repl_jit_quorum_across_replicas(server_a: &QueryServer, server_b: &QueryServer) {
    let f = setup(server_a, server_b, ApprovalPattern::All).await;
    let decided = f.ct + Duration::from_secs(10);
    decide(
        server_a,
        &f,
        f.approver_a,
        ApprovalDecisionAction::Approve,
        f.ct,
    )
    .await;
    decide(
        server_b,
        &f,
        f.approver_b,
        ApprovalDecisionAction::Approve,
        decided,
    )
    .await;
    replicate(server_a, server_b, decided).await;
    replicate(server_b, server_a, decided).await;
    assert!(!is_member(server_a, &f).await);

    // Each sweeps at its own time.
    refresh(server_a, decided + Duration::from_secs(100)).await;
    refresh(server_b, decided + Duration::from_secs(200)).await;
    let ct = decided + Duration::from_secs(201);
    converge(server_a, server_b, ct).await;
    for server in [server_a, server_b] {
        assert!(is_member(server, &f).await);
        let mut txn = server.read().await.unwrap();
        let entry = txn.internal_search_uuid(f.request).unwrap();
        assert_eq!(
            entry.get_ava_single_datetime(Attribute::ApprovalGrantUntil),
            Some(time::OffsetDateTime::UNIX_EPOCH + decided + Duration::from_secs(1800))
        );
    }
}

/// Approved on A just in time, while B, which did not hear of it, timed the request out. The
/// approval was valid, so it holds on both.
#[qs_pair_test]
async fn test_repl_jit_approval_beats_late_timeout(server_a: &QueryServer, server_b: &QueryServer) {
    let f = setup(server_a, server_b, ApprovalPattern::AnyOne).await;
    let ct = f.ct + Duration::from_secs(599);
    decide(
        server_a,
        &f,
        f.approver_a,
        ApprovalDecisionAction::Approve,
        ct,
    )
    .await;
    let ct = f.ct + Duration::from_secs(700);
    refresh(server_b, ct).await;
    converge(server_a, server_b, ct + Duration::from_secs(1)).await;
    for server in [server_a, server_b] {
        assert!(is_member(server, &f).await);
        let mut txn = server.read().await.unwrap();
        let state = txn
            .approval_request_get(&Identity::from_internal(), f.request)
            .unwrap()
            .state;
        assert_eq!(state, ApprovalRequestState::Approved);
    }
}

fn end_events(audit_rx: &mut AuditReceiver) -> Vec<AuditEventType> {
    audit_rx
        .drain()
        .into_iter()
        .map(|event| event.event_type)
        .filter(|event| {
            matches!(
                event,
                AuditEventType::GrantExpired | AuditEventType::GrantRevoked
            )
        })
        .collect()
}

/// Every server reports the end of a membership exactly once, whether it ended it or heard
/// of it.
#[qs_pair_test]
async fn test_repl_jit_end_audited_once(server_a: &QueryServer, server_b: &QueryServer) {
    let mut audit_a = server_a.take_audit_receiver().expect("audit receiver");
    let mut audit_b = server_b.take_audit_receiver().expect("audit receiver");
    let f = setup(server_a, server_b, ApprovalPattern::AnyOne).await;
    let approve = ApprovalDecisionAction::Approve;
    decide(server_a, &f, f.approver_a, approve, f.ct).await;
    converge(server_a, server_b, f.ct).await;
    assert!(end_events(&mut audit_a).is_empty());
    assert!(end_events(&mut audit_b).is_empty());

    // Revoked on B.
    let ct = f.ct + Duration::from_secs(60);
    let mut txn = server_b.write(ct).await.unwrap();
    let who = ident(&mut txn, f.requester);
    txn.jit_access_revoke(&who, f.request).expect("revoke");
    txn.commit().expect("commit");
    converge(server_a, server_b, ct + Duration::from_secs(1)).await;
    converge(server_b, server_a, ct + Duration::from_secs(2)).await;
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(end_events(audit), vec![AuditEventType::GrantRevoked]);
    }

    // Expired: on both, or on B first.
    for b_first in [false, true] {
        let ct = ct + Duration::from_secs(if b_first { 3700 } else { 100 });
        let mut txn = server_a.write(ct).await.unwrap();
        let who = ident(&mut txn, f.requester);
        let request = txn
            .jit_access_request(
                &who,
                &JitAccessRequestCreate {
                    group: "jit_group".to_string(),
                    duration_seconds: 1800,
                    justification: "why".to_string(),
                },
                ct,
            )
            .expect("request")
            .uuid;
        txn.commit().expect("commit");
        let again = Fixture { request, ..f };
        decide(server_a, &again, f.approver_a, approve, ct).await;
        converge(server_a, server_b, ct).await;
        assert!(is_member(server_b, &again).await);

        let end = ct + Duration::from_secs(1800);
        refresh(server_b, end).await;
        if !b_first {
            refresh(server_a, end).await;
        }
        converge(server_b, server_a, end + Duration::from_secs(1)).await;
        converge(server_a, server_b, end + Duration::from_secs(2)).await;
        for audit in [&mut audit_a, &mut audit_b] {
            assert_eq!(end_events(audit), vec![AuditEventType::GrantExpired]);
        }
    }
}

/// So does a server whose content is replaced by a refresh.
#[qs_pair_test]
async fn test_repl_jit_end_audited_on_refresh(server_a: &QueryServer, server_b: &QueryServer) {
    let mut audit_a = server_a.take_audit_receiver().expect("audit receiver");
    let f = setup(server_a, server_b, ApprovalPattern::AnyOne).await;
    decide(
        server_a,
        &f,
        f.approver_a,
        ApprovalDecisionAction::Approve,
        f.ct,
    )
    .await;
    converge(server_a, server_b, f.ct).await;
    let ct = f.ct + Duration::from_secs(60);
    let mut txn = server_b.write(ct).await.unwrap();
    let who = ident(&mut txn, f.requester);
    txn.jit_access_revoke(&who, f.request).expect("revoke");
    txn.commit().expect("commit");

    for expected in [vec![AuditEventType::GrantRevoked], vec![]] {
        let mut a_txn = server_a.write(ct).await.unwrap();
        let mut b_txn = server_b.read().await.unwrap();
        repl_initialise(&mut b_txn, &mut a_txn).expect("refresh");
        a_txn.commit().expect("commit");
        drop(b_txn);
        assert_eq!(end_events(&mut audit_a), expected);
        assert!(!is_member(server_a, &f).await);
    }
}
