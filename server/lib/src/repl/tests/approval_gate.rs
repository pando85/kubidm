//! Kubidm: the approval gate on changes that meet by replication
//! (`server::approval::replicated`). The changes under test are made by people through the
//! built-in access rules. Only the starting state is written internally.

use super::{repl_incremental, repl_initialise};
use crate::audit::AuditReceiver;
use crate::credential::Credential;
use crate::event::{CreateEvent, ModifyEvent};
use crate::prelude::*;
use crate::server::assert::{AssertEvent, AssertOnce, EntryAssertion};
use crate::testkit::{setup_test, TestConfiguration};
use crate::valueset::{ValueSet, ValueSetReferN};
use kubidm_proto::v1::{
    ApprovalDecisionAction, ApprovalDecisionRequest, ApprovalOperationType, ApprovalPattern,
    ApprovalPolicyCreateRequest, JitAccessRequestCreate,
};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;
use time::OffsetDateTime;

/// `idm_admins`: manages groups and the members of `idm_people_admins`.
const ALICE: Uuid = uuid!("a11ce000-0000-4000-8000-000000000001");
/// `idm_group_admins` only: manages the groups that are not high privilege.
const GARY: Uuid = uuid!("a11ce000-0000-4000-8000-000000000002");
/// Approver, and the only one with a credential.
const CAROL: Uuid = uuid!("a11ce000-0000-4000-8000-000000000003");
/// No administrator. Entry manager of the groups below.
const LEAD: Uuid = uuid!("a11ce000-0000-4000-8000-000000000004");
/// No administrators.
const MALLORY: Uuid = uuid!("a11ce000-0000-4000-8000-000000000005");
const VICTIM: Uuid = uuid!("a11ce000-0000-4000-8000-000000000006");
const NESTED: Uuid = uuid!("a11ce000-0000-4000-8000-000000000007");
/// Writes the rules of dynamic groups.
const RITA: Uuid = uuid!("a11ce000-0000-4000-8000-000000000008");

/// Holds INNER, which holds NESTED.
const TEAM: Uuid = uuid!("a11ce000-0000-4000-8000-000000000011");
const INNER: Uuid = uuid!("a11ce000-0000-4000-8000-000000000012");
const STAFF: Uuid = uuid!("a11ce000-0000-4000-8000-000000000013");
const DYN_1: Uuid = uuid!("a11ce000-0000-4000-8000-000000000021");
const MIGRATION: Uuid = uuid!("a11ce000-0000-4000-8000-000000000031");

const GATE: ApprovalOperationType = ApprovalOperationType::GroupMembershipHighPrivilege;
const SEC: fn(u64) -> Duration = Duration::from_secs;

fn person(name: &str, uuid: Uuid) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )
}

fn group(name: &str, uuid: Uuid, members: &[Uuid]) -> EntryInitNew {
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

fn add(member: Uuid) -> ModifyList<ModifyInvalid> {
    ModifyList::new_append(Attribute::Member, Value::ReferN(member))
}

fn remove(member: Uuid) -> ModifyList<ModifyInvalid> {
    ModifyList::new_remove(Attribute::Member, PartialValue::Refer(member))
}

fn ident(txn: &mut QueryServerWriteTransaction<'_>, who: Uuid) -> Identity {
    let entry = txn.internal_search_uuid(who).expect("no such person");
    Identity::from_impersonate_entry_readwrite(entry)
}

/// `who` changes `target`, through the access rules and as an external change. An operation
/// that matches no entry is an error here.
fn modify_txn(
    txn: &mut QueryServerWriteTransaction<'_>,
    who: Uuid,
    target: Uuid,
    change: ModifyList<ModifyInvalid>,
) -> Result<(), OperationError> {
    let who = ident(txn, who);
    assert!(!who.is_internal());
    txn.modify(&ModifyEvent::new_impersonate_identity(
        who,
        filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(target))),
        change,
    ))
}

async fn modify(
    server: &QueryServer,
    ct: Duration,
    who: Uuid,
    target: Uuid,
    change: ModifyList<ModifyInvalid>,
) -> Result<(), OperationError> {
    let mut txn = server.write(ct).await.unwrap();
    modify_txn(&mut txn, who, target, change)?;
    txn.commit()
}

async fn replicate(from: &QueryServer, to: &QueryServer, ct: Duration) {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    repl_incremental(&mut from_txn, &mut to_txn);
    to_txn.commit().expect("commit");
}

/// Several rounds between all of them, so that nothing is left to replicate.
async fn converge(servers: &[&QueryServer], ct: Duration) {
    for _ in 0..3 {
        for from in servers {
            for to in servers {
                if !std::ptr::eq(*from, *to) {
                    replicate(from, to, ct).await;
                }
            }
        }
    }
}

async fn is_in(server: &QueryServer, who: Uuid, group: Uuid) -> bool {
    let mut txn = server.read().await.unwrap();
    txn.internal_search_uuid(who)
        .expect("entry")
        .attribute_equality(Attribute::MemberOf, &PartialValue::Refer(group))
}

async fn execute(server: &QueryServer, ct: Duration, request: Uuid) -> Result<(), OperationError> {
    execute_as(server, ct, ALICE, request).await
}

async fn execute_as(
    server: &QueryServer,
    ct: Duration,
    who: Uuid,
    request: Uuid,
) -> Result<(), OperationError> {
    let mut txn = server.write(ct).await.unwrap();
    let who = ident(&mut txn, who);
    txn.approval_request_execute(&who, request)?;
    txn.commit()
}

/// The `member_rejected` events, as group and member.
fn rejections(rx: &mut AuditReceiver) -> Vec<(String, String)> {
    rx.drain()
        .into_iter()
        .map(|event| serde_json::to_value(&event).expect("json"))
        .filter(|event| event["details"]["action"] == "member_rejected")
        .map(|event| {
            let detail = |name: &str| {
                event["details"]["extra"][name]
                    .as_str()
                    .or_else(|| event["details"][name].as_str())
                    .unwrap_or_else(|| panic!("{name} missing in {event}"))
                    .to_string()
            };
            assert!(detail("remedy").contains("approval request create"));
            (detail("group"), detail("member"))
        })
        .collect()
}

fn rejection(group: Uuid, member: Uuid) -> (String, String) {
    (group.to_string(), member.to_string())
}

async fn members(server: &QueryServer, group: Uuid) -> BTreeSet<Uuid> {
    let mut txn = server.read().await.unwrap();
    txn.internal_search_uuid(group)
        .expect("group")
        .get_ava_refer(Attribute::Member)
        .cloned()
        .unwrap_or_default()
}

/// The members of `group` and the change that wrote them.
async fn member_state(
    server: &QueryServer,
    group: Uuid,
) -> (BTreeSet<Uuid>, Option<crate::repl::cid::Cid>) {
    let mut txn = server.read().await.unwrap();
    let entry = txn.internal_search_uuid(group).expect("group");
    let change = entry
        .get_changestate()
        .get_attr_cid(&Attribute::Member)
        .copied();
    drop(txn);
    (members(server, group).await, change)
}

async fn set_password(server: &QueryServer, ct: Duration, account: Uuid) {
    let credential = Credential::new_password_only(
        &kubidm_lib_crypto::CryptoPolicy::minimum(),
        "a password for the gate tests",
        OffsetDateTime::UNIX_EPOCH,
    )
    .expect("credential");
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_modify_uuid(
        account,
        &ModifyList::new_purge_and_set(
            Attribute::PrimaryCredential,
            Value::new_credential("primary", credential),
        ),
    )
    .expect("credential");
    txn.commit().expect("commit");
}

/// The people and groups above on every server, with the gate on, but no credentials.
async fn setup_without_credentials(servers: &[&QueryServer]) -> Duration {
    let ct = duration_from_epoch_now();
    let (first, others) = servers.split_first().expect("servers");
    for other in others {
        let mut from = first.read().await.unwrap();
        let mut to = other.write(ct).await.unwrap();
        repl_initialise(&mut from, &mut to)
            .and_then(|_| to.commit())
            .expect("initialise");
    }

    let mut txn = first.write(ct).await.unwrap();
    txn.internal_create(vec![
        person("alice", ALICE),
        person("gary", GARY),
        person("carol", CAROL),
        person("lead", LEAD),
        person("mallory", MALLORY),
        person("victim", VICTIM),
        person("nested", NESTED),
        person("rita", RITA),
    ])
    .expect("people");
    let mut team = group("team", TEAM, &[INNER]);
    let mut staff = group("staff", STAFF, &[]);
    let mut inner = group("inner", INNER, &[NESTED]);
    for entry in [&mut inner, &mut team, &mut staff] {
        entry.add_ava(Attribute::EntryManagedBy, Value::Refer(LEAD));
    }
    // Not INNER: a migration file can't change a group with this class.
    for entry in [&mut team, &mut staff] {
        entry.add_ava(Attribute::Class, EntryClass::TimeBoundedGrant.to_value());
        entry.add_ava(Attribute::MaxGrantDuration, Value::Uint32(3600));
    }
    txn.internal_create(vec![inner, team, staff])
        .expect("groups");
    for (role, who) in [
        (UUID_IDM_ADMINS, ALICE),
        (UUID_IDM_GROUP_ADMINS, GARY),
        (UUID_IDM_APPROVAL_ADMINS, CAROL),
        (UUID_IDM_DYNGROUP_ADMINS, RITA),
        (UUID_IDM_SERVICE_DESK, RITA),
        (UUID_IDM_PEOPLE_PII_READ, RITA),
    ] {
        txn.internal_modify_uuid(role, &add(who)).expect("role");
    }
    let admin = ident(&mut txn, CAROL);
    for (name, operation) in [
        ("gate", GATE),
        ("jit", ApprovalOperationType::GroupMembershipJustInTime),
    ] {
        txn.approval_policy_create(
            &admin,
            &ApprovalPolicyCreateRequest {
                name: name.to_string(),
                description: None,
                operation_types: vec![operation],
                approvers: vec![CAROL],
                backup_approvers: vec![],
                pattern: ApprovalPattern::AnyOne,
                timeout_seconds: 120,
                escalation_timeout_seconds: None,
                target_groups: vec![],
            },
        )
        .expect("policy");
    }
    txn.commit().expect("commit");
    converge(servers, ct).await;
    ct
}

/// The same, and CAROL can sign in.
async fn setup(servers: &[&QueryServer]) -> Duration {
    let ct = setup_without_credentials(servers).await;
    set_password(servers[0], ct, CAROL).await;
    converge(servers, ct).await;
    ct
}

async fn decide(server: &QueryServer, ct: Duration, request: Uuid) {
    let mut txn = server.write(ct).await.unwrap();
    let carol = ident(&mut txn, CAROL);
    txn.approval_request_decision(
        &carol,
        request,
        ApprovalDecisionRequest {
            action: ApprovalDecisionAction::Approve,
            comment: None,
        },
        ct,
    )
    .expect("approve");
    txn.commit().expect("commit");
}

/// `who` asks to add `member` to `target`.
async fn filed(server: &QueryServer, ct: Duration, who: Uuid, target: Uuid, member: Uuid) -> Uuid {
    let mut txn = server.write(ct).await.unwrap();
    let who = ident(&mut txn, who);
    let request = txn
        .approval_request_create(
            &who,
            "gate",
            &GATE,
            target,
            &BTreeMap::from([("member".to_string(), member.to_string())]),
            ct,
        )
        .expect("request");
    txn.commit().expect("commit");
    request
}

/// The same, and CAROL approves.
async fn approved_for(
    server: &QueryServer,
    ct: Duration,
    who: Uuid,
    target: Uuid,
    member: Uuid,
) -> Uuid {
    let request = filed(server, ct, who, target, member).await;
    decide(server, ct, request).await;
    request
}

async fn approved(server: &QueryServer, ct: Duration, member: Uuid) -> Uuid {
    approved_for(server, ct, ALICE, UUID_IDM_PEOPLE_ADMINS, member).await
}

/// The approved nesting is there and complete, and `who` is not in it.
async fn assert_only_approved(server: &QueryServer, who: Uuid) {
    assert_eq!(members(server, TEAM).await, BTreeSet::from([INNER]));
    assert_eq!(members(server, INNER).await, BTreeSet::from([NESTED]));
    assert!(members(server, UUID_IDM_PEOPLE_ADMINS)
        .await
        .contains(&TEAM));
    assert!(is_in(server, NESTED, UUID_IDM_PEOPLE_ADMINS).await);
    assert!(!is_in(server, who, UUID_IDM_PEOPLE_ADMINS).await);
    assert!(!is_in(server, who, UUID_IDM_HIGH_PRIVILEGE).await);
}

/// An approved nesting is executed on A, while `who` adds MALLORY to `into` on B.
async fn nesting(a: &QueryServer, b: &QueryServer, who: Uuid, into: Uuid, b_first: bool) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = setup(&[a, b]).await;
    let request = approved(a, ct, TEAM).await;
    converge(&[a, b], ct).await;

    let (at_a, at_b) = if b_first { (20, 10) } else { (10, 20) };
    execute(a, ct + SEC(at_a), request).await.expect("execute");
    modify(b, ct + SEC(at_b), who, into, add(MALLORY))
        .await
        .expect("add");
    converge(&[a, b], ct + SEC(30)).await;

    for server in [a, b] {
        assert_only_approved(server, MALLORY).await;
        // As if the nesting had come first.
        assert_eq!(
            modify(server, ct + SEC(31), LEAD, TEAM, add(MALLORY)).await,
            Err(OperationError::AP0002ApprovalRequired)
        );
    }
    // The server where they met said so, once.
    assert_eq!(rejections(&mut audit_b), vec![rejection(into, MALLORY)]);
    assert_eq!(rejections(&mut audit_a), vec![]);
    // And it is over.
    let settled = member_state(a, into).await;
    assert_eq!(member_state(b, into).await, settled);
    converge(&[a, b], ct + SEC(40)).await;
    for server in [a, b] {
        assert_eq!(member_state(server, into).await, settled);
    }
    assert_eq!(rejections(&mut audit_a), vec![]);
    assert_eq!(rejections(&mut audit_b), vec![]);

    // What the log says to do works, and stays.
    let request = approved_for(b, ct + SEC(50), LEAD, into, MALLORY).await;
    execute_as(b, ct + SEC(51), LEAD, request)
        .await
        .expect("execute");
    converge(&[a, b], ct + SEC(52)).await;
    for server in [a, b] {
        assert!(members(server, into).await.contains(&MALLORY));
        assert!(is_in(server, MALLORY, UUID_IDM_PEOPLE_ADMINS).await);
    }
    assert_eq!(rejections(&mut audit_a), vec![]);
    assert_eq!(rejections(&mut audit_b), vec![]);
}

#[qs_pair_test]
async fn test_repl_gate_entry_manager(a: &QueryServer, b: &QueryServer) {
    nesting(a, b, LEAD, TEAM, false).await;
}

#[qs_pair_test]
async fn test_repl_gate_entry_manager_first(a: &QueryServer, b: &QueryServer) {
    nesting(a, b, LEAD, TEAM, true).await;
}

#[qs_pair_test]
async fn test_repl_gate_group_admin(a: &QueryServer, b: &QueryServer) {
    nesting(a, b, GARY, TEAM, false).await;
}

#[qs_pair_test]
async fn test_repl_gate_requester(a: &QueryServer, b: &QueryServer) {
    nesting(a, b, ALICE, TEAM, false).await;
}

/// In a group that is nested in the approved one.
#[qs_pair_test]
async fn test_repl_gate_nested_group(a: &QueryServer, b: &QueryServer) {
    nesting(a, b, GARY, INNER, false).await;
}

/// The nesting ended, and is approved again on A. That every server knows the first approval
/// doesn't matter.
#[qs_pair_test]
async fn test_repl_gate_approved_again(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let first = approved(a, ct, TEAM).await;
    execute(a, ct + SEC(1), first).await.expect("execute");
    modify(a, ct + SEC(2), ALICE, UUID_IDM_PEOPLE_ADMINS, remove(TEAM))
        .await
        .expect("remove");
    let again = approved(a, ct + SEC(3), TEAM).await;
    converge(&[a, b], ct + SEC(4)).await;
    execute(a, ct + SEC(5), again).await.expect("execute");
    modify(b, ct + SEC(6), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");
    converge(&[a, b], ct + SEC(7)).await;
    for server in [a, b] {
        assert_only_approved(server, MALLORY).await;
    }
}

/// The nesting ended on A, and a newer list of members from B brings it back.
#[qs_pair_test]
async fn test_repl_gate_nesting_returns(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let request = approved(a, ct, TEAM).await;
    let other = approved(a, ct, VICTIM).await;
    execute(a, ct + SEC(1), request).await.expect("execute");
    converge(&[a, b], ct + SEC(2)).await;
    modify(a, ct + SEC(3), ALICE, UUID_IDM_PEOPLE_ADMINS, remove(TEAM))
        .await
        .expect("remove");
    modify(a, ct + SEC(4), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");
    execute(b, ct + SEC(5), other).await.expect("execute");
    converge(&[a, b], ct + SEC(6)).await;
    for server in [a, b] {
        assert_only_approved(server, MALLORY).await;
        assert!(is_in(server, VICTIM, UUID_IDM_PEOPLE_ADMINS).await);
    }
}

/// B does not hear of the approval or the execution before the time for the request is up there,
/// or before the requester cancels it there. The later state doesn't undo that it was executed.
async fn ended_elsewhere(a: &QueryServer, b: &QueryServer, cancel: bool, b_first: bool) {
    let ct = setup(&[a, b]).await;
    let request = filed(a, ct, ALICE, UUID_IDM_PEOPLE_ADMINS, TEAM).await;
    converge(&[a, b], ct).await;
    decide(a, ct + SEC(1), request).await;
    execute(a, ct + SEC(2), request).await.expect("execute");

    let later = ct + SEC(200);
    let mut txn = b.write(later).await.unwrap();
    if cancel {
        let alice = ident(&mut txn, ALICE);
        txn.approval_request_cancel(&alice, request)
            .expect("cancel");
    } else {
        assert_eq!(txn.approval_sweep(), Ok(1));
    }
    txn.commit().expect("commit");
    modify(b, later + SEC(1), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");
    let order = if b_first { [b, a] } else { [a, b] };
    converge(&order, later + SEC(2)).await;
    for server in [a, b] {
        assert_only_approved(server, MALLORY).await;
        let mut txn = server.read().await.unwrap();
        assert!(txn
            .internal_search_uuid(request)
            .expect("request")
            .attribute_equality(
                Attribute::ApprovalState,
                &PartialValue::new_iutf8("consumed")
            ));
    }
}

#[qs_pair_test]
async fn test_repl_gate_expired_elsewhere(a: &QueryServer, b: &QueryServer) {
    ended_elsewhere(a, b, false, false).await;
}

#[qs_pair_test]
async fn test_repl_gate_expired_elsewhere_first(a: &QueryServer, b: &QueryServer) {
    ended_elsewhere(a, b, false, true).await;
}

#[qs_pair_test]
async fn test_repl_gate_cancelled_elsewhere(a: &QueryServer, b: &QueryServer) {
    ended_elsewhere(a, b, true, false).await;
}

/// Both servers pull at the same moment, so both take the member out.
#[qs_pair_test]
async fn test_repl_gate_both_correct(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = setup(&[a, b]).await;
    let request = approved(a, ct, TEAM).await;
    converge(&[a, b], ct).await;
    execute(a, ct + SEC(1), request).await.expect("execute");
    modify(b, ct + SEC(2), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");

    let mut changes = Vec::new();
    for (from, to) in [(b, a), (a, b)] {
        let mut txn = to.write(ct + SEC(3)).await.unwrap();
        let state = txn.consumer_get_state().expect("state");
        drop(txn);
        let mut txn = from.read().await.unwrap();
        changes.push((to, txn.supplier_provide_changes(state).expect("changes")));
    }
    for (to, changes) in changes {
        let mut txn = to.write(ct + SEC(3)).await.unwrap();
        txn.consumer_apply_changes(changes).expect("apply");
        txn.commit().expect("commit");
    }
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(rejections(audit), vec![rejection(TEAM, MALLORY)]);
    }

    converge(&[a, b], ct + SEC(4)).await;
    let settled = member_state(a, TEAM).await;
    converge(&[a, b], ct + SEC(5)).await;
    for server in [a, b] {
        assert_only_approved(server, MALLORY).await;
        assert_eq!(member_state(server, TEAM).await, settled);
    }
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(rejections(audit), vec![]);
    }
}

/// A dynamic group can't be approved, because its rule decides who is in it.
#[qs_pair_test]
async fn test_repl_gate_dynamic_group(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let mut dynamic = group("dyn_1", DYN_1, &[]);
    dynamic.add_ava(Attribute::Class, EntryClass::DynGroup.to_value());
    dynamic.add_ava(
        Attribute::DynGroupFilter,
        Value::new_json_filter_s(r#"{"eq":["displayname","mallory"]}"#).expect("rule"),
    );
    let mut txn = a.write(ct).await.unwrap();
    let rita = ident(&mut txn, RITA);
    txn.create(&CreateEvent::new_impersonate_identity(rita, vec![dynamic]))
        .expect("dynamic group");
    txn.commit().expect("commit");
    let request = approved(a, ct, TEAM).await;
    converge(&[a, b], ct).await;
    assert!(is_in(b, MALLORY, DYN_1).await);

    execute(a, ct + SEC(1), request).await.expect("execute");
    modify(b, ct + SEC(2), GARY, TEAM, add(DYN_1))
        .await
        .expect("nest");
    converge(&[a, b], ct + SEC(3)).await;
    for server in [a, b] {
        assert_only_approved(server, MALLORY).await;
        assert!(is_in(server, MALLORY, DYN_1).await);
    }
}

/// Approvals on both servers for the same group are both kept.
#[qs_pair_test]
async fn test_repl_gate_keeps_approved(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = setup(&[a, b]).await;
    // STAFF is approved for one high privilege group on A, and INNER with it in TEAM on B.
    let staff = approved(a, ct, STAFF).await;
    let team = approved(a, ct, TEAM).await;
    let person = approved(a, ct, VICTIM).await;
    converge(&[a, b], ct).await;
    execute(a, ct + SEC(1), team).await.expect("execute");
    converge(&[a, b], ct + SEC(2)).await;
    // TEAM is high privilege on both now. Each server adds to it with an approval.
    let mallory = approved_for(b, ct + SEC(3), LEAD, TEAM, MALLORY).await;
    execute_as(b, ct + SEC(4), LEAD, mallory)
        .await
        .expect("execute");
    execute(a, ct + SEC(5), staff).await.expect("execute");
    converge(&[a, b], ct + SEC(6)).await;
    execute(b, ct + SEC(7), person).await.expect("execute");
    converge(&[a, b], ct + SEC(8)).await;
    for server in [a, b] {
        assert_eq!(
            members(server, TEAM).await,
            BTreeSet::from([INNER, MALLORY])
        );
        for who in [MALLORY, NESTED, VICTIM, TEAM, STAFF] {
            assert!(is_in(server, who, UUID_IDM_PEOPLE_ADMINS).await);
        }
    }
    assert_eq!(rejections(&mut audit_a), vec![]);
    assert_eq!(rejections(&mut audit_b), vec![]);
}

/// A member from before servers took members out is reported, and kept.
#[qs_pair_test]
async fn test_repl_gate_keeps_older(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = setup(&[a, b]).await;
    let request = approved(a, ct, TEAM).await;
    execute(a, ct + SEC(1), request).await.expect("execute");
    // Both halves are on A already.
    let mut txn = a.write(ct + SEC(2)).await.unwrap();
    txn.internal_modify_uuid(TEAM, &add(MALLORY)).expect("add");
    txn.commit().expect("commit");
    // B gets both of them at once.
    converge(&[a, b], ct + SEC(3)).await;
    // Later changes to the group, and a refresh, don't take it out either.
    let mut txn = b.write(ct + SEC(4)).await.unwrap();
    txn.internal_modify_uuid(TEAM, &remove(INNER))
        .expect("remove");
    txn.commit().expect("commit");
    converge(&[a, b], ct + SEC(5)).await;
    let mut from = a.read().await.unwrap();
    let mut to = b.write(ct + SEC(6)).await.unwrap();
    repl_initialise(&mut from, &mut to)
        .and_then(|_| to.commit())
        .expect("refresh");
    drop(from);
    for server in [a, b] {
        assert_eq!(members(server, TEAM).await, BTreeSet::from([MALLORY]));
        let mut txn = server.write(ct + SEC(7)).await.unwrap();
        txn.approval_gate_report_unapproved().expect("report");
        txn.commit().expect("commit");
        assert_eq!(members(server, TEAM).await, BTreeSet::from([MALLORY]));
        assert!(is_in(server, MALLORY, UUID_IDM_PEOPLE_ADMINS).await);
    }
    assert_eq!(rejections(&mut audit_a), vec![]);
    assert_eq!(rejections(&mut audit_b), vec![]);
}

/// A member that a migration file adds on B has no approval, and needs none.
#[qs_pair_test]
async fn test_repl_gate_keeps_migration(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let request = approved(a, ct, TEAM).await;
    converge(&[a, b], ct).await;
    execute(a, ct + SEC(1), request).await.expect("execute");
    let mut txn = b.write(ct + SEC(2)).await.unwrap();
    let mut wanted = ValueSetReferN::new(NESTED);
    wanted.insert_checked(Value::Refer(MALLORY)).expect("value");
    txn.assert(AssertEvent {
        ident: Identity::migration(),
        asserts: vec![EntryAssertion::Present {
            target: INNER,
            attrs: BTreeMap::from([(Attribute::Member, Some(wanted as ValueSet))]),
        }],
        once: AssertOnce::Yes {
            id: MIGRATION,
            nonce: Default::default(),
        },
    })
    .expect("migration");
    txn.commit().expect("commit");
    assert!(members(b, INNER).await.contains(&MALLORY));
    converge(&[a, b], ct + SEC(3)).await;
    for server in [a, b] {
        assert_eq!(
            members(server, INNER).await,
            BTreeSet::from([NESTED, MALLORY])
        );
        assert!(is_in(server, MALLORY, UUID_IDM_PEOPLE_ADMINS).await);
    }
}

/// The server's own migrations add built-in entries, which need no approval.
#[qs_pair_test]
async fn test_repl_gate_keeps_builtin(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let request = approved(a, ct, TEAM).await;
    converge(&[a, b], ct).await;
    execute(a, ct + SEC(1), request).await.expect("execute");
    let mut txn = b.write(ct + SEC(2)).await.unwrap();
    txn.internal_modify_uuid(TEAM, &add(UUID_IDM_ADMIN))
        .expect("add");
    txn.commit().expect("commit");
    converge(&[a, b], ct + SEC(3)).await;
    for server in [a, b] {
        assert!(members(server, TEAM).await.contains(&UUID_IDM_ADMIN));
    }
}

/// While the policy is off on B, by an administrator or with the recovery command, members need
/// no approval there. They stay when it is on again.
async fn policy_off(a: &QueryServer, b: &QueryServer, break_glass: bool, on_again: bool) {
    let ct = setup(&[a, b]).await;
    let request = approved(a, ct, TEAM).await;
    converge(&[a, b], ct).await;
    execute(a, ct + SEC(1), request).await.expect("execute");

    let mut txn = b.write(ct + SEC(2)).await.unwrap();
    let carol = ident(&mut txn, CAROL);
    if break_glass {
        txn.approval_policy_disable_break_glass(Some("gate"))
            .expect("disable");
    } else {
        txn.approval_policy_enable(&carol, "gate", false)
            .expect("disable");
    }
    txn.commit().expect("commit");
    modify(b, ct + SEC(3), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");
    modify(b, ct + SEC(3), ALICE, UUID_IDM_GROUP_ADMINS, add(VICTIM))
        .await
        .expect("add");
    if on_again {
        let mut txn = b.write(ct + SEC(4)).await.unwrap();
        txn.approval_policy_enable(&carol, "gate", true)
            .expect("enable");
        txn.commit().expect("commit");
    }
    converge(&[a, b], ct + SEC(5)).await;
    for server in [a, b] {
        assert!(members(server, TEAM).await.contains(&MALLORY));
        assert!(is_in(server, MALLORY, UUID_IDM_PEOPLE_ADMINS).await);
        assert!(members(server, UUID_IDM_GROUP_ADMINS)
            .await
            .contains(&VICTIM));
    }
}

#[qs_pair_test]
async fn test_repl_gate_keeps_policy_off(a: &QueryServer, b: &QueryServer) {
    policy_off(a, b, false, false).await;
}

#[qs_pair_test]
async fn test_repl_gate_keeps_policy_off_and_on(a: &QueryServer, b: &QueryServer) {
    policy_off(a, b, false, true).await;
}

#[qs_pair_test]
async fn test_repl_gate_keeps_break_glass(a: &QueryServer, b: &QueryServer) {
    policy_off(a, b, true, false).await;
}

/// A just-in-time membership has an approval of its own kind. It stays, while a member without
/// any is taken out. A time-bounded grant grants nothing in a high privilege group.
#[qs_pair_test]
async fn test_repl_gate_keeps_just_in_time(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let mut txn = a.write(ct).await.unwrap();
    txn.internal_modify_uuid(
        UUID_IDM_PEOPLE_ADMINS,
        &ModifyList::new_list(vec![
            Modify::Present(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
            Modify::Present(Attribute::MaxGrantDuration, Value::Uint32(3600)),
        ]),
    )
    .expect("requestable");
    txn.commit().expect("commit");
    let team = approved(a, ct, TEAM).await;
    execute(a, ct + SEC(1), team).await.expect("execute");
    let staff = approved(a, ct + SEC(1), STAFF).await;
    converge(&[a, b], ct + SEC(2)).await;

    execute(a, ct + SEC(3), staff).await.expect("execute");
    let mut txn = b.write(ct + SEC(4)).await.unwrap();
    let victim = ident(&mut txn, VICTIM);
    let request = txn
        .jit_access_request(
            &victim,
            &JitAccessRequestCreate {
                group: "team".to_string(),
                duration_seconds: 1800,
                justification: "why".to_string(),
            },
            ct + SEC(4),
        )
        .expect("request")
        .uuid;
    txn.commit().expect("commit");
    decide(b, ct + SEC(5), request).await;
    assert!(is_in(b, VICTIM, UUID_IDM_PEOPLE_ADMINS).await);
    modify(b, ct + SEC(6), LEAD, STAFF, add(MALLORY))
        .await
        .expect("add");
    let mut txn = b.write(ct + SEC(7)).await.unwrap();
    let lead = ident(&mut txn, LEAD);
    let until = OffsetDateTime::UNIX_EPOCH + ct + SEC(1800);
    txn.grant_time_bounded_member(&lead, STAFF, GARY, None, until)
        .expect("grant");
    txn.commit().expect("commit");
    assert!(is_in(b, GARY, STAFF).await);

    converge(&[a, b], ct + SEC(8)).await;
    for server in [a, b] {
        assert!(is_in(server, VICTIM, UUID_IDM_PEOPLE_ADMINS).await);
        assert_eq!(members(server, STAFF).await, BTreeSet::new());
        assert!(!is_in(server, MALLORY, UUID_IDM_PEOPLE_ADMINS).await);
        assert!(!is_in(server, GARY, UUID_IDM_PEOPLE_ADMINS).await);
    }
}

/// Without anyone else that could sign in, the member stays.
#[qs_pair_test]
async fn test_repl_gate_keeps_last_administrator(a: &QueryServer, b: &QueryServer) {
    let ct = setup_without_credentials(&[a, b]).await;
    set_password(a, ct, MALLORY).await;
    let request = approved(a, ct, TEAM).await;
    converge(&[a, b], ct).await;
    execute(a, ct + SEC(1), request).await.expect("execute");
    modify(b, ct + SEC(2), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");
    converge(&[a, b], ct + SEC(3)).await;
    for server in [a, b] {
        assert!(members(server, TEAM).await.contains(&MALLORY));
    }
}

/// A built-in group is never emptied. It is with another member.
#[qs_pair_test]
async fn test_repl_gate_keeps_last_of_builtin(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    assert_eq!(
        members(a, UUID_IDM_PEOPLE_SELF_MAIL_WRITE).await,
        BTreeSet::new()
    );
    let request = approved(a, ct, UUID_IDM_PEOPLE_SELF_MAIL_WRITE).await;
    converge(&[a, b], ct).await;
    execute(a, ct + SEC(1), request).await.expect("execute");
    modify(
        b,
        ct + SEC(2),
        ALICE,
        UUID_IDM_PEOPLE_SELF_MAIL_WRITE,
        add(MALLORY),
    )
    .await
    .expect("add");
    converge(&[a, b], ct + SEC(3)).await;
    for server in [a, b] {
        assert_eq!(
            members(server, UUID_IDM_PEOPLE_SELF_MAIL_WRITE).await,
            BTreeSet::from([MALLORY])
        );
    }
}

/// xorshift: the same order for the same seed.
struct Order(u64);

impl Order {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).expect("fits") % limit
    }
}

/// Three servers change the groups and pull from each other in a random order. They end up the
/// same, with only who was approved, and stop correcting.
#[qs_pair_test]
async fn test_repl_gate_three_servers(a: &QueryServer, b: &QueryServer) {
    let c = setup_test(TestConfiguration::default()).await;
    let servers = [a, b, &c];
    let mut audit: Vec<_> = servers
        .iter()
        .map(|server| server.take_audit_receiver().expect("audit"))
        .collect();
    let mut ct = setup(&servers).await;
    let mut corrected = 0;

    for seed in 1..=16u64 {
        // Back to the start, with new approvals.
        ct += SEC(10);
        let mut txn = a.write(ct).await.unwrap();
        for nested in [TEAM, STAFF] {
            txn.internal_modify_uuid(UUID_IDM_PEOPLE_ADMINS, &remove(nested))
                .expect("remove");
        }
        txn.commit().expect("commit");
        converge(&servers, ct).await;
        let requests = [
            filed(a, ct, ALICE, UUID_IDM_PEOPLE_ADMINS, TEAM).await,
            filed(a, ct, ALICE, UUID_IDM_PEOPLE_ADMINS, STAFF).await,
        ];
        converge(&servers, ct).await;

        let mut order = Order(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let home = order.below(3);
        for request in requests {
            decide(servers[home], ct, request).await;
        }
        let mut executed = [false; 2];
        for _ in 0..24 {
            ct += SEC(1);
            match order.below(6) {
                0 => {
                    let which = order.below(2);
                    if !executed[which] {
                        // It fails if someone was added there before, as it should.
                        executed[which] = execute(servers[home], ct, requests[which]).await.is_ok();
                    }
                }
                1 => {
                    // The newest list of members wins, so this can bring one back too.
                    let nested = [TEAM, STAFF][order.below(2)];
                    let _ = modify(
                        servers[order.below(3)],
                        ct,
                        ALICE,
                        UUID_IDM_PEOPLE_ADMINS,
                        remove(nested),
                    )
                    .await;
                }
                2 => {
                    // Refused where the approval is known. It does not undo that it was used.
                    let mut txn = servers[order.below(3)].write(ct).await.unwrap();
                    let alice = ident(&mut txn, ALICE);
                    if order.below(4) == 0
                        && txn
                            .approval_request_cancel(&alice, requests[order.below(2)])
                            .is_ok()
                    {
                        txn.commit().expect("commit");
                    }
                }
                3 => {
                    let group = [TEAM, STAFF][order.below(2)];
                    let who = [MALLORY, VICTIM][order.below(2)];
                    // Refused where the group is high privilege already.
                    let _ = modify(servers[order.below(3)], ct, LEAD, group, add(who)).await;
                }
                _ => {
                    let from = order.below(3);
                    let to = (from + 1 + order.below(2)) % 3;
                    replicate(servers[from], servers[to], ct).await;
                }
            }
        }
        ct += SEC(1);
        converge(&servers, ct).await;
        for rx in &mut audit {
            corrected += rejections(rx).len();
        }
        ct += SEC(1);
        let mut settled = Vec::new();
        for group in [TEAM, STAFF, UUID_IDM_PEOPLE_ADMINS] {
            settled.push(member_state(a, group).await);
        }
        converge(&servers, ct).await;
        for (server, rx) in servers.iter().zip(&mut audit) {
            for (group, state) in [TEAM, STAFF, UUID_IDM_PEOPLE_ADMINS].iter().zip(&settled) {
                assert_eq!(&member_state(server, *group).await, state, "seed {seed}");
            }
            assert_eq!(rejections(rx), vec![], "seed {seed}");
            for (group, approved) in [(TEAM, vec![INNER]), (STAFF, vec![])] {
                if members(server, UUID_IDM_PEOPLE_ADMINS)
                    .await
                    .contains(&group)
                {
                    assert_eq!(
                        members(server, group).await,
                        approved.into_iter().collect(),
                        "seed {seed}"
                    );
                }
            }
            for who in [MALLORY, VICTIM] {
                assert!(
                    !is_in(server, who, UUID_IDM_PEOPLE_ADMINS).await,
                    "seed {seed}"
                );
            }
        }
        // The next round starts from the approved members.
        let mut txn = a.write(ct).await.unwrap();
        for group in [TEAM, STAFF] {
            for who in [MALLORY, VICTIM] {
                txn.internal_modify_uuid(group, &remove(who))
                    .expect("remove");
            }
        }
        txn.commit().expect("commit");
        converge(&servers, ct).await;
    }
    // The orders did reach the case under test.
    assert!(corrected >= 5, "{corrected}");
}
