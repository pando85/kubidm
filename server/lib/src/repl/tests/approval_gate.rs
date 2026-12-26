//! Kubidm: the approval gate on changes that meet by replication
//! (`server::approval::replicated`). The changes under test are made by people through the
//! built-in access rules. Only the starting state is written internally.

use super::{repl_incremental, repl_initialise};
use crate::audit::AuditReceiver;
use crate::credential::Credential;
use crate::event::ModifyEvent;
use crate::plugins::approval_gate::approval_gate_enabled;
use crate::prelude::*;
use crate::repl::proto::ReplIncrementalContext;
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

/// Holds INNER, which holds NESTED.
const TEAM: Uuid = uuid!("a11ce000-0000-4000-8000-000000000011");
const INNER: Uuid = uuid!("a11ce000-0000-4000-8000-000000000012");
const STAFF: Uuid = uuid!("a11ce000-0000-4000-8000-000000000013");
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

/// The `member_unapproved` events, as group and member.
fn reports(rx: &mut AuditReceiver) -> Vec<(Uuid, Uuid)> {
    reports_known(rx)
        .into_iter()
        .map(|(group, member, _)| (group, member))
        .collect()
}

/// The same, with whether they say that neither change was made with knowledge of the other.
fn reports_known(rx: &mut AuditReceiver) -> Vec<(Uuid, Uuid, bool)> {
    rx.drain()
        .into_iter()
        .map(|event| serde_json::to_value(&event).expect("json"))
        .filter(|event| event["details"]["action"] == "member_unapproved")
        .map(|event| {
            let detail = |name: &str| {
                event["details"]["extra"][name]
                    .as_str()
                    .unwrap_or_else(|| panic!("{name} missing in {event}"))
            };
            assert!(detail("remedy").contains("approval request create"));
            assert!(detail("group_name").ends_with("@example.com"));
            assert!(!detail("member_name").is_empty());
            assert!(Uuid::parse_str(detail("members_changed_on")).is_ok());
            let uuid = |name: &str| Uuid::parse_str(detail(name)).expect("uuid");
            let unaware = match detail("knowledge") {
                "unaware_of_each_other" => true,
                "unknown" => false,
                other => panic!("{other}"),
            };
            (uuid("group"), uuid("member"), unaware)
        })
        .collect()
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

/// The people and groups above on every server, with the gate on.
async fn setup(servers: &[&QueryServer]) -> Duration {
    let ct = duration_from_epoch_now();
    let (first, others) = servers.split_first().expect("servers");
    for other in others {
        let mut from = first.read().await.unwrap();
        let mut to = other.write(ct).await.unwrap();
        repl_initialise(&mut from, &mut to)
            .and_then(|_| to.commit())
            .expect("initialise");
    }

    setup_on(first, ct).await;
    converge(servers, ct).await;
    set_password(first, ct, CAROL).await;
    converge(servers, ct).await;
    ct
}

/// The same on one server, without a credential for CAROL.
async fn setup_on(server: &QueryServer, ct: Duration) {
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_create(vec![
        person("alice", ALICE),
        person("gary", GARY),
        person("carol", CAROL),
        person("lead", LEAD),
        person("mallory", MALLORY),
        person("victim", VICTIM),
        person("nested", NESTED),
    ])
    .expect("people");
    let mut team = group("team", TEAM, &[INNER]);
    let mut staff = group("staff", STAFF, &[]);
    let mut inner = group("inner", INNER, &[NESTED]);
    for entry in [&mut inner, &mut team, &mut staff] {
        entry.add_ava(Attribute::EntryManagedBy, Value::Refer(LEAD));
    }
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

/// MALLORY is high privilege through `group`, next to who was approved.
async fn assert_kept(server: &QueryServer, group: Uuid) {
    assert!(members(server, UUID_IDM_PEOPLE_ADMINS)
        .await
        .contains(&TEAM));
    assert!(members(server, group).await.contains(&MALLORY));
    for who in [NESTED, MALLORY] {
        assert!(is_in(server, who, UUID_IDM_PEOPLE_ADMINS).await);
    }
}

/// An approved nesting is executed on A, while `who` adds MALLORY to `into` on B.
async fn nesting(a: &QueryServer, b: &QueryServer, who: Uuid, into: Uuid, b_first: bool) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = setup(&[a, b]).await;
    let request = approved(a, ct, TEAM).await;
    // B has not heard of the request. Otherwise it would hold the members of the group.

    let (at_a, at_b) = if b_first { (20, 10) } else { (10, 20) };
    execute(a, ct + SEC(at_a), request).await.expect("execute");
    modify(b, ct + SEC(at_b), who, into, add(MALLORY))
        .await
        .expect("add");
    converge(&[a, b], ct + SEC(30)).await;

    for server in [a, b] {
        assert_kept(server, into).await;
        // The gate is on for the group now.
        assert_eq!(
            modify(server, ct + SEC(31), LEAD, TEAM, add(VICTIM)).await,
            Err(OperationError::AP0002ApprovalRequired)
        );
        // At a start of the server.
        let mut txn = server.write(ct + SEC(32)).await.unwrap();
        txn.approval_gate_report_unapproved().expect("report");
        txn.commit().expect("commit");
    }
    // Each server said so when the changes met there, and at the start.
    // Only B can tell that nobody knew of both: it was the first to have them.
    for (audit, first) in [(&mut audit_a, false), (&mut audit_b, true)] {
        assert_eq!(
            reports_known(audit),
            vec![(into, MALLORY, first), (into, MALLORY, false)]
        );
    }
    converge(&[a, b], ct + SEC(40)).await;

    // What the report says to do ends it.
    let request = approved_for(b, ct + SEC(50), LEAD, into, MALLORY).await;
    execute_as(b, ct + SEC(51), LEAD, request)
        .await
        .expect("execute");
    converge(&[a, b], ct + SEC(52)).await;
    for server in [a, b] {
        assert_kept(server, into).await;
        let mut txn = server.write(ct + SEC(53)).await.unwrap();
        txn.approval_gate_report_unapproved().expect("report");
        txn.commit().expect("commit");
    }
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(reports(audit), vec![]);
    }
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

/// A server that has heard of the request holds the members until it hears that the request ended.
#[qs_pair_test]
async fn test_repl_gate_held(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let request = filed(a, ct, ALICE, UUID_IDM_PEOPLE_ADMINS, TEAM).await;
    converge(&[a, b], ct + SEC(1)).await;
    let held = Err(OperationError::AP0005GroupMembersHeld(request));
    for (who, into) in [(LEAD, TEAM), (GARY, INNER), (ALICE, TEAM)] {
        assert_eq!(modify(b, ct + SEC(2), who, into, add(MALLORY)).await, held);
    }
    decide(a, ct + SEC(3), request).await;
    let mut txn = a.write(ct + SEC(4)).await.unwrap();
    let alice = ident(&mut txn, ALICE);
    txn.approval_request_cancel(&alice, request)
        .expect("cancel");
    txn.commit().expect("commit");
    assert_eq!(modify(b, ct + SEC(5), LEAD, TEAM, add(MALLORY)).await, held);
    converge(&[a, b], ct + SEC(6)).await;
    modify(b, ct + SEC(7), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");
}

/// The changes that `from` has for `to`, as a server sends them that doesn't say what it has.
async fn replicate_from_older(from: &QueryServer, to: &QueryServer, ct: Duration) {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    let state = to_txn.consumer_get_state().expect("state");
    let mut changes = from_txn.supplier_provide_changes(state).expect("changes");
    let ReplIncrementalContext::V1 { known, .. } = &mut changes else {
        panic!("no changes");
    };
    assert!(known.take().is_some());
    to_txn.consumer_apply_changes(changes).expect("apply");
    to_txn.commit().expect("commit");
}

/// The execution and the new member are on A and B, and have not met.
async fn apart(servers: &[&QueryServer]) -> Duration {
    let ct = setup(servers).await;
    let request = approved(servers[0], ct, TEAM).await;
    execute(servers[0], ct + SEC(1), request)
        .await
        .expect("execute");
    modify(servers[1], ct + SEC(2), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");
    ct + SEC(3)
}

/// A server says that neither change was made with knowledge of the other only if it is the first
/// to have both, whichever it had before.
#[qs_pair_test]
async fn test_repl_gate_knowledge_first(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = apart(&[a, b]).await;
    replicate(b, a, ct).await;
    replicate(a, b, ct).await;
    assert_eq!(reports_known(&mut audit_a), vec![(TEAM, MALLORY, true)]);
    assert_eq!(reports_known(&mut audit_b), vec![(TEAM, MALLORY, false)]);
}

/// They meet on a third server.
#[qs_pair_test]
async fn test_repl_gate_knowledge_third(a: &QueryServer, b: &QueryServer) {
    let c = setup_test(TestConfiguration::default()).await;
    let mut audit: Vec<_> = [a, b, &c]
        .iter()
        .map(|server| server.take_audit_receiver().expect("audit"))
        .collect();
    let ct = apart(&[a, b, &c]).await;
    for (from, to) in [(a, &c), (b, &c), (&c, a), (&c, b)] {
        replicate(from, to, ct).await;
    }
    let reports: Vec<_> = audit.iter_mut().map(reports_known).collect();
    assert_eq!(
        reports,
        [false, false, true].map(|unaware| vec![(TEAM, MALLORY, unaware)])
    );
}

/// From a server that doesn't say what it has, a server applies and reports the same, and claims
/// nothing.
#[qs_pair_test]
async fn test_repl_gate_knowledge_older_server(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = apart(&[a, b]).await;
    replicate_from_older(a, b, ct).await;
    replicate_from_older(b, a, ct).await;
    for (server, audit) in [(a, &mut audit_a), (b, &mut audit_b)] {
        assert_kept(server, TEAM).await;
        assert_eq!(reports_known(audit), vec![(TEAM, MALLORY, false)]);
    }
}

/// MALLORY joined with everybody's knowledge and was approved with the group. B ended the request
/// before it heard that it was executed, and reports, but doesn't claim that nobody knew.
#[qs_pair_test]
async fn test_repl_gate_knowledge_approved_member(a: &QueryServer, b: &QueryServer) {
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = setup(&[a, b]).await;
    let first = approved(a, ct, TEAM).await;
    execute(a, ct + SEC(1), first).await.expect("execute");
    modify(a, ct + SEC(2), ALICE, UUID_IDM_PEOPLE_ADMINS, remove(TEAM))
        .await
        .expect("remove");
    converge(&[a, b], ct + SEC(3)).await;
    modify(b, ct + SEC(4), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");
    converge(&[a, b], ct + SEC(5)).await;
    let again = approved(a, ct + SEC(6), TEAM).await;
    converge(&[a, b], ct + SEC(7)).await;
    execute(a, ct + SEC(8), again).await.expect("execute");
    let mut txn = b.write(ct + SEC(9)).await.unwrap();
    let alice = ident(&mut txn, ALICE);
    txn.approval_request_cancel(&alice, again).expect("cancel");
    txn.commit().expect("commit");
    // An unrelated change of the members on B, that A has not heard of.
    modify(b, ct + SEC(10), LEAD, TEAM, remove(INNER))
        .await
        .expect("remove");
    converge(&[a, b], ct + SEC(11)).await;
    let reports = reports_known(&mut audit_b);
    assert!(reports.contains(&(TEAM, MALLORY, false)), "{reports:?}");
    assert!(reports.iter().all(|(_, _, unaware)| !unaware));
}

/// The nesting ended, and is approved again on A. That every server knows the first approval
/// doesn't matter.
#[qs_pair_test]
async fn test_repl_gate_approved_again(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = setup(&[a, b]).await;
    let first = approved(a, ct, TEAM).await;
    execute(a, ct + SEC(1), first).await.expect("execute");
    modify(a, ct + SEC(2), ALICE, UUID_IDM_PEOPLE_ADMINS, remove(TEAM))
        .await
        .expect("remove");
    converge(&[a, b], ct + SEC(3)).await;
    let again = approved(a, ct + SEC(4), TEAM).await;
    execute(a, ct + SEC(5), again).await.expect("execute");
    modify(b, ct + SEC(6), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");
    converge(&[a, b], ct + SEC(7)).await;
    for server in [a, b] {
        assert_kept(server, TEAM).await;
    }
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(reports(audit), vec![(TEAM, MALLORY)]);
    }
}

/// The nesting ended on A, and a newer list of members from B brings it back.
#[qs_pair_test]
async fn test_repl_gate_nesting_returns(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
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
        assert_kept(server, TEAM).await;
        assert!(is_in(server, VICTIM, UUID_IDM_PEOPLE_ADMINS).await);
    }
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(reports(audit), vec![(TEAM, MALLORY)]);
    }
}

/// B does not hear of the approval or the execution before the time for the request is up there,
/// or before the requester cancels it there. The later state doesn't undo that it was executed.
async fn ended_elsewhere(a: &QueryServer, b: &QueryServer, cancel: bool, b_first: bool) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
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
        assert_kept(server, TEAM).await;
        let mut txn = server.read().await.unwrap();
        assert!(txn
            .internal_search_uuid(request)
            .expect("request")
            .attribute_equality(
                Attribute::ApprovalState,
                &PartialValue::new_iutf8("consumed")
            ));
    }
    assert_eq!(reports(&mut audit_a), vec![(TEAM, MALLORY)]);
    // Until B hears that the request was executed, it doesn't know the approval of TEAM either.
    let mut expected = vec![(TEAM, MALLORY)];
    if !b_first {
        expected.insert(0, (UUID_IDM_PEOPLE_ADMINS, TEAM));
    }
    assert_eq!(reports(&mut audit_b), expected);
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
    assert_eq!(reports(&mut audit_a), vec![]);
    assert_eq!(reports(&mut audit_b), vec![]);
}

/// A refresh brings both changes at once, and reports the member. A pull does too.
#[qs_pair_test]
async fn test_repl_gate_both_at_once(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = setup(&[a, b]).await;
    let request = approved(a, ct, TEAM).await;
    execute(a, ct + SEC(1), request).await.expect("execute");
    let mut txn = a.write(ct + SEC(2)).await.unwrap();
    txn.internal_modify_uuid(TEAM, &add(MALLORY)).expect("add");
    txn.commit().expect("commit");
    converge(&[a, b], ct + SEC(3)).await;
    assert_eq!(reports(&mut audit_a), vec![]);
    assert_eq!(reports(&mut audit_b), vec![(TEAM, MALLORY)]);
    let mut from = a.read().await.unwrap();
    let mut to = b.write(ct + SEC(4)).await.unwrap();
    repl_initialise(&mut from, &mut to)
        .and_then(|_| to.commit())
        .expect("refresh");
    drop(from);
    assert_kept(b, TEAM).await;
    assert_eq!(reports(&mut audit_b), vec![(TEAM, MALLORY)]);
}

/// A member that a migration file adds on B needs no approval. The servers can't tell, so they
/// report it, and it stays.
#[qs_pair_test]
async fn test_repl_gate_keeps_migration(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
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
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(reports(audit), vec![(INNER, MALLORY)]);
    }
}

/// The server's own migrations add built-in entries, which need no approval.
#[qs_pair_test]
async fn test_repl_gate_keeps_builtin(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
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
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(reports(audit), vec![]);
    }
}

/// While the policy is off on B, by an administrator or with the recovery command, members need
/// no approval there. They stay when it is on again.
async fn policy_off(a: &QueryServer, b: &QueryServer, break_glass: bool, on_again: bool) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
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
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(reports(audit), vec![]);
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

/// A just-in-time membership has an approval of its own kind. Only the member
/// without any is reported. A time-bounded grant grants nothing in a high privilege group.
#[qs_pair_test]
async fn test_repl_gate_keeps_just_in_time(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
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
    converge(&[a, b], ct + SEC(2)).await;
    let staff = approved(a, ct + SEC(2), STAFF).await;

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
        assert_eq!(members(server, STAFF).await, BTreeSet::from([MALLORY]));
        assert!(!is_in(server, GARY, UUID_IDM_PEOPLE_ADMINS).await);
    }
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(reports(audit), vec![(STAFF, MALLORY)]);
    }
}

/// Someone with just-in-time access to a group doesn't come along when the group is approved for
/// another high privilege group.
#[qs_pair_test]
async fn test_repl_gate_just_in_time_not_taken_along(a: &QueryServer, _b: &QueryServer) {
    let ct = setup(&[a]).await;
    let team = approved(a, ct, TEAM).await;
    execute(a, ct + SEC(1), team).await.expect("execute");
    let mut txn = a.write(ct + SEC(1)).await.unwrap();
    txn.internal_modify_uuid(
        UUID_IDM_PEOPLE_ADMINS,
        &ModifyList::new_list(vec![
            Modify::Present(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
            Modify::Present(Attribute::MaxGrantDuration, Value::Uint32(3600)),
        ]),
    )
    .expect("requestable");
    txn.commit().expect("commit");
    let mut txn = a.write(ct + SEC(2)).await.unwrap();
    let victim = ident(&mut txn, VICTIM);
    let request = txn
        .jit_access_request(
            &victim,
            &JitAccessRequestCreate {
                group: "team".to_string(),
                duration_seconds: 60,
                justification: "why".to_string(),
            },
            ct + SEC(2),
        )
        .expect("request")
        .uuid;
    txn.commit().expect("commit");
    decide(a, ct + SEC(3), request).await;
    assert!(is_in(a, VICTIM, TEAM).await);

    let other = approved_for(a, ct + SEC(4), ALICE, UUID_IDM_GROUP_ADMINS, TEAM).await;
    assert_eq!(
        execute(a, ct + SEC(5), other).await,
        Err(OperationError::AP0003ApprovalNotUsable)
    );
    let mut txn = a.write(ct + SEC(70)).await.unwrap();
    txn.refresh_time_bounded_memberships().expect("refresh");
    txn.commit().expect("commit");
    execute(a, ct + SEC(71), other).await.expect("execute");
    assert!(!is_in(a, VICTIM, UUID_IDM_GROUP_ADMINS).await);
}

/// Enabling a policy that is on already doesn't count as a break in the gate.
#[qs_pair_test]
async fn test_repl_gate_enabled_again(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = setup(&[a, b]).await;
    let request = approved(a, ct, TEAM).await;
    let mut txn = a.write(ct + SEC(1)).await.unwrap();
    let carol = ident(&mut txn, CAROL);
    txn.approval_policy_enable(&carol, "gate", true)
        .expect("enable");
    txn.commit().expect("commit");
    execute(a, ct + SEC(2), request).await.expect("execute");
    modify(b, ct + SEC(3), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");
    converge(&[a, b], ct + SEC(4)).await;
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(reports(audit), vec![(TEAM, MALLORY)]);
    }
}

async fn enable(server: &QueryServer, ct: Duration, enable: bool) {
    let mut txn = server.write(ct).await.unwrap();
    let carol = ident(&mut txn, CAROL);
    txn.approval_policy_enable(&carol, "gate", enable)
        .expect("policy");
    txn.commit().expect("commit");
}

/// The policy is disabled on B. Later it is enabled on A, that has not heard of it and has it as
/// enabled. The newer change wins, and doesn't count as a break in the gate.
#[qs_pair_test]
async fn test_repl_gate_enable_wins(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let ct = setup(&[a, b]).await;
    let request = approved(a, ct, TEAM).await;
    execute(a, ct + SEC(1), request).await.expect("execute");
    converge(&[a, b], ct + SEC(2)).await;
    enable(b, ct + SEC(3), false).await;
    modify(b, ct + SEC(4), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");
    enable(a, ct + SEC(5), true).await;
    converge(&[a, b], ct + SEC(6)).await;
    for server in [a, b] {
        let mut txn = server.write(ct + SEC(7)).await.unwrap();
        assert_eq!(approval_gate_enabled(&mut txn), Ok(true));
    }
    assert_eq!(reports(&mut audit_a), vec![(TEAM, MALLORY)]);

    // The older change that enabled it doesn't win over a newer one that disables it.
    enable(a, ct + SEC(8), true).await;
    enable(b, ct + SEC(9), false).await;
    converge(&[a, b], ct + SEC(10)).await;
    for server in [a, b] {
        let mut txn = server.write(ct + SEC(11)).await.unwrap();
        assert_eq!(approval_gate_enabled(&mut txn), Ok(false));
    }
}

/// STAFF, that has a member, is approved for TEAM, that was itself approved before. Then INNER for
/// STAFF. A member that is added to one of them elsewhere is still reported.
#[qs_pair_test]
async fn test_repl_gate_approved_into_approved(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = setup(&[a, b]).await;
    modify(a, ct, LEAD, TEAM, remove(INNER))
        .await
        .expect("remove");
    let team = approved(a, ct, TEAM).await;
    execute(a, ct + SEC(1), team).await.expect("execute");
    for (group, member, at) in [(STAFF, VICTIM, 2), (INNER, NESTED, 5)] {
        modify(a, ct + SEC(at), LEAD, group, add(member))
            .await
            .expect("add");
        let target = if group == STAFF { TEAM } else { STAFF };
        if group == INNER {
            converge(&[a, b], ct + SEC(at)).await;
        }
        let request = approved_for(a, ct + SEC(at + 1), LEAD, target, group).await;
        execute_as(a, ct + SEC(at + 2), LEAD, request)
            .await
            .expect("execute");
    }
    modify(b, ct + SEC(8), LEAD, INNER, add(MALLORY))
        .await
        .expect("add");
    converge(&[a, b], ct + SEC(9)).await;
    for (server, audit) in [(a, &mut audit_a), (b, &mut audit_b)] {
        assert_eq!(reports(audit), vec![(INNER, MALLORY)]);
        let mut txn = server.write(ct + SEC(10)).await.unwrap();
        txn.approval_gate_report_unapproved().expect("report");
        txn.commit().expect("commit");
        assert_eq!(reports(audit), vec![(INNER, MALLORY)]);
    }
}

/// An approval for one high privilege group is none for another.
#[qs_pair_test]
async fn test_repl_gate_other_target(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = setup(&[a, b]).await;
    modify(a, ct, LEAD, TEAM, add(MALLORY)).await.expect("add");
    let first = approved(a, ct + SEC(1), TEAM).await;
    execute(a, ct + SEC(2), first).await.expect("execute");
    modify(a, ct + SEC(3), ALICE, UUID_IDM_PEOPLE_ADMINS, remove(TEAM))
        .await
        .expect("remove");
    modify(a, ct + SEC(4), LEAD, TEAM, remove(MALLORY))
        .await
        .expect("remove");
    converge(&[a, b], ct + SEC(5)).await;
    let other = approved_for(a, ct + SEC(6), ALICE, UUID_IDM_GROUP_ADMINS, TEAM).await;
    execute(a, ct + SEC(7), other).await.expect("execute");
    modify(b, ct + SEC(8), LEAD, TEAM, add(MALLORY))
        .await
        .expect("add");
    converge(&[a, b], ct + SEC(9)).await;
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(reports(audit), vec![(TEAM, MALLORY)]);
    }
}

/// A server that hears of the gate and of older members at once reports none of them.
#[qs_pair_test]
async fn test_repl_gate_older_than_policy(a: &QueryServer, b: &QueryServer) {
    let mut audit_a = a.take_audit_receiver().expect("audit");
    let mut audit_b = b.take_audit_receiver().expect("audit");
    let ct = duration_from_epoch_now();
    let mut from = a.read().await.unwrap();
    let mut to = b.write(ct).await.unwrap();
    repl_initialise(&mut from, &mut to)
        .and_then(|_| to.commit())
        .expect("initialise");
    drop(from);
    // The people get their roles before the policy, and B hears of both in one pull.
    setup_on(a, ct).await;
    converge(&[a, b], ct + SEC(1)).await;
    assert!(is_in(b, ALICE, UUID_IDM_ADMINS).await);
    for audit in [&mut audit_a, &mut audit_b] {
        assert_eq!(reports(audit), vec![]);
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
/// same, and each has reported every member without an approval that is left.
#[qs_pair_test]
async fn test_repl_gate_three_servers(a: &QueryServer, b: &QueryServer) {
    let c = setup_test(TestConfiguration::default()).await;
    let servers = [a, b, &c];
    let mut audit: Vec<_> = servers
        .iter()
        .map(|server| server.take_audit_receiver().expect("audit"))
        .collect();
    let mut ct = setup(&servers).await;
    let (mut reported, mut held) = (0, 0);

    for seed in 1..=16u64 {
        // Back to the start, with new approvals.
        ct += SEC(10);
        let mut txn = a.write(ct).await.unwrap();
        for nested in [TEAM, STAFF] {
            // If two servers change the list at the same time, the group stays privileged, and is
            // then in `idm_high_privilege` itself.
            for group in [UUID_IDM_PEOPLE_ADMINS, UUID_IDM_HIGH_PRIVILEGE] {
                txn.internal_modify_uuid(group, &remove(nested))
                    .expect("remove");
            }
        }
        txn.commit().expect("commit");
        converge(&servers, ct).await;
        let requests = [
            filed(a, ct, ALICE, UUID_IDM_PEOPLE_ADMINS, TEAM).await,
            filed(a, ct, ALICE, UUID_IDM_PEOPLE_ADMINS, STAFF).await,
        ];

        // The others hear of the requests later. Then they hold the members.
        let mut order = Order(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let home = order.below(3);
        if home != 0 {
            replicate(a, servers[home], ct).await;
        }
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
                    // Refused where the group is high privilege already, or the request is known.
                    let added = modify(servers[order.below(3)], ct, LEAD, group, add(who)).await;
                    held += usize::from(matches!(
                        added,
                        Err(OperationError::AP0005GroupMembersHeld(_))
                    ));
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
        let mut settled = Vec::new();
        for group in [TEAM, STAFF, UUID_IDM_PEOPLE_ADMINS] {
            settled.push(member_state(a, group).await);
        }
        for (server, rx) in servers.iter().zip(&mut audit) {
            for (group, state) in [TEAM, STAFF, UUID_IDM_PEOPLE_ADMINS].iter().zip(&settled) {
                assert_eq!(&member_state(server, *group).await, state, "seed {seed}");
            }
            let reports = reports(rx);
            for group in [TEAM, STAFF] {
                if !settled[2].0.contains(&group) {
                    continue;
                }
                for member in members(server, group).await {
                    assert_eq!(
                        reports.contains(&(group, member)),
                        member != INNER,
                        "seed {seed}"
                    );
                    reported += usize::from(member != INNER);
                }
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
    assert!(reported >= 3 && held >= 10, "{reported} {held}");
}
