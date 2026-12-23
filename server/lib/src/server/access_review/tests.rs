use super::*;
use crate::audit::AuditEventType;
use crate::be::Limits;
use crate::credential::Credential;
use crate::event::{CreateEvent, DeleteEvent, ReviveRecycledEvent};
use crate::server::batch_modify::BatchModifyEvent;
use crate::server::identity::{IdentUser, Source};
use crate::value::{ApiToken, ApiTokenScope};
use kubidm_proto::v1::AccessReviewMemberDecision;
use webauthn_authenticator_rs::softtoken::{SoftToken, AAGUID};
use webauthn_authenticator_rs::AuthenticatorBackend;
use webauthn_rs::prelude::{AttestationCaListBuilder, Url};
use webauthn_rs::WebauthnBuilder;

mod view;

const WEEK: Duration = Duration::from_secs(7 * 86400);

/// The entries most tests use. `boss` is a review administrator who may also change groups,
/// `rita` and `rob` review, `alice`, `bob` and `carol` are the members of `group`.
struct Fixture {
    boss: Uuid,
    rita: Uuid,
    rob: Uuid,
    alice: Uuid,
    bob: Uuid,
    carol: Uuid,
    group: Uuid,
}

fn person(txn: &mut QueryServerWriteTransaction<'_>, name: &str) -> Uuid {
    let uuid = Uuid::new_v4();
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )])
    .expect("create person");
    uuid
}

fn group(txn: &mut QueryServerWriteTransaction<'_>, name: &str, members: &[Uuid]) -> Uuid {
    let uuid = Uuid::new_v4();
    let mut entry = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    );
    for member in members {
        entry.add_ava(Attribute::Member, Value::ReferN(*member));
    }
    txn.internal_create(vec![entry]).expect("create group");
    uuid
}

fn add(txn: &mut QueryServerWriteTransaction<'_>, group: Uuid, member: Uuid) {
    txn.internal_modify_uuid(
        group,
        &ModifyList::new_append(Attribute::Member, Value::ReferN(member)),
    )
    .expect("add member");
}

fn drop_member(txn: &mut QueryServerWriteTransaction<'_>, group: Uuid, member: Uuid) {
    txn.internal_modify_uuid(
        group,
        &ModifyList::new_remove(Attribute::Member, PartialValue::Refer(member)),
    )
    .expect("remove member");
}

/// Give `account` a password, so that it counts as usable.
fn set_password(txn: &mut QueryServerWriteTransaction<'_>, account: Uuid) {
    let credential = Credential::new_password_only(
        &kubidm_lib_crypto::CryptoPolicy::minimum(),
        "a password for the review tests",
        OffsetDateTime::UNIX_EPOCH,
    )
    .expect("credential");
    txn.internal_modify_uuid(
        account,
        &ModifyList::new_purge_and_set(
            Attribute::PrimaryCredential,
            Value::new_credential("primary", credential),
        ),
    )
    .expect("set password");
}

fn setup(txn: &mut QueryServerWriteTransaction<'_>) -> Fixture {
    let [boss, rita, rob, alice, bob, carol] =
        ["boss", "rita", "rob", "alice", "bob", "carol"].map(|name| person(txn, name));
    add(txn, UUID_IDM_ACCESS_REVIEW_ADMINS, boss);
    add(txn, UUID_IDM_GROUP_ADMINS, boss);
    Fixture {
        boss,
        rita,
        rob,
        alice,
        bob,
        carol,
        group: group(txn, "reviewed", &[alice, bob, carol]),
    }
}

fn ident_of<'a, T: QueryServerTransactionPrivate<'a>>(txn: &mut T, uuid: Uuid) -> Identity {
    Identity::from_impersonate_entry_readwrite(txn.internal_search_uuid(uuid).expect("identity"))
}

/// A review of `group` for a week, by `reviewers`, starting now.
fn request(group: Uuid, reviewers: &[Uuid]) -> AccessReviewCreateRequest {
    AccessReviewCreateRequest {
        name: "review".to_string(),
        description: None,
        group: group.to_string(),
        reviewers: reviewers.iter().map(Uuid::to_string).collect(),
        start: None,
        duration_secs: WEEK.as_secs() as u32,
        repeat_secs: None,
        undecided: AccessReviewAction::Keep,
    }
}

fn removing(mut request: AccessReviewCreateRequest) -> AccessReviewCreateRequest {
    request.undecided = AccessReviewAction::Remove;
    request
}

/// The uuid of the only open run.
fn open_run<'a, T: QueryServerTransactionPrivate<'a>>(txn: &mut T) -> Uuid {
    let runs = open_runs(txn).expect("open runs");
    assert_eq!(runs.len(), 1);
    runs[0].get_uuid()
}

fn start(
    txn: &mut QueryServerWriteTransaction<'_>,
    by: Uuid,
    request: &AccessReviewCreateRequest,
) -> Uuid {
    let ident = ident_of(txn, by);
    txn.access_review_create(&ident, request).expect("create");
    open_run(txn)
}

fn decide(
    txn: &mut QueryServerWriteTransaction<'_>,
    by: Uuid,
    run: Uuid,
    action: AccessReviewAction,
    members: &[Uuid],
) -> Result<(), OperationError> {
    let ident = ident_of(txn, by);
    txn.access_review_decide(&ident, run, &decisions(action, members))
}

fn decisions(action: AccessReviewAction, members: &[Uuid]) -> AccessReviewDecisionRequest {
    AccessReviewDecisionRequest {
        decisions: members
            .iter()
            .map(|member| AccessReviewMemberDecision {
                member: member.to_string(),
                action,
                reason: Some("because".to_string()),
            })
            .collect(),
    }
}

/// Do everything that is due at `ct`, as the server does. Returns how much was done.
async fn sweep(server: &QueryServer, ct: Duration) -> usize {
    let mut done = 0;
    for closing in [true, false] {
        let due = server
            .read()
            .await
            .expect("read")
            .access_review_due(ct)
            .expect("due");
        for task in due {
            if matches!(task, AccessReviewTask::Close(_)) == closing {
                let mut txn = server.write(ct).await.expect("write");
                if txn.access_review_process(task).expect("process") {
                    txn.commit().expect("commit");
                    done += 1;
                }
            }
        }
    }
    done
}

async fn read_run(server: &QueryServer, run: Uuid, ct: Duration) -> AccessReviewRun {
    server
        .read()
        .await
        .expect("read")
        .access_review_run_get(&Identity::from_internal(), run, ct)
        .expect("run")
}

fn member(run: &AccessReviewRun, uuid: Uuid) -> &AccessReviewMember {
    run.members
        .iter()
        .find(|member| member.uuid == uuid)
        .expect("not in the run")
}

fn outcome(
    run: &AccessReviewRun,
    uuid: Uuid,
) -> (Option<AccessReviewOutcome>, Option<AccessReviewBlocker>) {
    let member = member(run, uuid);
    (member.outcome, member.blocker)
}

const KEPT: (Option<AccessReviewOutcome>, Option<AccessReviewBlocker>) =
    (Some(AccessReviewOutcome::Kept), None);
const REMOVED: (Option<AccessReviewOutcome>, Option<AccessReviewBlocker>) =
    (Some(AccessReviewOutcome::Removed), None);
const GONE: (Option<AccessReviewOutcome>, Option<AccessReviewBlocker>) =
    (Some(AccessReviewOutcome::AlreadyGone), None);

fn not_removed(
    blocker: AccessReviewBlocker,
) -> (Option<AccessReviewOutcome>, Option<AccessReviewBlocker>) {
    (Some(AccessReviewOutcome::NotRemoved), Some(blocker))
}

async fn is_member(server: &QueryServer, group: Uuid, member: Uuid) -> bool {
    let mut txn = server.read().await.expect("read");
    let entry = txn.internal_search_uuid(member).expect("member");
    refers(&entry, Attribute::MemberOf, group)
}

/// Review, decide, close: decided removals are applied once after the deadline, undecided
/// members stay, and every step is reported.
#[qs_test]
async fn test_access_review_lifecycle(server: &QueryServer) {
    let mut audit = server.take_audit_receiver().expect("audit receiver");
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita, f.rob]));
    decide(&mut txn, f.rita, run, AccessReviewAction::Keep, &[f.alice]).expect("keep");
    decide(&mut txn, f.rita, run, AccessReviewAction::Keep, &[f.bob]).expect("keep");
    txn.commit().expect("commit");

    // The last decision counts, whoever made it.
    let later = ct + Duration::from_secs(60);
    let mut txn = server.write(later).await.expect("write");
    decide(&mut txn, f.rob, run, AccessReviewAction::Remove, &[f.bob]).expect("remove");
    txn.commit().expect("commit");

    let open = read_run(server, run, later).await;
    assert_eq!(open.summary.state, AccessReviewRunState::Open);
    assert_eq!(
        (open.summary.member_count, open.summary.decided_count),
        (3, 2)
    );
    let decision = member(&open, f.bob).decision.as_ref().expect("decision");
    assert_eq!(decision.action, AccessReviewAction::Remove);
    assert_eq!(decision.reviewer.uuid, f.rob);
    assert_eq!(decision.reason.as_deref(), Some("because"));
    assert_eq!(member(&open, f.bob).outcome, None);

    // Nothing happens before the deadline, nor until decisions had time to replicate.
    assert_eq!(sweep(server, later).await, 0);
    assert_eq!(sweep(server, ct + WEEK).await, 0);
    assert!(is_member(server, f.group, f.bob).await);
    let closing = read_run(server, run, ct + WEEK).await;
    assert_eq!(closing.summary.state, AccessReviewRunState::Closing);
    let mut txn = server.write(ct + WEEK).await.expect("write");
    assert_eq!(
        decide(&mut txn, f.rita, run, AccessReviewAction::Keep, &[f.bob]),
        Err(OperationError::AR0001AccessReviewNotOpen)
    );
    drop(txn);

    audit.drain();
    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let closed = read_run(server, run, close).await;
    assert_eq!(closed.summary.state, AccessReviewRunState::Closed);
    assert_eq!(outcome(&closed, f.alice), KEPT);
    assert_eq!(outcome(&closed, f.bob), REMOVED);
    assert_eq!(outcome(&closed, f.carol), KEPT);
    assert!(!is_member(server, f.group, f.bob).await);
    assert!(is_member(server, f.group, f.alice).await);

    let events = audit.drain();
    let removed = events
        .iter()
        .find(|event| event.event_type == AuditEventType::GroupMemberRemoved)
        .expect("the removal is reported");
    assert_eq!(
        removed.details.members_removed,
        Some(BTreeSet::from([f.bob]))
    );
    let actions: Vec<_> = events
        .iter()
        .filter(|event| event.event_type == AuditEventType::AccessReviewAction)
        .filter_map(|event| event.details.action.as_deref())
        .collect();
    assert_eq!(actions, ["applied", "run_closed"]);

    // Exactly once: a member who is added again later stays, and the run is over.
    let mut txn = server.write(close).await.expect("write");
    add(&mut txn, f.group, f.bob);
    txn.commit().expect("commit");
    assert_eq!(sweep(server, close + WEEK).await, 0);
    let mut txn = server.write(close + WEEK).await.expect("write");
    assert_eq!(
        txn.access_review_process(AccessReviewTask::Close(run)),
        Ok(false)
    );
    drop(txn);
    assert!(is_member(server, f.group, f.bob).await);

    // Finished runs are deleted once their retention ends.
    let mut txn = server
        .write(ct + WEEK + RETENTION + Duration::from_secs(1))
        .await
        .expect("write");
    txn.purge_delete_after().expect("purge");
    assert!(!txn.internal_exists_uuid(run).expect("exists"));
    assert!(load_records(&mut txn, run).expect("records").is_empty());
}

#[qs_test]
async fn test_access_review_audit_events(server: &QueryServer) {
    let mut audit = server.take_audit_receiver().expect("audit receiver");
    let mut txn = server
        .write(duration_from_epoch_now())
        .await
        .expect("write");
    let f = setup(&mut txn);
    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita]));
    decide(&mut txn, f.rita, run, AccessReviewAction::Remove, &[f.bob]).expect("decide");
    let boss = ident_of(&mut txn, f.boss);
    txn.access_review_delete(&boss, "review").expect("delete");
    txn.commit().expect("commit");

    let events: Vec<_> = audit
        .drain()
        .into_iter()
        .filter(|event| event.event_type == AuditEventType::AccessReviewAction)
        .collect();
    let summary: Vec<_> = events
        .iter()
        .map(|event| {
            (
                event.details.action.as_deref().unwrap_or_default(),
                event.actor.as_ref().map(|actor| actor.uuid),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("created", Some(f.boss)),
            ("run_started", Some(UUID_SYSTEM)),
            ("decided", Some(f.rita)),
            ("run_cancelled", Some(f.boss)),
            ("deleted", Some(f.boss)),
        ]
    );
    assert_eq!(
        events[2].details.extra.get("remove"),
        Some(&f.bob.to_string())
    );
}

/// With `remove` for undecided members, the members the run started with are removed, and
/// changes made since are left alone.
#[qs_test]
async fn test_access_review_members_changed(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let run = start(&mut txn, f.boss, &removing(request(f.group, &[f.rita])));
    decide(&mut txn, f.rita, run, AccessReviewAction::Keep, &[f.alice]).expect("keep");
    decide(&mut txn, f.rita, run, AccessReviewAction::Remove, &[f.bob]).expect("remove");
    // Since the start, bob left and dave joined.
    drop_member(&mut txn, f.group, f.bob);
    let dave = person(&mut txn, "dave");
    add(&mut txn, f.group, dave);
    txn.commit().expect("commit");

    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let closed = read_run(server, run, close).await;
    assert_eq!(outcome(&closed, f.alice), KEPT);
    assert_eq!(outcome(&closed, f.bob), GONE);
    assert_eq!(outcome(&closed, f.carol), REMOVED);
    assert_eq!(closed.added_since_start, Some(1));
    assert!(!is_member(server, f.group, f.carol).await);
    assert!(is_member(server, f.group, dave).await);
}

/// Nested groups, rules and time-bounded members are shown as such, and the outcome says
/// when a removal did not take a member out of the group.
#[qs_test]
async fn test_access_review_member_kinds(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let now = OffsetDateTime::UNIX_EPOCH + ct;
    let until = now + WEEK * 4;
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    // alice is a member directly and through the nested group.
    let nested = group(&mut txn, "nested", &[f.alice, f.rob]);
    add(&mut txn, f.group, nested);
    txn.internal_modify_uuid(
        f.group,
        &ModifyList::new_append(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
    )
    .expect("class");
    let [temp, replaced] = ["temp", "replaced"].map(|name| person(&mut txn, name));
    let system = Identity::from_internal();
    for uuid in [temp, replaced] {
        txn.grant_time_bounded_member(&system, f.group, uuid, None, until)
            .expect("grant");
    }
    let run = start(&mut txn, f.boss, &removing(request(f.group, &[f.rita])));
    // A new grant is a decision made after the review started.
    txn.grant_time_bounded_member(
        &system,
        f.group,
        replaced,
        None,
        until + Duration::from_secs(60),
    )
    .expect("grant again");
    decide(&mut txn, f.rita, run, AccessReviewAction::Keep, &[nested]).expect("keep");
    txn.commit().expect("commit");

    let open = read_run(server, run, ct).await;
    let alice = member(&open, f.alice);
    assert_eq!(alice.kind, AccessReviewMemberKind::Person);
    assert!(alice.assigned);
    assert_eq!(alice.also_through[0].uuid, nested);
    let shown = member(&open, nested);
    assert_eq!(shown.kind, AccessReviewMemberKind::Group);
    assert_eq!(shown.nested_members, Some(2));
    let shown = member(&open, temp);
    assert_eq!((shown.assigned, shown.valid_until), (false, Some(until)));

    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let closed = read_run(server, run, close).await;
    assert_eq!(
        outcome(&closed, f.alice),
        (Some(AccessReviewOutcome::StillMember), None)
    );
    assert_eq!(outcome(&closed, f.bob), REMOVED);
    assert_eq!(outcome(&closed, temp), REMOVED);
    assert_eq!(
        outcome(&closed, replaced),
        not_removed(AccessReviewBlocker::Changed)
    );
    assert!(!is_member(server, f.group, temp).await);
    assert!(is_member(server, f.group, replaced).await);
    assert!(is_member(server, f.group, f.alice).await);
}

/// The members of a dynamic group come from its rule: a removal is reported as not possible.
#[qs_test]
async fn test_access_review_dynamic_group(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let dynamic = Uuid::new_v4();
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Class, EntryClass::DynGroup.to_value()),
        (Attribute::Name, Value::new_iname("dynamic")),
        (Attribute::Uuid, Value::Uuid(dynamic)),
        (
            Attribute::DynGroupFilter,
            Value::new_json_filter_s("{\"eq\":[\"name\",\"alice\"]}").expect("filter")
        )
    )])
    .expect("create dynamic group");
    let run = start(&mut txn, f.boss, &request(dynamic, &[f.rita]));
    decide(
        &mut txn,
        f.rita,
        run,
        AccessReviewAction::Remove,
        &[f.alice],
    )
    .expect("decide");
    txn.commit().expect("commit");

    let open = read_run(server, run, ct).await;
    assert!(member(&open, f.alice).by_rule);
    assert_eq!(
        member(&open, f.alice).blocker,
        Some(AccessReviewBlocker::DynamicRule)
    );
    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    assert_eq!(
        outcome(&read_run(server, run, close).await, f.alice),
        not_removed(AccessReviewBlocker::DynamicRule)
    );
    assert!(is_member(server, dynamic, f.alice).await);

    // The author did not need the right to remove members. Once the group is a plain one, the
    // review does not give it.
    let mut txn = server.write(close).await.expect("write");
    let run = {
        let boss = ident_of(&mut txn, f.boss);
        txn.access_review_delete(&boss, "review").expect("delete");
        start(&mut txn, f.boss, &request(dynamic, &[f.rita]))
    };
    decide(
        &mut txn,
        f.rita,
        run,
        AccessReviewAction::Remove,
        &[f.alice],
    )
    .expect("decide");
    txn.internal_modify_uuid(
        dynamic,
        &ModifyList::new_list(vec![
            Modify::Removed(Attribute::Class, EntryClass::DynGroup.into()),
            Modify::Purged(Attribute::DynGroupFilter),
            Modify::Purged(Attribute::DynMember),
            Modify::Present(Attribute::Member, Value::ReferN(f.alice)),
        ]),
    )
    .expect("make it a plain group");
    txn.commit().expect("commit");
    let close = close + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let cancelled = read_run(server, run, close).await;
    assert_eq!(
        cancelled.summary.cancel_reason.as_deref(),
        Some(NO_LONGER_REPORT_ONLY)
    );
    assert!(is_member(server, dynamic, f.alice).await);
}

#[qs_test]
async fn test_access_review_access_control(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let denied = Err(OperationError::AccessDenied);

    // Only review administrators define reviews, with a privileged session, and only of
    // groups whose members they may remove.
    let outsider = ident_of(&mut txn, f.bob);
    assert_eq!(
        txn.access_review_create(&outsider, &request(f.group, &[f.rita])),
        Err(OperationError::AccessDenied)
    );
    let entry = txn.internal_search_uuid(f.boss).expect("boss");
    let read_only = Identity::from_impersonate_entry_readonly(entry);
    assert_eq!(
        txn.access_review_create(&read_only, &request(f.group, &[f.rita])),
        Err(OperationError::AccessDenied)
    );
    let limited = person(&mut txn, "limited");
    add(&mut txn, UUID_IDM_ACCESS_REVIEW_ADMINS, limited);
    add(&mut txn, UUID_IDM_ACCESS_CONTROL_ADMINS, limited);
    let limited = ident_of(&mut txn, limited);
    // They can see the group, but not remove its members.
    let (_, rights) = group_member_rights(&mut txn, &limited, f.group).expect("visible");
    assert!(rights.read && !rights.remove);
    assert_eq!(
        txn.access_review_create(&limited, &request(f.group, &[f.rita])),
        Err(OperationError::AccessDenied)
    );

    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita]));

    // Only its reviewers decide, not even the administrator who defined it.
    for uuid in [f.boss, f.rob, f.bob, UUID_ANONYMOUS] {
        assert_eq!(
            decide(&mut txn, uuid, run, AccessReviewAction::Keep, &[f.alice]),
            denied
        );
    }
    // A run that does not exist looks the same.
    assert_eq!(
        decide(
            &mut txn,
            f.rob,
            Uuid::new_v4(),
            AccessReviewAction::Keep,
            &[f.alice]
        ),
        denied
    );
    let entry = txn.internal_search_uuid(f.rita).expect("rita");
    let read_only = Identity::from_impersonate_entry_readonly(entry);
    assert_eq!(
        txn.access_review_decide(
            &read_only,
            run,
            &decisions(AccessReviewAction::Keep, &[f.alice])
        ),
        denied
    );
    // Nor can anyone but an administrator cancel or delete.
    let rita = ident_of(&mut txn, f.rita);
    assert_eq!(txn.access_review_run_cancel(&rita, run), denied);
    assert_eq!(txn.access_review_delete(&rita, "review"), denied);
    txn.commit().expect("commit");

    let mut txn = server.read().await.expect("read");
    let [boss, rita, rob] = [f.boss, f.rita, f.rob].map(|uuid| ident_of(&mut txn, uuid));
    assert_eq!(txn.access_review_list(&boss, ct).expect("list").len(), 1);
    assert!(txn.access_review_run_get(&boss, run, ct).is_ok());
    assert_eq!(
        txn.access_review_run_get(&boss, Uuid::new_v4(), ct),
        Err(OperationError::NoMatchingEntries)
    );
    // A reviewer reads the runs they review, not the definitions.
    assert_eq!(
        txn.access_review_run_list(&rita, ct).expect("list").len(),
        1
    );
    assert!(txn.access_review_run_get(&rita, run, ct).is_ok());
    assert_eq!(
        txn.access_review_list(&rita, ct),
        Err(OperationError::AccessDenied)
    );
    // Anyone else sees nothing.
    assert!(txn
        .access_review_run_list(&rob, ct)
        .expect("list")
        .is_empty());
    for uuid in [run, Uuid::new_v4()] {
        assert_eq!(
            txn.access_review_run_get(&rob, uuid, ct),
            Err(OperationError::AccessDenied)
        );
    }
}

/// No one decides on their own membership, directly, through a group, or through an account
/// they manage.
#[qs_test]
async fn test_access_review_own_membership(server: &QueryServer) {
    let mut txn = server
        .write(duration_from_epoch_now())
        .await
        .expect("write");
    let f = setup(&mut txn);
    let nested = group(&mut txn, "nested", &[f.rita]);
    let reviewers = group(&mut txn, "reviewers", &[f.rita, f.rob, f.alice]);
    add(&mut txn, f.group, nested);
    add(&mut txn, f.group, f.rita);
    // carol could reset the credentials of rob and decide as rob.
    txn.internal_modify_uuid(
        f.rob,
        &ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(f.carol)),
    )
    .expect("managed by");
    let run = start(&mut txn, f.boss, &request(f.group, &[reviewers]));

    let own = Err(OperationError::AR0002AccessReviewOwnMembership);
    for action in [AccessReviewAction::Keep, AccessReviewAction::Remove] {
        assert_eq!(decide(&mut txn, f.rita, run, action, &[f.rita]), own);
        assert_eq!(decide(&mut txn, f.rita, run, action, &[nested]), own);
        assert_eq!(decide(&mut txn, f.rob, run, action, &[f.carol]), own);
        // One refused decision refuses the submission.
        assert_eq!(
            decide(&mut txn, f.alice, run, action, &[f.bob, f.alice]),
            own
        );
    }
    assert!(load_records(&mut txn, run).expect("records").is_empty());
    decide(
        &mut txn,
        f.alice,
        run,
        AccessReviewAction::Keep,
        &[f.rita, nested, f.carol],
    )
    .expect("another reviewer decides");
}

#[qs_test]
async fn test_access_review_invalid_requests(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let now = OffsetDateTime::UNIX_EPOCH + ct;
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let boss = ident_of(&mut txn, f.boss);
    let valid = request(f.group, &[f.rita]);
    let expired = person(&mut txn, "expired");
    txn.internal_modify_uuid(
        expired,
        &ModifyList::new_purge_and_set(Attribute::AccountExpire, Value::DateTime(now - HOUR)),
    )
    .expect("expire");

    let refused = [
        AccessReviewCreateRequest {
            duration_secs: 60,
            ..valid.clone()
        },
        AccessReviewCreateRequest {
            repeat_secs: Some(valid.duration_secs),
            ..valid.clone()
        },
        AccessReviewCreateRequest {
            start: Some(now + MAX_AHEAD + HOUR),
            ..valid.clone()
        },
        request(f.group, &[]),
        request(f.group, &[expired]),
        // Alone, alice could not keep herself.
        removing(request(f.group, &[f.alice])),
    ];
    for request in refused {
        let result = txn.access_review_create(&boss, &request);
        assert!(
            matches!(result, Err(OperationError::InvalidAttribute(_))),
            "{request:?}: {result:?}"
        );
    }
    assert_eq!(
        txn.access_review_create(&boss, &request(f.alice, &[f.rita])),
        Err(OperationError::NoMatchingEntries)
    );

    let run = start(&mut txn, f.boss, &valid);
    let rita = ident_of(&mut txn, f.rita);
    let one = |member: &str, reason: Option<String>| AccessReviewMemberDecision {
        member: member.to_string(),
        action: AccessReviewAction::Keep,
        reason,
    };
    for refused in [
        vec![],
        vec![one("rob", None)],
        vec![one("alice", None), one(&f.alice.to_string(), None)],
        vec![one("alice", Some("x".repeat(MAX_REASON + 1)))],
    ] {
        let request = AccessReviewDecisionRequest { decisions: refused };
        assert!(matches!(
            txn.access_review_decide(&rita, run, &request),
            Err(OperationError::InvalidAttribute(_))
        ));
    }
    // Members can be named. A reason with line breaks is stored as it is.
    let request = AccessReviewDecisionRequest {
        decisions: vec![one("Alice", Some("two\nlines".to_string()))],
    };
    txn.access_review_decide(&rita, run, &request)
        .expect("by name");
}

/// Built-in entries stay in built-in groups, and a high privilege group always keeps a
/// usable account.
#[qs_test]
async fn test_access_review_high_privilege(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let system = Identity::from_internal();

    assert!(matches!(
        txn.access_review_create(&system, &request(UUID_IDM_HIGH_PRIVILEGE, &[f.rita])),
        Err(OperationError::InvalidAttribute(_))
    ));
    // Reviewers of a high privilege group must be high privilege.
    add(&mut txn, UUID_IDM_ADMINS, f.alice);
    assert!(matches!(
        txn.access_review_create(&system, &request(UUID_IDM_ADMINS, &[f.rita])),
        Err(OperationError::InvalidAttribute(_))
    ));
    add(&mut txn, UUID_IDM_HIGH_PRIVILEGE, f.rita);
    txn.access_review_create(
        &system,
        &removing(request(UUID_IDM_ADMINS, &[f.rita, f.rob])),
    )
    .expect("create");
    let run = open_run(&mut txn);
    assert_eq!(
        decide(&mut txn, f.rob, run, AccessReviewAction::Keep, &[f.alice]),
        Err(OperationError::AccessDenied)
    );
    decide(
        &mut txn,
        f.rita,
        run,
        AccessReviewAction::Remove,
        &[UUID_IDM_ADMIN],
    )
    .expect("decide");
    txn.commit().expect("commit");

    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let closed = read_run(server, run, close).await;
    assert_eq!(
        outcome(&closed, UUID_IDM_ADMIN),
        not_removed(AccessReviewBlocker::BuiltIn)
    );
    assert_eq!(outcome(&closed, f.alice), REMOVED);
    assert!(is_member(server, UUID_IDM_ADMINS, UUID_IDM_ADMIN).await);
}

/// The last usable account of a high privilege group stays. Removals nobody decided on are
/// given up before those a reviewer decided.
#[qs_test]
async fn test_access_review_last_administrator(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let system = Identity::from_internal();
    add(&mut txn, UUID_IDM_HIGH_PRIVILEGE, f.group);
    add(&mut txn, UUID_IDM_HIGH_PRIVILEGE, f.rita);
    set_password(&mut txn, f.alice);
    set_password(&mut txn, f.bob);
    // carol has no credential, so nobody could administer through that account.
    let run = start_as(&mut txn, &system, &removing(request(f.group, &[f.rita])));
    decide(
        &mut txn,
        f.rita,
        run,
        AccessReviewAction::Remove,
        &[f.alice],
    )
    .expect("remove");
    decide(&mut txn, f.rita, run, AccessReviewAction::Keep, &[f.carol]).expect("keep");
    txn.commit().expect("commit");

    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let closed = read_run(server, run, close).await;
    assert_eq!(outcome(&closed, f.alice), REMOVED);
    assert_eq!(
        outcome(&closed, f.bob),
        not_removed(AccessReviewBlocker::LastAdministrator)
    );

    // Not even a decision removes the last one.
    let mut txn = server.write(close).await.expect("write");
    txn.access_review_delete(&system, "review").expect("delete");
    let run = start_as(&mut txn, &system, &request(f.group, &[f.rita]));
    decide(
        &mut txn,
        f.rita,
        run,
        AccessReviewAction::Remove,
        &[f.bob, f.carol],
    )
    .expect("remove");
    txn.commit().expect("commit");
    let close = close + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let closed = read_run(server, run, close).await;
    assert_eq!(
        outcome(&closed, f.bob),
        not_removed(AccessReviewBlocker::LastAdministrator)
    );
    assert!(is_member(server, f.group, f.bob).await);
}

fn start_as(
    txn: &mut QueryServerWriteTransaction<'_>,
    ident: &Identity,
    request: &AccessReviewCreateRequest,
) -> Uuid {
    txn.access_review_create(ident, request).expect("create");
    open_run(txn)
}

/// A group that becomes high privilege was not reviewed under the rules of one: the run is
/// cancelled and nothing is removed.
#[qs_test]
async fn test_access_review_became_high_privilege(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita]));
    decide(&mut txn, f.rita, run, AccessReviewAction::Remove, &[f.bob]).expect("remove");
    add(&mut txn, UUID_IDM_HIGH_PRIVILEGE, f.group);
    txn.commit().expect("commit");

    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let cancelled = read_run(server, run, close).await;
    assert_eq!(cancelled.summary.state, AccessReviewRunState::Cancelled);
    assert_eq!(
        cancelled.summary.cancel_reason.as_deref(),
        Some(BECAME_HIGH_PRIVILEGE)
    );
    assert!(is_member(server, f.group, f.bob).await);
}

#[qs_test]
async fn test_access_review_recurrence_and_cancel(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let repeat = WEEK * 4;
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let mut scheduled = request(f.group, &[f.rita]);
    scheduled.start = Some(OffsetDateTime::UNIX_EPOCH + ct + WEEK);
    scheduled.repeat_secs = Some(repeat.as_secs() as u32);
    let boss = ident_of(&mut txn, f.boss);
    txn.access_review_create(&boss, &scheduled).expect("create");
    assert!(open_runs(&mut txn).expect("open").is_empty());
    txn.commit().expect("commit");

    // It starts on schedule, with the members of that time.
    assert_eq!(sweep(server, ct + WEEK - HOUR).await, 0);
    let mut txn = server.write(ct + WEEK - HOUR).await.expect("write");
    drop_member(&mut txn, f.group, f.carol);
    txn.commit().expect("commit");
    let started = ct + WEEK;
    assert_eq!(sweep(server, started).await, 1);
    assert_eq!(sweep(server, started).await, 0);
    let first = open_run(&mut server.read().await.expect("read"));
    assert_eq!(read_run(server, first, started).await.members.len(), 2);

    // A cancelled run applies nothing and takes no more decisions.
    let mut txn = server.write(started).await.expect("write");
    decide(
        &mut txn,
        f.rita,
        first,
        AccessReviewAction::Remove,
        &[f.bob],
    )
    .expect("remove");
    txn.access_review_run_cancel(&boss, first).expect("cancel");
    let closed = Err(OperationError::AR0001AccessReviewNotOpen);
    assert_eq!(txn.access_review_run_cancel(&boss, first), closed);
    assert_eq!(
        decide(&mut txn, f.rita, first, AccessReviewAction::Keep, &[f.bob]),
        closed
    );
    txn.commit().expect("commit");
    assert_eq!(sweep(server, started + WEEK + SETTLE).await, 0);
    assert!(is_member(server, f.group, f.bob).await);

    // After a long outage one run starts, with the full time to decide, not one for every
    // start that was missed.
    let late = started + repeat * 3 + HOUR;
    assert_eq!(sweep(server, late).await, 1);
    let second = open_run(&mut server.read().await.expect("read"));
    assert_ne!(first, second);
    let run = read_run(server, second, late).await;
    assert!(run.summary.deadline >= OffsetDateTime::UNIX_EPOCH + late + WEEK - HOUR);
    let review = server
        .read()
        .await
        .expect("read")
        .access_review_get(&Identity::from_internal(), "review", late)
        .expect("review");
    assert_eq!(review.runs.len(), 2);
    let next = review.next_start.expect("next") - OffsetDateTime::UNIX_EPOCH;
    assert_eq!(
        next.whole_seconds() as u64,
        (started + repeat * 4).as_secs()
    );

    // Deleting the review cancels its run and keeps both.
    let mut txn = server.write(late).await.expect("write");
    txn.access_review_delete(&boss, "review").expect("delete");
    txn.commit().expect("commit");
    assert_eq!(sweep(server, late + repeat * 4).await, 0);
    assert_eq!(
        read_run(server, second, late).await.summary.state,
        AccessReviewRunState::Cancelled
    );
}

/// The group, or every reviewer, can be gone when a run is due.
#[qs_test]
async fn test_access_review_run_not_possible(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let boss = ident_of(&mut txn, f.boss);
    let mut scheduled = removing(request(f.group, &[f.rita]));
    scheduled.start = Some(OffsetDateTime::UNIX_EPOCH + ct + WEEK);
    txn.access_review_create(&boss, &scheduled).expect("create");
    let other = group(&mut txn, "other", &[f.bob]);
    scheduled.name = "other_review".to_string();
    scheduled.group = other.to_string();
    scheduled.reviewers = vec![f.rob.to_string()];
    txn.access_review_create(&boss, &scheduled).expect("create");
    txn.internal_delete_uuid(f.rita).expect("delete reviewer");
    txn.internal_delete_uuid(other).expect("delete group");
    txn.commit().expect("commit");

    assert_eq!(sweep(server, ct + WEEK).await, 2);
    let mut txn = server.read().await.expect("read");
    let runs = txn
        .access_review_run_list(&Identity::from_internal(), ct + WEEK)
        .expect("runs");
    let mut reasons: Vec<_> = runs
        .iter()
        .map(|run| (run.state, run.cancel_reason.as_deref().unwrap_or_default()))
        .collect();
    reasons.sort_by_key(|(_, reason)| *reason);
    assert_eq!(
        reasons,
        [
            (
                AccessReviewRunState::Cancelled,
                "no enabled person can review"
            ),
            (AccessReviewRunState::Cancelled, "the group was deleted"),
        ]
    );
    drop(txn);
    assert!(is_member(server, f.group, f.bob).await);
}

/// A server that does not lead a review leaves it alone, unless the lead has not done the
/// work for a while.
#[qs_test]
async fn test_access_review_takeover(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita]));
    txn.internal_modify_uuid(
        run,
        &ModifyList::new_purge_and_set(Attribute::AccessReviewLead, Value::Uuid(Uuid::new_v4())),
    )
    .expect("another lead");
    txn.commit().expect("commit");

    let due = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, due).await, 0);
    assert_eq!(sweep(server, due + TAKEOVER / 2).await, 0);
    assert_eq!(sweep(server, due + TAKEOVER).await, 1);
}

/// Reviews, runs and decisions are only written by the operations of this module, even where
/// an access control profile allows more.
#[qs_test]
async fn test_access_review_entries_protected(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita]));
    decide(&mut txn, f.rita, run, AccessReviewAction::Keep, &[f.bob]).expect("decide");
    let record = load_records(&mut txn, run).expect("records")[0].uuid;
    let review = txn.name_to_uuid("review").expect("review");

    let forgers = group(&mut txn, "forgers", &[f.bob]);
    let mut acp = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessControlProfile.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::AccessControlTargetScope.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::AccessControlReceiverGroup.to_value()
        ),
        (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
        (Attribute::Class, EntryClass::AccessControlCreate.to_value()),
        (Attribute::Class, EntryClass::AccessControlModify.to_value()),
        (Attribute::Class, EntryClass::AccessControlDelete.to_value()),
        (Attribute::Name, Value::new_iname("acp_review_forgers")),
        (Attribute::AcpReceiverGroup, Value::ReferN(forgers)),
        (
            Attribute::AcpTargetScope,
            Value::new_json_filter_s(r#"{"pres":"class"}"#).expect("filter")
        ),
        (Attribute::AcpCreateClass, EntryClass::Object.to_value()),
        (
            Attribute::AcpCreateClass,
            EntryClass::AccessReviewDecision.to_value()
        ),
        (
            Attribute::AcpCreateClass,
            EntryClass::AccessReviewChange.to_value()
        ),
        (
            Attribute::AcpModifyRemoveClass,
            EntryClass::Recycled.to_value()
        )
    );
    for attr in [
        Attribute::Class,
        Attribute::Uuid,
        Attribute::AccessReviewLead,
        Attribute::AccessReviewParent,
        Attribute::AccessReviewRecord,
    ] {
        for acp_attr in [
            Attribute::AcpSearchAttr,
            Attribute::AcpCreateAttr,
            Attribute::AcpModifyPresentAttr,
            Attribute::AcpModifyRemovedAttr,
        ] {
            acp.add_ava(acp_attr, Value::new_iutf8n(attr.as_str()));
        }
    }
    txn.internal_create(vec![acp]).expect("create profile");
    txn.commit().expect("commit");

    let mut txn = server.write(ct).await.expect("write");
    let forger = ident_of(&mut txn, f.bob);
    let refused = Err(OperationError::SystemProtectedObject);
    let forged = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessReviewDecision.to_value()
        ),
        (Attribute::Uuid, Value::Uuid(Uuid::new_v4())),
        (Attribute::AccessReviewParent, Value::Uuid(run)),
        (Attribute::AccessReviewRecord, Value::new_utf8s("{}"))
    );
    let create = CreateEvent::new_impersonate_identity(forger.clone(), vec![forged]);
    assert_eq!(txn.create(&create).map(|_| ()), refused);
    let modlist = ModifyList::new_purge_and_set(Attribute::AccessReviewLead, Value::Uuid(f.bob));
    for uuid in [review, run] {
        let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)));
        assert_eq!(
            txn.impersonate_modify(&filter, &filter, &modlist, &forger),
            refused
        );
    }
    for uuid in [review, run, record] {
        let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)));
        let delete = DeleteEvent::new_impersonate_identity(forger.clone(), filter);
        assert_eq!(txn.delete(&delete), refused);
        let modset = BTreeMap::from([(
            uuid,
            modlist.clone().validate(txn.get_schema()).expect("valid"),
        )]);
        let ident = forger.clone();
        assert_eq!(
            txn.batch_modify(&BatchModifyEvent { ident, modset }),
            refused
        );
    }

    // Nor does anyone bring back one that was deleted.
    txn.internal_delete_uuid(record).expect("delete");
    let filter = filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(record)));
    let revive = ReviveRecycledEvent::from_parts(forger, &filter, &txn).expect("event");
    assert_eq!(txn.revive_recycled(&revive), refused);
}

/// Someone who left and was added again after the decision is a member by a newer decision, so
/// the run keeps them. Other changes of the group do not get in the way of a removal.
#[qs_test]
async fn test_access_review_added_again(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let until = OffsetDateTime::UNIX_EPOCH + ct + WEEK * 4;
    let system = Identity::from_internal();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    txn.internal_modify_uuid(
        f.group,
        &ModifyList::new_append(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
    )
    .expect("class");
    let [temp, regranted, gone] = ["temp", "regranted", "gone"].map(|name| person(&mut txn, name));
    for uuid in [temp, regranted] {
        txn.grant_time_bounded_member(&system, f.group, uuid, None, until)
            .expect("grant");
    }
    add(&mut txn, f.group, gone);
    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita]));
    decide(
        &mut txn,
        f.rita,
        run,
        AccessReviewAction::Remove,
        &[f.alice, f.bob, temp, regranted],
    )
    .expect("decide");
    txn.commit().expect("commit");

    let mut txn = server.write(ct + HOUR).await.expect("write");
    drop_member(&mut txn, f.group, f.alice);
    txn.commit().expect("commit");
    let mut txn = server.write(ct + HOUR * 2).await.expect("write");
    add(&mut txn, f.group, f.alice);
    // The same grant again: only the change records tell it from the old one.
    txn.internal_modify_uuid(
        f.group,
        &ModifyList::new_remove(
            Attribute::TimeBoundedMemberAttr,
            PartialValue::TimeBoundedMember(regranted),
        ),
    )
    .expect("revoke");
    txn.grant_time_bounded_member(&system, f.group, regranted, None, until)
        .expect("grant");
    // Neither a new member, nor the deletion of one, makes bob a new member.
    let dave = person(&mut txn, "dave");
    add(&mut txn, f.group, dave);
    txn.internal_delete_uuid(gone).expect("delete");
    txn.commit().expect("commit");

    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let closed = read_run(server, run, close).await;
    let changed = not_removed(AccessReviewBlocker::Changed);
    assert_eq!(outcome(&closed, f.alice), changed);
    assert_eq!(outcome(&closed, regranted), changed);
    assert_eq!(outcome(&closed, f.bob), REMOVED);
    assert_eq!(outcome(&closed, temp), REMOVED);
    assert!(is_member(server, f.group, f.alice).await);
    assert!(is_member(server, f.group, regranted).await);
}

/// A write of the members that was not recorded could have added anyone, so nobody is removed.
#[qs_test]
async fn test_access_review_unknown_change(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita]));
    decide(&mut txn, f.rita, run, AccessReviewAction::Remove, &[f.bob]).expect("decide");
    txn.commit().expect("commit");

    let mut txn = server.write(ct + HOUR).await.expect("write");
    drop_member(&mut txn, f.group, f.carol);
    txn.internal_delete(&filter!(f_eq(
        Attribute::Class,
        EntryClass::AccessReviewChange.into()
    )))
    .expect("lose the record");
    txn.commit().expect("commit");

    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    assert_eq!(
        outcome(&read_run(server, run, close).await, f.bob),
        not_removed(AccessReviewBlocker::Changed)
    );
    assert!(is_member(server, f.group, f.bob).await);
}

#[test]
fn test_access_review_member_changes() {
    let cid = |ts| Some(Cid::new(Uuid::from_u128(1), Duration::from_secs(ts)));
    let [x, y] = [1u128, 2].map(Uuid::from_u128);
    let change = |before, after, added: &[Uuid]| Change {
        grants: false,
        before,
        after,
        added: added.iter().copied().collect(),
    };
    let may_have_added = |changes: &[Change], snapshot, current| {
        let changes = MemberChanges::new(changes, false, snapshot, current);
        [x, y].map(|member| changes.may_have_added(member))
    };
    // Nothing changed.
    assert_eq!(may_have_added(&[], cid(1), cid(1)), [false, false]);
    assert_eq!(may_have_added(&[], None, None), [false, false]);
    // Every write is known, in any order, with two in one transaction.
    let changes = [
        change(cid(3), cid(3), &[x]),
        change(cid(2), cid(3), &[]),
        change(cid(1), cid(2), &[]),
    ];
    assert_eq!(may_have_added(&changes, cid(1), cid(3)), [true, false]);
    // One is missing, or was made by a server that did not know the run.
    assert_eq!(may_have_added(&changes[..2], cid(1), cid(3)), [true, true]);
    assert_eq!(may_have_added(&changes, cid(1), cid(4)), [true, true]);
    // The other attribute says nothing about this one.
    let grants = change(cid(1), cid(2), &[]);
    let grants = [Change {
        grants: true,
        ..grants
    }];
    assert_eq!(may_have_added(&grants, cid(1), cid(2)), [true, true]);
}

/// A run whose review is gone removes nobody, even if the deletion did not cancel it.
#[qs_test]
async fn test_access_review_deleted_before_close(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita]));
    decide(&mut txn, f.rita, run, AccessReviewAction::Remove, &[f.bob]).expect("decide");
    // As when it was deleted on a server the run had not reached.
    let review = txn.name_to_uuid("review").expect("review");
    txn.internal_delete_uuid(review).expect("delete");
    txn.commit().expect("commit");

    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let cancelled = read_run(server, run, close).await;
    assert_eq!(
        cancelled.summary.cancel_reason.as_deref(),
        Some(REVIEW_DELETED)
    );
    assert!(is_member(server, f.group, f.bob).await);
}

/// What counts as an account that can still administer. A high privilege group without one is
/// left alone.
#[qs_test]
async fn test_access_review_usable_accounts(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let now = OffsetDateTime::UNIX_EPOCH + ct;
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let usable = |txn: &mut QueryServerWriteTransaction<'_>, uuid| {
        let entry = txn.internal_search_uuid(uuid).expect("entry");
        txn.access_review_account_usable(&entry, now)
            .expect("usable")
    };
    assert!(usable(&mut txn, UUID_IDM_ADMIN));
    assert!(!usable(&mut txn, f.alice));

    // An API token counts if it can write.
    let robot = Uuid::new_v4();
    let mut entry = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::ServiceAccount.to_value()),
        (Attribute::Name, Value::new_iname("robot")),
        (Attribute::DisplayName, Value::new_utf8s("robot")),
        (Attribute::Uuid, Value::Uuid(robot))
    );
    let token = |scope| {
        Value::ApiToken(
            Uuid::new_v4(),
            ApiToken {
                label: "token".to_string(),
                expiry: None,
                issued_at: now,
                issued_by: IdentityId::Internal(UUID_SYSTEM),
                scope,
            },
        )
    };
    entry.add_ava(Attribute::ApiTokenSession, token(ApiTokenScope::ReadOnly));
    txn.internal_create(vec![entry]).expect("service account");
    assert!(!usable(&mut txn, robot));
    txn.internal_modify_uuid(
        robot,
        &ModifyList::new_append(Attribute::ApiTokenSession, token(ApiTokenScope::ReadWrite)),
    )
    .expect("token");
    assert!(usable(&mut txn, robot));

    // A link to a provider does not sign in a high privilege account.
    let provider = Uuid::new_v4();
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::OAuth2Client.to_value()),
        (Attribute::Name, Value::new_iname("provider")),
        (Attribute::Uuid, Value::Uuid(provider)),
        (Attribute::OAuth2ClientId, Value::new_utf8s("client")),
        (Attribute::OAuth2ClientSecret, Value::new_utf8s("secret")),
        (
            Attribute::OAuth2AuthorisationEndpoint,
            Value::new_url_s("https://idp.example.com/authorise").expect("url")
        ),
        (
            Attribute::OAuth2TokenEndpoint,
            Value::new_url_s("https://idp.example.com/token").expect("url")
        ),
        (
            Attribute::OAuth2RequestScopes,
            Value::new_oauthscope("openid").expect("scope")
        )
    )])
    .expect("provider");
    txn.internal_modify_uuid(
        f.alice,
        &ModifyList::new_list(vec![
            Modify::Present(Attribute::Class, EntryClass::OAuth2Account.to_value()),
            Modify::Present(Attribute::OAuth2AccountProvider, Value::Refer(provider)),
            Modify::Present(
                Attribute::OAuth2AccountUniqueUserId,
                Value::new_utf8s("alice"),
            ),
            Modify::Present(
                Attribute::OAuth2AccountUniqueUserSub,
                Value::new_utf8s("alice"),
            ),
        ]),
    )
    .expect("link");
    add(&mut txn, UUID_IDM_HIGH_PRIVILEGE, f.group);
    assert!(!usable(&mut txn, f.alice));

    // Nobody in the group can sign in, so nobody is removed.
    add(&mut txn, UUID_IDM_HIGH_PRIVILEGE, f.rita);
    let run = start_as(
        &mut txn,
        &Identity::from_internal(),
        &removing(request(f.group, &[f.rita])),
    );
    decide(
        &mut txn,
        f.rita,
        run,
        AccessReviewAction::Remove,
        &[f.alice, f.bob],
    )
    .expect("decide");
    txn.commit().expect("commit");
    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let closed = read_run(server, run, close).await;
    for uuid in [f.alice, f.bob, f.carol] {
        assert_eq!(
            outcome(&closed, uuid),
            not_removed(AccessReviewBlocker::LastAdministrator)
        );
    }
}

/// An attested passkey counts until a policy no longer accepts its authenticator.
#[qs_test]
async fn test_access_review_usable_attested_passkey(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let now = OffsetDateTime::UNIX_EPOCH + ct;
    let mut txn = server.write(ct).await.expect("write");
    let alice = person(&mut txn, "alice");
    let accept = |ca| {
        let mut list = AttestationCaListBuilder::new();
        list.insert_device_x509(ca, AAGUID, "token".to_string(), Default::default())
            .expect("device");
        list.build()
    };
    let (mut token, ca) = SoftToken::new(true).expect("token");
    let (_, other_ca) = SoftToken::new(true).expect("token");
    let (accepted, other) = (accept(ca), accept(other_ca));

    let origin = Url::parse("https://idm.example.com").expect("url");
    let webauthn = WebauthnBuilder::new("example.com", &origin)
        .and_then(|builder| builder.build())
        .expect("webauthn");
    let (challenge, state) = webauthn
        .start_attested_passkey_registration(alice, "alice", "alice", None, accepted.clone(), None)
        .expect("start");
    let response = token
        .perform_register(origin, challenge.public_key, 60_000)
        .expect("register");
    let passkey = webauthn
        .finish_attested_passkey_registration(&response, &state)
        .expect("finish");
    txn.internal_modify_uuid(
        alice,
        &ModifyList::new_append(
            Attribute::AttestedPasskeys,
            Value::AttestedPasskey(Uuid::new_v4(), "token".to_string(), passkey),
        ),
    )
    .expect("passkey");

    for (policy, usable) in [(None, true), (Some(accepted), true), (Some(other), false)] {
        if let Some(policy) = policy {
            txn.internal_modify_uuid(
                UUID_IDM_ALL_ACCOUNTS,
                &ModifyList::new_purge_and_set(
                    Attribute::WebauthnAttestationCaList,
                    Value::WebauthnAttestationCaList(policy),
                ),
            )
            .expect("policy");
        }
        let entry = txn.internal_search_uuid(alice).expect("entry");
        assert_eq!(txn.access_review_account_usable(&entry, now), Ok(usable));
    }
}

/// Nobody ends a review that decides on them, directly or through a group.
#[qs_test]
async fn test_access_review_end_own_review(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let nested = group(&mut txn, "nested", &[f.rob]);
    add(&mut txn, f.group, nested);
    for uuid in [f.alice, f.rob] {
        add(&mut txn, UUID_IDM_ACCESS_REVIEW_ADMINS, uuid);
    }
    let mut repeating = request(f.group, &[f.rita]);
    repeating.repeat_secs = Some(WEEK.as_secs() as u32 * 4);
    let run = start(&mut txn, f.boss, &repeating);
    let own = Err(OperationError::AR0002AccessReviewOwnMembership);
    for uuid in [f.alice, f.rob] {
        let ident = ident_of(&mut txn, uuid);
        assert_eq!(txn.access_review_run_cancel(&ident, run), own);
        assert_eq!(txn.access_review_delete(&ident, "review"), own);
    }
    // Leaving the group does not take them out of the open run.
    drop_member(&mut txn, f.group, f.alice);
    let alice = ident_of(&mut txn, f.alice);
    assert_eq!(txn.access_review_run_cancel(&alice, run), own);
    assert_eq!(txn.access_review_delete(&alice, "review"), own);
    // Nor does waiting for the time between two runs help a member.
    let boss = ident_of(&mut txn, f.boss);
    txn.access_review_run_cancel(&boss, run).expect("cancel");
    let rob = ident_of(&mut txn, f.rob);
    assert_eq!(txn.access_review_delete(&rob, "review"), own);
    txn.access_review_delete(&boss, "review").expect("delete");
}

/// A decision counts at the close only if its reviewer could still make it. Otherwise the last
/// one that does counts, and without one the member stays and that is reported.
#[qs_test]
async fn test_access_review_reviewer_lost_rights(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let now = OffsetDateTime::UNIX_EPOCH + ct;
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let [disabled, left, manager] =
        ["disabled", "left", "manager"].map(|name| person(&mut txn, name));
    let reviewers = group(&mut txn, "reviewers", &[f.rita, disabled, left, manager]);
    let dave = person(&mut txn, "dave");
    add(&mut txn, f.group, dave);
    let run = start(&mut txn, f.boss, &request(f.group, &[reviewers]));
    let remove = AccessReviewAction::Remove;
    decide(&mut txn, f.rita, run, remove, &[f.alice, dave]).expect("rita");
    txn.commit().expect("commit");
    let mut txn = server.write(ct + HOUR).await.expect("write");
    decide(&mut txn, disabled, run, remove, &[f.alice]).expect("disabled");
    decide(&mut txn, left, run, remove, &[f.bob]).expect("left");
    decide(&mut txn, manager, run, remove, &[f.carol]).expect("manager");
    txn.internal_modify_uuid(
        disabled,
        &ModifyList::new_purge_and_set(Attribute::AccountExpire, Value::DateTime(now)),
    )
    .expect("disable");
    drop_member(&mut txn, reviewers, left);
    txn.internal_modify_uuid(
        f.carol,
        &ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(manager)),
    )
    .expect("managed by");
    txn.commit().expect("commit");

    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let closed = read_run(server, run, close).await;
    // rita had already decided the same.
    assert_eq!(outcome(&closed, f.alice), REMOVED);
    let by = |decision: &Option<AccessReviewDecision>| decision.as_ref().map(|d| d.reviewer.uuid);
    assert_eq!(by(&member(&closed, f.alice).decision), Some(f.rita));
    assert_eq!(by(&member(&closed, f.alice).void_decision), Some(disabled));
    for (uuid, reviewer) in [(f.bob, left), (f.carol, manager)] {
        assert_eq!(
            outcome(&closed, uuid),
            not_removed(AccessReviewBlocker::VoidDecision)
        );
        assert_eq!(member(&closed, uuid).decision, None);
        assert_eq!(by(&member(&closed, uuid).void_decision), Some(reviewer));
    }
    assert_eq!(outcome(&closed, dave), REMOVED);
    assert_eq!(member(&closed, dave).void_decision, None);
}

/// Where undecided members are removed, a decision that became void removes nobody: neither a
/// keep that does not count any more, nor a removal that overruled a keep that still does.
#[qs_test]
async fn test_access_review_void_decision_never_removes(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let now = OffsetDateTime::UNIX_EPOCH + ct;
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let dave = person(&mut txn, "dave");
    add(&mut txn, f.group, dave);
    let reviewers = group(&mut txn, "reviewers", &[f.rita, f.rob]);
    let run = start(&mut txn, f.boss, &removing(request(f.group, &[reviewers])));
    let (keep, remove) = (AccessReviewAction::Keep, AccessReviewAction::Remove);
    decide(&mut txn, f.rita, run, keep, &[f.bob]).expect("rita");
    decide(&mut txn, f.rita, run, remove, &[f.carol]).expect("rita");
    txn.commit().expect("commit");
    let mut txn = server.write(ct + HOUR).await.expect("write");
    decide(&mut txn, f.rob, run, keep, &[f.alice, f.carol]).expect("rob");
    decide(&mut txn, f.rob, run, remove, &[f.bob]).expect("rob");
    txn.internal_modify_uuid(
        f.rob,
        &ModifyList::new_purge_and_set(Attribute::AccountExpire, Value::DateTime(now)),
    )
    .expect("disable");
    txn.commit().expect("commit");

    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let closed = read_run(server, run, close).await;
    // Only a void keep.
    assert_eq!(
        outcome(&closed, f.alice),
        not_removed(AccessReviewBlocker::VoidDecision)
    );
    assert!(is_member(server, f.group, f.alice).await);
    // The last decision that still stands counts, whichever it is.
    assert_eq!(outcome(&closed, f.bob), KEPT);
    assert_eq!(outcome(&closed, f.carol), REMOVED);
    // Nobody decided, though rita could have.
    assert_eq!(outcome(&closed, dave), REMOVED);
}

/// Where undecided members are removed, one that no reviewer may decide on stays. The run says
/// so from the start.
#[qs_test]
async fn test_access_review_no_reviewer_may_decide(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    // Both reviewers manage alice, and only one of them carol.
    let owners = group(&mut txn, "owners", &[f.rita, f.rob]);
    for (entry, manager) in [(f.alice, owners), (f.carol, f.rita)] {
        txn.internal_modify_uuid(
            entry,
            &ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(manager)),
        )
        .expect("managed by");
    }
    let run = start(
        &mut txn,
        f.boss,
        &removing(request(f.group, &[f.rita, f.rob])),
    );
    txn.commit().expect("commit");
    let blocker = Some(AccessReviewBlocker::NoReviewer);
    let open = read_run(server, run, ct).await;
    assert_eq!(member(&open, f.alice).blocker, blocker);
    assert_eq!(member(&open, f.carol).blocker, None);

    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    let closed = read_run(server, run, close).await;
    assert_eq!(
        outcome(&closed, f.alice),
        not_removed(AccessReviewBlocker::NoReviewer)
    );
    assert!(is_member(server, f.group, f.alice).await);
    assert_eq!(outcome(&closed, f.bob), REMOVED);
    assert_eq!(outcome(&closed, f.carol), REMOVED);
}

/// Nor does an administrator end a review for a member who controls their account.
#[qs_test]
async fn test_access_review_end_for_controller(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let nested = group(&mut txn, "nested", &[f.rob]);
    add(&mut txn, f.group, nested);
    let managers = group(&mut txn, "managers", &[f.rob]);
    let [direct, through_group, other] =
        ["direct", "through_group", "other"].map(|name| person(&mut txn, name));
    for uuid in [direct, through_group, other] {
        add(&mut txn, UUID_IDM_ACCESS_REVIEW_ADMINS, uuid);
    }
    // An administrator who controls a member may end the review.
    for (entry, manager) in [(direct, f.alice), (through_group, managers), (f.bob, other)] {
        txn.internal_modify_uuid(
            entry,
            &ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(manager)),
        )
        .expect("managed by");
    }
    let mut repeating = request(f.group, &[f.rita]);
    repeating.repeat_secs = Some(WEEK.as_secs() as u32 * 4);
    let run = start(&mut txn, f.boss, &repeating);
    let own = Err(OperationError::AR0002AccessReviewOwnMembership);
    for uuid in [direct, through_group] {
        let ident = ident_of(&mut txn, uuid);
        assert_eq!(txn.access_review_run_cancel(&ident, run), own);
        assert_eq!(txn.access_review_delete(&ident, "review"), own);
    }
    let other = ident_of(&mut txn, other);
    txn.access_review_run_cancel(&other, run).expect("cancel");
    // The same without an open run.
    for uuid in [direct, through_group] {
        let ident = ident_of(&mut txn, uuid);
        assert_eq!(txn.access_review_delete(&ident, "review"), own);
    }
    txn.access_review_delete(&other, "review").expect("delete");
}

/// As above, for the rule that reviewers of a high privilege group are high privilege.
#[qs_test]
async fn test_access_review_reviewer_lost_high_privilege(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    add(&mut txn, UUID_IDM_HIGH_PRIVILEGE, f.group);
    add(&mut txn, UUID_IDM_HIGH_PRIVILEGE, f.rita);
    set_password(&mut txn, f.alice);
    let system = Identity::from_internal();
    let run = start_as(&mut txn, &system, &request(f.group, &[f.rita]));
    decide(&mut txn, f.rita, run, AccessReviewAction::Remove, &[f.bob]).expect("decide");
    drop_member(&mut txn, UUID_IDM_HIGH_PRIVILEGE, f.rita);
    txn.commit().expect("commit");
    let close = ct + WEEK + SETTLE;
    assert_eq!(sweep(server, close).await, 1);
    assert_eq!(
        outcome(&read_run(server, run, close).await, f.bob),
        not_removed(AccessReviewBlocker::VoidDecision)
    );
}

/// Nobody decides on an account they control, or on whoever controls theirs, however nested.
#[qs_test]
async fn test_access_review_conflict_of_interest(server: &QueryServer) {
    let mut txn = server
        .write(duration_from_epoch_now())
        .await
        .expect("write");
    let f = setup(&mut txn);
    let set_manager = |txn: &mut QueryServerWriteTransaction<'_>, entry, manager| {
        txn.internal_modify_uuid(
            entry,
            &ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(manager)),
        )
        .expect("managed by");
    };
    // The managers of rita are a group. One of them, erin, is in the reviewed group, nested.
    let [erin, frank] = ["erin", "frank"].map(|name| person(&mut txn, name));
    let nested = group(&mut txn, "nested", &[erin]);
    add(&mut txn, f.group, nested);
    add(&mut txn, f.group, erin);
    let managers = group(&mut txn, "managers", &[erin, frank]);
    set_manager(&mut txn, f.rita, managers);
    // rob manages alice through a group, and frank, who is in a second nested group.
    let owners = group(&mut txn, "owners", &[f.rob]);
    set_manager(&mut txn, f.alice, owners);
    set_manager(&mut txn, frank, f.rob);
    let second = group(&mut txn, "second", &[frank]);
    add(&mut txn, f.group, second);

    let run = start(&mut txn, f.boss, &request(f.group, &[f.rita, f.rob]));
    let own = Err(OperationError::AR0002AccessReviewOwnMembership);
    let keep = AccessReviewAction::Keep;
    for member in [erin, nested, second] {
        assert_eq!(decide(&mut txn, f.rita, run, keep, &[member]), own);
    }
    for member in [f.alice, second] {
        assert_eq!(decide(&mut txn, f.rob, run, keep, &[member]), own);
    }
    decide(&mut txn, f.rita, run, keep, &[f.alice, f.bob]).expect("rita");
    decide(&mut txn, f.rob, run, keep, &[erin, nested, f.bob]).expect("rob");

    // What waits for them agrees: carol is left for both, and then only the group that
    // neither may decide on.
    let ct = duration_from_epoch_now();
    let waiting = |txn: &mut QueryServerWriteTransaction<'_>, who: Uuid, ct: Duration| {
        let ident = ident_of(txn, who);
        runs_to_decide(txn, &ident, OffsetDateTime::UNIX_EPOCH + ct)
            .expect("to decide")
            .into_iter()
            .map(|run| run.uuid)
            .collect::<Vec<_>>()
    };
    for reviewer in [f.rita, f.rob] {
        assert_eq!(waiting(&mut txn, reviewer, ct), vec![run]);
        assert!(waiting(&mut txn, reviewer, ct + 2 * WEEK).is_empty());
    }
    // boss sees every run as a review administrator, and decides on none.
    for other in [f.boss, f.bob] {
        assert!(waiting(&mut txn, other, ct).is_empty());
    }
    decide(&mut txn, f.rob, run, keep, &[f.carol]).expect("rob");
    for reviewer in [f.rita, f.rob] {
        assert!(waiting(&mut txn, reviewer, ct).is_empty());
    }
}

#[qs_test]
async fn test_access_review_limits(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let many: Vec<Uuid> = (0..=MAX_MEMBERS)
        .map(|i| person(&mut txn, &format!("many{i}")))
        .collect();
    let boss = ident_of(&mut txn, f.boss);

    // At the limit it works, above it the review is refused.
    let large = group(&mut txn, "large", &many[1..]);
    let mut scheduled = request(large, &[f.rita]);
    scheduled.start = Some(OffsetDateTime::UNIX_EPOCH + ct + WEEK);
    txn.access_review_create(&boss, &scheduled).expect("create");
    add(&mut txn, large, many[0]);
    scheduled.name = "too_large".to_string();
    assert!(matches!(
        txn.access_review_create(&boss, &scheduled),
        Err(OperationError::InvalidAttribute(_))
    ));

    // How often members can be decided on is limited.
    let run = start(&mut txn, f.boss, &{
        let mut small = request(f.group, &[f.rita]);
        small.name = "small".to_string();
        small
    });
    let all = [f.alice, f.bob, f.carol];
    for _ in 0..MAX_ROUNDS {
        decide(&mut txn, f.rita, run, AccessReviewAction::Keep, &all).expect("decide");
    }
    assert!(matches!(
        decide(&mut txn, f.rita, run, AccessReviewAction::Keep, &[f.bob]),
        Err(OperationError::InvalidAttribute(_))
    ));
    // That does not use up the share of the others, also of one who joined later. Together
    // they are limited by how many can review.
    let system = Identity::from_internal();
    txn.access_review_delete(&system, "small").expect("delete");
    let reviewers = group(&mut txn, "reviewers", &[f.rita]);
    let run = start(&mut txn, f.boss, &{
        let mut small = request(f.group, &[reviewers]);
        small.name = "second".to_string();
        small
    });
    for _ in 0..MAX_ROUNDS {
        decide(&mut txn, f.rita, run, AccessReviewAction::Keep, &all).expect("decide");
    }
    add(&mut txn, reviewers, f.rob);
    decide(&mut txn, f.rob, run, AccessReviewAction::Keep, &[f.bob]).expect("rob");
    drop_member(&mut txn, reviewers, f.rita);
    assert!(matches!(
        decide(&mut txn, f.rob, run, AccessReviewAction::Keep, &[f.bob]),
        Err(OperationError::InvalidAttribute(_))
    ));
    txn.access_review_delete(&system, "second").expect("delete");
    txn.commit().expect("commit");

    // A group that grew past it by the start has its run cancelled.
    assert_eq!(sweep(server, ct + WEEK).await, 1);
    let mut txn = server.read().await.expect("read");
    let review = txn
        .access_review_get(&system, "review", ct + WEEK)
        .expect("review");
    assert_eq!(
        review.runs[0].cancel_reason.as_deref(),
        Some("the group has too many direct members")
    );
}

/// The API token of a service account does not decide, even if its account is among the
/// reviewers. Persons have no API tokens.
#[qs_test]
async fn test_access_review_api_token(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let now = OffsetDateTime::UNIX_EPOCH + ct;
    let mut txn = server.write(ct).await.expect("write");
    let f = setup(&mut txn);
    let [robot, token] = [(); 2].map(|()| Uuid::new_v4());
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::ServiceAccount.to_value()),
        (Attribute::Name, Value::new_iname("robot")),
        (Attribute::DisplayName, Value::new_utf8s("robot")),
        (Attribute::Uuid, Value::Uuid(robot)),
        (
            Attribute::ApiTokenSession,
            Value::ApiToken(
                token,
                ApiToken {
                    label: "token".to_string(),
                    expiry: None,
                    issued_at: now,
                    issued_by: IdentityId::Internal(UUID_SYSTEM),
                    scope: ApiTokenScope::ReadWrite,
                },
            )
        )
    )])
    .expect("service account");
    let reviewers = group(&mut txn, "reviewers", &[robot, f.rita]);
    let run = start(&mut txn, f.boss, &request(f.group, &[reviewers]));
    let entry = txn.internal_search_uuid(robot).expect("robot");
    let ident = Identity::new(
        IdentType::User(IdentUser { entry }),
        Source::Internal,
        token,
        AccessScope::ReadWrite,
        Limits::api_token(),
        None,
    );
    let remove_bob = decisions(AccessReviewAction::Remove, &[f.bob]);
    assert_eq!(
        txn.access_review_decide(&ident, run, &remove_bob),
        Err(OperationError::AccessDenied)
    );
    let rita = ident_of(&mut txn, f.rita);
    txn.access_review_decide(&rita, run, &remove_bob)
        .expect("rita");
}

#[test]
fn test_access_review_next_start() {
    let at = |secs| OffsetDateTime::UNIX_EPOCH + Duration::from_secs(secs);
    assert_eq!(next_start(at(1000), None, at(1000)), None);
    assert_eq!(next_start(at(1000), Some(100), at(1000)), Some(at(1100)));
    assert_eq!(next_start(at(1000), Some(100), at(1099)), Some(at(1100)));
    assert_eq!(next_start(at(1000), Some(100), at(1100)), Some(at(1200)));
    assert_eq!(next_start(at(1000), Some(100), at(1950)), Some(at(2000)));
}

/// The order decisions reach a server in does not matter, and a decision on oneself, on
/// someone else than a member, or after the deadline never counts.
#[test]
fn test_access_review_tally() {
    let at = |secs| OffsetDateTime::UNIX_EPOCH + Duration::from_secs(secs);
    let [one, two, x, y] = [1u128, 2, 10, 11].map(Uuid::from_u128);
    let member = SnapshotMember {
        spn: None,
        kind: AccessReviewMemberKind::Person,
        assigned: true,
        by_rule: false,
        grant: None,
        nested_members: None,
        also_through: BTreeSet::new(),
    };
    let snapshot = Snapshot {
        member_cid: None,
        grant_cid: None,
        review_name: "r".to_string(),
        group: AccessReviewPrincipal {
            uuid: Uuid::from_u128(100),
            spn: None,
        },
        reviewers: BTreeMap::new(),
        reviewer_count: 1,
        undecidable: BTreeSet::new(),
        undecided: AccessReviewAction::Keep,
        start: at(0),
        deadline: at(100),
        members: [one, x].map(|uuid| (uuid, member.clone())).into(),
    };
    let record = |id: u128, reviewer, time, member, action| Record {
        reviewer: AccessReviewPrincipal {
            uuid: reviewer,
            spn: None,
        },
        time,
        decisions: BTreeMap::from([(
            member,
            RecordDecision {
                action,
                reason: None,
            },
        )]),
        uuid: Uuid::from_u128(id),
    };
    let mut records = vec![
        record(1, one, at(10), x, AccessReviewAction::Keep),
        // At the same time: the higher reviewer uuid wins, on every server.
        record(2, two, at(20), x, AccessReviewAction::Remove),
        record(3, one, at(20), x, AccessReviewAction::Keep),
        record(4, one, at(30), one, AccessReviewAction::Keep),
        record(5, two, at(30), y, AccessReviewAction::Remove),
        record(6, one, at(100), x, AccessReviewAction::Keep),
    ];
    for _ in 0..records.len() {
        records.rotate_left(1);
        let counted = tally(&records, &snapshot);
        assert_eq!(counted.len(), 1);
        let order: Vec<_> = counted[&x].iter().map(|(r, _)| r.uuid.as_u128()).collect();
        assert_eq!(order, [2, 3, 1]);
    }
}
