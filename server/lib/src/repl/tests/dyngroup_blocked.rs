//! Kubidm: dynamic groups that end up in a built-in group, or with a rule that depends on itself,
//! because of changes on more than one server.

use super::stale_memberof::wrong_memberships;
use super::{repl_entry, repl_group, repl_initialise, repl_modify, repl_pull, repl_settle};
use crate::credential::Credential;
use crate::plugins::dyngroup_blocked::{find_reason, Reason};
use crate::prelude::*;
use crate::testkit::setup_test;
use crate::value::TimeBoundedMember;
use kubidm_proto::internal::Filter as ProtoFilter;
use std::collections::BTreeSet;
use time::OffsetDateTime;

const SECOND: Duration = Duration::from_secs(1);

/// The rule matches the description `matches`. In [`TEAM`] once a test puts it there.
const DYNAMIC: Uuid = uuid::uuid!("71a7c1de-52a5-4f7e-9d0b-0a1b2c3d4e01");
const TEAM: Uuid = uuid::uuid!("71a7c1de-52a5-4f7e-9d0b-0a1b2c3d4e02");
const OUTER: Uuid = uuid::uuid!("71a7c1de-52a5-4f7e-9d0b-0a1b2c3d4e03");
/// The rules match those that are in the group [`STAFF`].
const FIRST: Uuid = uuid::uuid!("71a7c1de-52a5-4f7e-9d0b-0a1b2c3d4e04");
const LAST: Uuid = uuid::uuid!("71a7c1de-52a5-4f7e-9d0b-0a1b2c3d4e05");
const OTHER_DYNAMIC: Uuid = uuid::uuid!("71a7c1de-52a5-4f7e-9d0b-0a1b2c3d4e07");
const STAFF: Uuid = uuid::uuid!("71a7c1de-52a5-4f7e-9d0b-0a1b2c3d4e06");
const MATCHING: Uuid = uuid::uuid!("71a7c1de-52a5-4f7e-9d0b-0a1b2c3d4e11");
const LATER: Uuid = uuid::uuid!("71a7c1de-52a5-4f7e-9d0b-0a1b2c3d4e12");
const WORKER: Uuid = uuid::uuid!("71a7c1de-52a5-4f7e-9d0b-0a1b2c3d4e13");
const ADMINISTRATOR: Uuid = uuid::uuid!("71a7c1de-52a5-4f7e-9d0b-0a1b2c3d4e14");

const BUILTIN: Uuid = UUID_IDM_PEOPLE_ADMINS;

fn person(uuid: Uuid, name: &str, description: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (Attribute::Description, Value::new_utf8s(description)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )
}

fn described(text: &str) -> ProtoFilter {
    ProtoFilter::Eq(Attribute::Description.to_string(), text.to_string())
}

fn is_in_group(group: Uuid) -> ProtoFilter {
    ProtoFilter::Eq(Attribute::MemberOf.to_string(), group.to_string())
}

fn dyngroup(uuid: Uuid, name: &str, rule: ProtoFilter) -> EntryInitNew {
    let mut group = repl_group(uuid, name);
    group.add_ava(Attribute::Class, EntryClass::DynGroup.to_value());
    group.add_ava(Attribute::DynGroupFilter, Value::JsonFilt(rule));
    group
}

fn add(member: Uuid) -> Vec<Modify> {
    vec![Modify::Present(Attribute::Member, Value::ReferN(member))]
}

fn remove(member: Uuid) -> Vec<Modify> {
    vec![Modify::Removed(
        Attribute::Member,
        PartialValue::Refer(member),
    )]
}

fn set(attr: Attribute, value: Value) -> Vec<Modify> {
    vec![Modify::Purged(attr.clone()), Modify::Present(attr, value)]
}

fn rule(rule: ProtoFilter) -> Vec<Modify> {
    set(Attribute::DynGroupFilter, Value::JsonFilt(rule))
}

fn password() -> Value {
    let policy = kubidm_lib_crypto::CryptoPolicy::minimum();
    let credential = Credential::new_password_only(
        &policy,
        "a long enough password",
        OffsetDateTime::UNIX_EPOCH,
    )
    .expect("credential");
    Value::new_credential("primary", credential)
}

async fn initialise(from: &QueryServer, to: &QueryServer, ct: Duration) {
    let mut from = from.read().await.unwrap();
    let mut to = to.write(ct).await.unwrap();
    repl_initialise(&mut from, &mut to)
        .and_then(|()| to.commit())
        .expect("initialise");
}

/// All servers have the groups and people, in no relation that matters. Returns the time to go
/// on from.
async fn setup(servers: &[&QueryServer]) -> Duration {
    let ct = duration_from_epoch_now();
    let (first, others) = servers.split_first().unwrap();
    for other in others {
        initialise(first, other, ct).await;
    }
    let mut administrator = person(ADMINISTRATOR, "administrator", "none");
    administrator.set_ava(Attribute::PrimaryCredential, [password()]);
    let mut matching = person(MATCHING, "matching", "matches");
    matching.set_ava(Attribute::PrimaryCredential, [password()]);

    let mut txn = first.write(ct + SECOND).await.unwrap();
    txn.internal_create(vec![
        administrator,
        matching,
        person(LATER, "later", "none"),
        person(WORKER, "worker", "none"),
        repl_group(TEAM, "team"),
        repl_group(OUTER, "outer"),
        repl_group(STAFF, "staff"),
        dyngroup(DYNAMIC, "dynamic", described("matches")),
    ])
    .expect("create");
    txn.internal_create(vec![
        dyngroup(FIRST, "first", is_in_group(STAFF)),
        dyngroup(LAST, "last", is_in_group(STAFF)),
    ])
    .expect("create");
    for (group, member) in [(STAFF, WORKER), (UUID_IDM_ADMINS, ADMINISTRATOR)] {
        txn.internal_modify_uuid(group, &ModifyList::new_list(add(member)))
            .expect("add");
    }
    txn.commit().expect("commit");
    repl_settle(servers, ct + SECOND * 2).await;
    for server in servers {
        assert_eq!(members(server, DYNAMIC).await, BTreeSet::from([MATCHING]));
        assert_eq!(members(server, FIRST).await, BTreeSet::from([WORKER]));
    }
    ct + SECOND * 3
}

async fn members(server: &QueryServer, group: Uuid) -> BTreeSet<Uuid> {
    repl_entry(server, group)
        .await
        .get_ava_refer(Attribute::DynMember)
        .cloned()
        .unwrap_or_default()
}

async fn is_in(server: &QueryServer, who: Uuid, group: Uuid) -> bool {
    repl_entry(server, who)
        .await
        .attribute_equality(Attribute::MemberOf, &PartialValue::Refer(group))
}

/// The members of each of `groups` are the same on all servers, and every `memberof` is right.
async fn assert_all(servers: &[&QueryServer], ct: Duration, groups: &[(Uuid, &[Uuid])]) {
    for (i, server) in servers.iter().enumerate() {
        for (group, expected) in groups {
            assert_eq!(
                members(server, *group).await,
                expected.iter().copied().collect(),
                "server {i}, {group}"
            );
        }
        let wrong = wrong_memberships(server, ct).await;
        assert!(wrong.is_empty(), "server {i}: {wrong:#?}");
    }
}

/// `server` starts again, with nothing but its database.
async fn restart(server: &QueryServer, ct: Duration) {
    let mut txn = server.write(ct).await.unwrap();
    *txn.get_dyngroup_cache() = Default::default();
    txn.set_phase_bootstrap();
    txn.commit().expect("commit");
    server
        .initialise_helper(ct, DOMAIN_TGT_LEVEL)
        .await
        .expect("start");
}

/// One server puts the dynamic group in a group, the other one puts that in a built-in group.
async fn meet_in_builtin(a: &QueryServer, b: &QueryServer, b_first: bool) {
    let c = &setup_test(Default::default()).await;
    let ct = setup(&[a, b, c]).await;
    repl_modify(a, ct, TEAM, add(DYNAMIC)).await;
    repl_modify(b, ct + SECOND, BUILTIN, add(OUTER)).await;
    repl_modify(b, ct + SECOND, OUTER, add(TEAM)).await;
    assert!(is_in(a, MATCHING, TEAM).await);
    let ct = ct + SECOND * 2;
    // The third server only hears of it through the others.
    let (from, to) = if b_first { (a, b) } else { (b, a) };
    assert!(repl_pull(from, to, ct).await);
    assert!(repl_pull(to, c, ct).await);
    for server in [to, c] {
        assert_all(&[server], ct, &[(DYNAMIC, &[])]).await;
        assert!(!is_in(server, MATCHING, BUILTIN).await);
        assert!(!is_in(server, MATCHING, TEAM).await);
        assert!(is_in(server, DYNAMIC, BUILTIN).await);
    }
    repl_settle(&[a, b, c], ct + SECOND).await;

    // Whoever comes to match the rule gets nothing, also after a restart and a refresh.
    let ct = ct + SECOND * 2;
    repl_modify(
        b,
        ct,
        LATER,
        set(Attribute::Description, Value::new_utf8s("matches")),
    )
    .await;
    repl_settle(&[a, b, c], ct + SECOND).await;
    assert_all(&[a, b, c], ct, &[(DYNAMIC, &[])]).await;
    restart(a, ct + SECOND * 2).await;
    initialise(a, c, ct + SECOND * 2).await;
    assert_all(&[a, b, c], ct, &[(DYNAMIC, &[])]).await;

    // Corrected on one server: all have the members of the rule again.
    let ct = ct + SECOND * 3;
    repl_modify(c, ct, OUTER, remove(TEAM)).await;
    assert_all(&[c], ct, &[(DYNAMIC, &[MATCHING, LATER])]).await;
    repl_settle(&[a, b, c], ct + SECOND).await;
    assert_all(&[a, b, c], ct, &[(DYNAMIC, &[MATCHING, LATER])]).await;
    for server in [a, b, c] {
        assert!(is_in(server, LATER, TEAM).await);
        assert!(!is_in(server, LATER, BUILTIN).await);
    }
}

#[qs_pair_test]
async fn test_repl_dyngroup_in_builtin(a: &QueryServer, b: &QueryServer) {
    meet_in_builtin(a, b, false).await;
}

#[qs_pair_test]
async fn test_repl_dyngroup_in_builtin_other_order(a: &QueryServer, b: &QueryServer) {
    meet_in_builtin(a, b, true).await;
}

/// Two servers each change a rule so that together they depend on each other.
#[qs_pair_test]
async fn test_repl_dyngroup_rules_meet(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let either = |group: Uuid| {
        rule(ProtoFilter::Or(vec![
            is_in_group(STAFF),
            is_in_group(group),
        ]))
    };
    repl_modify(a, ct, FIRST, either(LAST)).await;
    repl_modify(b, ct, LAST, either(FIRST)).await;
    repl_settle(&[a, b], ct + SECOND).await;
    assert_all(&[a, b], ct, &[(FIRST, &[]), (LAST, &[])]).await;

    // Without this the worker would stay in both after leaving the staff.
    let ct = ct + SECOND * 2;
    repl_modify(b, ct, STAFF, remove(WORKER)).await;
    repl_modify(b, ct, STAFF, add(LATER)).await;
    repl_settle(&[a, b], ct + SECOND).await;
    restart(b, ct + SECOND * 2).await;
    assert_all(&[a, b], ct, &[(FIRST, &[]), (LAST, &[])]).await;

    // One corrected rule is enough for both.
    let ct = ct + SECOND * 3;
    repl_modify(a, ct, LAST, rule(is_in_group(STAFF))).await;
    repl_settle(&[a, b], ct + SECOND).await;
    assert_all(&[a, b], ct, &[(FIRST, &[LATER]), (LAST, &[LATER])]).await;

    // The same if the end comes from deleting the other one, which has no members then.
    let ct = ct + SECOND * 2;
    repl_modify(a, ct, LAST, either(FIRST)).await;
    repl_settle(&[a, b], ct + SECOND).await;
    assert_all(&[a, b], ct, &[(FIRST, &[]), (LAST, &[])]).await;
    let mut txn = b.write(ct + SECOND * 2).await.unwrap();
    txn.internal_modify_uuid(
        FIRST,
        &ModifyList::new_list(rule(ProtoFilter::Or(vec![
            described("matches"),
            is_in_group(TEAM),
        ]))),
    )
    .expect("rule");
    txn.commit().expect("commit");
    repl_settle(&[a, b], ct + SECOND * 3).await;
    assert_all(
        &[a, b],
        ct,
        &[(FIRST, &[MATCHING]), (LAST, &[MATCHING, LATER])],
    )
    .await;
}

/// The rule names a group, and another server puts the dynamic group in it through others. One of
/// them is there only because of a rule.
#[qs_pair_test]
async fn test_repl_dyngroup_rule_and_nesting_meet(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    repl_modify(a, ct, FIRST, rule(is_in_group(DYNAMIC))).await;
    assert_all(&[a], ct, &[(FIRST, &[MATCHING])]).await;
    // TEAM comes to match the rule of DYNAMIC.
    repl_modify(b, ct, TEAM, add(FIRST)).await;
    repl_modify(
        b,
        ct,
        TEAM,
        set(Attribute::Description, Value::new_utf8s("matches")),
    )
    .await;
    repl_modify(b, ct, OUTER, add(LAST)).await;
    repl_modify(a, ct, LAST, rule(is_in_group(OUTER))).await;
    repl_settle(&[a, b], ct + SECOND).await;
    for server in [a, b] {
        assert_eq!(
            members(server, DYNAMIC).await,
            BTreeSet::from([MATCHING, TEAM])
        );
        assert_eq!(members(server, FIRST).await, BTreeSet::new());
    }
    repl_modify(a, ct + SECOND * 2, OUTER, add(WORKER)).await;
    repl_settle(&[a, b], ct + SECOND * 3).await;
    assert_all(&[a, b], ct, &[(LAST, &[])]).await;

    let ct = ct + SECOND * 4;
    repl_modify(a, ct, TEAM, remove(FIRST)).await;
    repl_modify(b, ct, OUTER, remove(LAST)).await;
    repl_settle(&[a, b], ct + SECOND).await;
    assert_all(
        &[a, b],
        ct,
        &[(FIRST, &[MATCHING, TEAM]), (LAST, &[WORKER])],
    )
    .await;
}

/// The dynamic group is emptied even if only its members could sign in with a high privilege, on
/// each server, whatever it heard first. An ordinary administrator, whose access the server gives
/// back with `recover-account`, corrects it with the command from the log.
#[qs_pair_test]
async fn test_repl_dyngroup_last_administrators(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    repl_modify(a, ct, TEAM, add(DYNAMIC)).await;
    repl_modify(a, ct, BUILTIN, add(TEAM)).await;
    repl_modify(a, ct + SECOND, UUID_IDM_ADMINS, remove(ADMINISTRATOR)).await;
    repl_settle(&[a, b], ct + SECOND * 2).await;
    assert_all(&[a, b], ct, &[(DYNAMIC, &[])]).await;
    restart(b, ct + SECOND * 3).await;
    assert_all(&[a, b], ct, &[(DYNAMIC, &[])]).await;

    let ct = ct + SECOND * 4;
    let as_idm_admin = async |group: Uuid, change: Vec<Modify>| {
        let mut txn = a.write(ct).await.unwrap();
        let admin = txn.internal_search_uuid(UUID_IDM_ADMIN).unwrap();
        let ident = Identity::from_impersonate_entry_readwrite(admin);
        let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(group)));
        txn.impersonate_modify(&filter, &filter, &ModifyList::new_list(change), &ident)
            .and_then(|()| txn.commit())
    };
    // The team is high privilege now, so it can't be changed by them.
    assert_eq!(
        as_idm_admin(TEAM, remove(DYNAMIC)).await,
        Err(OperationError::AccessDenied)
    );
    as_idm_admin(BUILTIN, remove(TEAM)).await.expect("correct");
    repl_settle(&[a, b], ct + SECOND).await;
    assert_all(&[a, b], ct, &[(DYNAMIC, &[MATCHING])]).await;
}

/// `idm_admin` or `admin` may take a member out of every built-in group, as the log says.
#[qs_test]
async fn test_dyngroup_correct_every_builtin(server: &QueryServer) {
    let ct = setup(&[server]).await;
    let mut txn = server.write(ct).await.unwrap();
    let groups: Vec<_> = txn
        .internal_search(filter!(f_eq(Attribute::Class, EntryClass::Group.into())))
        .unwrap()
        .iter()
        .filter(|group| {
            group.get_uuid() < DYNAMIC_RANGE_MINIMUM_UUID
                && !group.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into())
        })
        .map(|group| (group.get_uuid(), group.get_display_id()))
        .collect();
    let (mut refused, mut by_admin) = (Vec::new(), Vec::new());
    for (group, name) in groups {
        txn.internal_modify_uuid(group, &ModifyList::new_list(add(TEAM)))
            .expect("add");
        let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(group)));
        let change = ModifyList::new_list(remove(TEAM));
        let mut may = Vec::new();
        for who in [UUID_IDM_ADMIN, UUID_ADMIN] {
            let entry = txn.internal_search_uuid(who).unwrap();
            let ident = Identity::from_impersonate_entry_readwrite(entry);
            let done = txn.impersonate_modify(&filter, &filter, &change, &ident);
            may.push(done.is_ok());
        }
        if !may.contains(&true) {
            refused.push(name);
        } else if !may[0] {
            by_admin.push(name);
        }
    }
    assert_eq!(refused, Vec::<String>::new());
    // The book names examples of those that only `admin` may change.
    for name in ["idm_access_control_admins", "domain_admins"] {
        assert!(by_admin
            .iter()
            .any(|group: &String| group.starts_with(name)));
    }
}

/// A rule about those that are not in a group doesn't let them in when the group is emptied, also
/// if the rule names a group around it or one that follows it.
#[qs_pair_test]
async fn test_repl_dyngroup_excludes_blocked(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let not_in = |group: Uuid| {
        rule(ProtoFilter::And(vec![
            ProtoFilter::Eq(Attribute::Class.to_string(), "person".to_string()),
            ProtoFilter::AndNot(Box::new(is_in_group(group))),
        ]))
    };
    repl_modify(a, ct, TEAM, add(DYNAMIC)).await;
    let all: BTreeSet<Uuid> = BTreeSet::from([ADMINISTRATOR, LATER, WORKER]);
    let mut ct = ct + SECOND;
    // `LAST` follows the team for the third one.
    for (excluded, last) in [(DYNAMIC, STAFF), (TEAM, STAFF), (LAST, TEAM)] {
        repl_modify(a, ct, LAST, rule(is_in_group(last))).await;
        repl_modify(a, ct, FIRST, not_in(excluded)).await;
        repl_settle(&[a, b], ct + SECOND).await;
        for server in [a, b] {
            assert_eq!(members(server, FIRST).await, all);
        }
        repl_modify(
            b,
            ct + SECOND * 2,
            UUID_IDM_UNIX_AUTHENTICATION_READ,
            add(TEAM),
        )
        .await;
        repl_settle(&[a, b], ct + SECOND * 3).await;
        assert_all(&[a, b], ct, &[(DYNAMIC, &[]), (FIRST, &[])]).await;
        restart(a, ct + SECOND * 4).await;
        assert_all(&[a, b], ct, &[(DYNAMIC, &[]), (FIRST, &[])]).await;
        ct += SECOND * 5;
        repl_modify(a, ct, UUID_IDM_UNIX_AUTHENTICATION_READ, remove(TEAM)).await;
        repl_settle(&[a, b], ct + SECOND).await;
        for server in [a, b] {
            assert_eq!(members(server, FIRST).await, all);
        }
        ct += SECOND * 2;
    }
    // A rule that only follows an emptied group keeps its other members.
    repl_modify(a, ct, TEAM, add(LATER)).await;
    repl_modify(a, ct, UUID_IDM_UNIX_AUTHENTICATION_READ, add(TEAM)).await;
    assert_all(&[a], ct, &[(DYNAMIC, &[]), (LAST, &[DYNAMIC, LATER])]).await;
}

/// A temporary membership in a built-in group counts while it is valid.
#[qs_test]
async fn test_dyngroup_temporary_in_builtin(server: &QueryServer) {
    let ct = setup(&[server]).await;
    repl_modify(server, ct, TEAM, add(DYNAMIC)).await;
    let until = OffsetDateTime::UNIX_EPOCH + ct + SECOND * 3600;
    let grant = TimeBoundedMember::new(TEAM, None, until);
    repl_modify(
        server,
        ct,
        UUID_IDM_UNIX_AUTHENTICATION_READ,
        vec![
            Modify::Present(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
            Modify::Present(
                Attribute::TimeBoundedMemberAttr,
                Value::TimeBoundedMember(grant),
            ),
        ],
    )
    .await;
    assert_all(&[server], ct, &[(DYNAMIC, &[])]).await;
    // It ends by itself, or someone ends it.
    let mut txn = server.write(ct + SECOND * 3601).await.unwrap();
    txn.refresh_time_bounded_memberships().expect("refresh");
    assert!(txn
        .internal_search_uuid(DYNAMIC)
        .unwrap()
        .attribute_equality(Attribute::DynMember, &PartialValue::Refer(MATCHING)));
    drop(txn);
    let ct = ct + SECOND;
    repl_modify(
        server,
        ct,
        UUID_IDM_UNIX_AUTHENTICATION_READ,
        vec![Modify::Purged(Attribute::TimeBoundedMemberAttr)],
    )
    .await;
    assert_all(&[server], ct, &[(DYNAMIC, &[MATCHING])]).await;
}

/// A dynamic group follows the rule of another one like any other entry, but never its own.
#[qs_pair_test]
async fn test_repl_dyngroup_matches_rule(a: &QueryServer, b: &QueryServer) {
    let mut ct = setup(&[a, b]).await;
    for with_rule in [false, true] {
        for (text, expected) in [
            ("matches", BTreeSet::from([MATCHING, FIRST])),
            ("none", BTreeSet::from([MATCHING])),
        ] {
            let mut change = set(Attribute::Description, Value::new_utf8s(text));
            if with_rule {
                change.extend(rule(is_in_group(if text == "none" {
                    STAFF
                } else {
                    OUTER
                })));
            }
            repl_modify(a, ct, FIRST, change.clone()).await;
            repl_modify(
                a,
                ct,
                DYNAMIC,
                set(Attribute::Description, Value::new_utf8s(text)),
            )
            .await;
            assert_eq!(members(a, DYNAMIC).await, expected);
            repl_settle(&[a, b], ct + SECOND).await;
            assert_eq!(members(b, DYNAMIC).await, expected);
            assert_all(&[a, b], ct, &[]).await;
            ct += SECOND * 2;
        }
    }
    let mut group = dyngroup(OTHER_DYNAMIC, "other_dynamic", described("nobody"));
    group.add_ava(Attribute::Description, Value::new_utf8s("matches"));
    let mut txn = a.write(ct).await.unwrap();
    txn.internal_create(vec![group]).expect("create");
    txn.commit().expect("commit");
    repl_settle(&[a, b], ct + SECOND).await;
    assert_all(&[a, b], ct, &[(DYNAMIC, &[MATCHING, OTHER_DYNAMIC])]).await;
}

/// Change `target` as `idm_admin` would, so that the rules of `plugins::dyngroup_admin` apply.
async fn modify_as_admin(
    server: &QueryServer,
    ct: Duration,
    target: Uuid,
    change: Vec<Modify>,
) -> Result<(), OperationError> {
    let mut txn = server.write(ct).await.unwrap();
    let admin = txn.internal_search_uuid(UUID_IDM_ADMIN).expect("admin");
    let event = ModifyEvent::new_impersonate_identity(
        Identity::from_impersonate_entry_readwrite(admin),
        filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(target))),
        ModifyList::new_list(change),
    );
    txn.modify(&event).and_then(|()| txn.commit())
}

fn all_of(rules: &[ProtoFilter]) -> ProtoFilter {
    ProtoFilter::And(rules.to_vec())
}

fn any_of(rules: &[ProtoFilter]) -> ProtoFilter {
    ProtoFilter::Or(rules.to_vec())
}

fn not(rule: ProtoFilter) -> ProtoFilter {
    ProtoFilter::AndNot(Box::new(rule))
}

fn directly_in(group: Uuid) -> ProtoFilter {
    ProtoFilter::Eq(Attribute::DirectMemberOf.to_string(), group.to_string())
}

fn refusal(result: Result<(), OperationError>) -> String {
    match result {
        Err(OperationError::InvalidAttribute(why)) => why,
        other => panic!("not refused: {other:?}"),
    }
}

/// The members of `dynamic` are in `last`, because `team`, which it is in, matches that rule by its
/// description. The rule of `last` also refers to membership. Whoever was in `dynamic` once stayed.
#[qs_pair_test]
async fn test_repl_dyngroup_loop_through_rule(a: &QueryServer, b: &QueryServer) {
    let c = &setup_test(Default::default()).await;
    let ct = setup(&[a, b, c]).await;
    repl_modify(a, ct, FIRST, rule(is_in_group(STAFF))).await;
    let either = any_of(&[described("matches"), is_in_group(FIRST)]);
    repl_modify(a, ct, LAST, rule(either)).await;
    repl_modify(a, ct, DYNAMIC, rule(is_in_group(LAST))).await;
    repl_settle(&[a, b, c], ct + SECOND).await;
    assert_all(
        &[a, b, c],
        ct,
        &[(LAST, &[MATCHING, WORKER]), (DYNAMIC, &[MATCHING, WORKER])],
    )
    .await;

    // Each half is allowed. The servers hear of them in a different order.
    let ct = ct + SECOND * 2;
    let matches = || set(Attribute::Description, Value::new_utf8s("matches"));
    modify_as_admin(a, ct, TEAM, add(DYNAMIC))
        .await
        .expect("add");
    modify_as_admin(b, ct, TEAM, matches())
        .await
        .expect("describe");
    assert!(repl_pull(b, c, ct + SECOND).await);
    repl_modify(c, ct + SECOND, STAFF, remove(WORKER)).await;
    repl_settle(&[a, b, c], ct + SECOND * 2).await;
    // Only the rule that depends on itself has no members.
    let expected: &[(Uuid, &[Uuid])] = &[(FIRST, &[]), (LAST, &[MATCHING, TEAM]), (DYNAMIC, &[])];
    assert_all(&[a, b, c], ct, expected).await;
    restart(b, ct + SECOND * 3).await;
    initialise(b, c, ct + SECOND * 3).await;
    assert_all(&[a, b, c], ct, expected).await;

    // A page finds the same reason without the cache of the rules.
    let mut txn = a.read().await.unwrap();
    for (group, looped) in [(DYNAMIC, true), (LAST, false)] {
        let reason = find_reason(&mut txn, group).expect("reason");
        assert_eq!(matches!(reason, Some(Reason::SelfDependent(_))), looped);
    }
    drop(txn);

    // Any of the links ends it.
    let ct = ct + SECOND * 4;
    let none = set(Attribute::Description, Value::new_utf8s("none"));
    modify_as_admin(c, ct, TEAM, none).await.expect("describe");
    repl_settle(&[a, b, c], ct + SECOND).await;
    let expected: &[(Uuid, &[Uuid])] = &[(LAST, &[MATCHING]), (DYNAMIC, &[MATCHING])];
    assert_all(&[a, b, c], ct, expected).await;

    // A user can't close it on one server, and is told how it would be closed.
    let ct = ct + SECOND * 2;
    let why = refusal(modify_as_admin(a, ct, TEAM, matches()).await);
    assert!(
        why.contains("the rule of dynamic@")
            && why.contains("names last@")
            && why.contains("dynamic@example.com is a member of team@example.com")
            && why.contains("team@example.com matches the rule of last@example.com"),
        "{why}"
    );
    assert_all(&[a], ct, expected).await;
    // Neither from the other side, or for some time.
    repl_modify(a, ct, TEAM, remove(DYNAMIC)).await;
    modify_as_admin(a, ct, TEAM, matches())
        .await
        .expect("describe");
    refusal(modify_as_admin(a, ct, TEAM, add(DYNAMIC)).await);
}

/// "Not directly in this group" decides whether a group matches. There is no loop while it doesn't.
#[qs_pair_test]
async fn test_repl_dyngroup_loop_through_not_in(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let outside = all_of(&[described("matches"), not(directly_in(OUTER))]);
    let last = any_of(&[is_in_group(FIRST), is_in_group(STAFF)]);
    repl_modify(a, ct, FIRST, rule(outside)).await;
    repl_modify(a, ct, LAST, rule(last)).await;
    repl_modify(a, ct, OUTER, add(TEAM)).await;
    repl_modify(a, ct, TEAM, add(LAST)).await;
    repl_modify(
        a,
        ct,
        TEAM,
        set(Attribute::Description, Value::new_utf8s("matches")),
    )
    .await;
    repl_settle(&[a, b], ct + SECOND).await;
    let open: &[(Uuid, &[Uuid])] = &[(FIRST, &[MATCHING]), (LAST, &[MATCHING, WORKER])];
    // The team is excluded, so nothing leads back to the rule.
    assert_all(&[a, b], ct, open).await;

    // Taking it out of the other group closes the loop.
    let ct = ct + SECOND * 2;
    let why = refusal(modify_as_admin(a, ct, OUTER, remove(TEAM)).await);
    assert!(
        why.contains("team@example.com matches the rule of first@"),
        "{why}"
    );
    assert_all(&[a], ct, open).await;
    repl_modify(b, ct, OUTER, remove(TEAM)).await;
    repl_settle(&[a, b], ct + SECOND).await;
    assert_all(&[a, b], ct, &[(FIRST, &[MATCHING, TEAM]), (LAST, &[])]).await;

    // In it if it is not in it: nobody can say. The rule that causes this is found.
    let ct = ct + SECOND * 2;
    let paradox = all_of(&[described("matches"), not(is_in_group(TEAM))]);
    repl_modify(a, ct, OUTER, add(FIRST)).await;
    repl_modify(
        b,
        ct,
        FIRST,
        rule(all_of(&[described("matches"), not(is_in_group(OUTER))])),
    )
    .await;
    repl_modify(b, ct, LAST, rule(paradox)).await;
    repl_settle(&[a, b], ct + SECOND).await;
    assert_eq!(members(a, FIRST).await, BTreeSet::new());
    assert_eq!(members(a, LAST).await, BTreeSet::new());
    assert_all(&[a, b], ct, &[(FIRST, &[]), (LAST, &[])]).await;
}

/// A rule that leads back to itself only through a group that has no members is no loop.
#[qs_pair_test]
async fn test_repl_dyngroup_loop_through_blocked(a: &QueryServer, b: &QueryServer) {
    let ct = setup(&[a, b]).await;
    let mut txn = a.write(ct).await.unwrap();
    txn.internal_create(vec![dyngroup(
        OTHER_DYNAMIC,
        "other_dynamic",
        any_of(&[is_in_group(OUTER), is_in_group(STAFF)]),
    )])
    .expect("create");
    txn.commit().expect("commit");
    // TEAM matches the rule of FIRST, which is in OUTER, and OTHER_DYNAMIC is in TEAM.
    repl_modify(
        a,
        ct,
        FIRST,
        rule(any_of(&[described("matches"), directly_in(LAST)])),
    )
    .await;
    repl_modify(a, ct, TEAM, add(OTHER_DYNAMIC)).await;
    repl_modify(
        a,
        ct,
        TEAM,
        set(Attribute::Description, Value::new_utf8s("matches")),
    )
    .await;
    repl_settle(&[a, b], ct + SECOND).await;
    let ct = ct + SECOND * 2;
    repl_modify(a, ct, OUTER, add(FIRST)).await;
    repl_modify(b, ct, LAST, rule(directly_in(FIRST))).await;
    repl_settle(&[a, b], ct + SECOND).await;
    let expected: &[(Uuid, &[Uuid])] =
        &[(FIRST, &[]), (LAST, &[]), (OTHER_DYNAMIC, &[FIRST, WORKER])];
    assert_all(&[a, b], ct, expected).await;

    // Once the first loop is corrected, the other one is real.
    let ct = ct + SECOND * 2;
    modify_as_admin(b, ct, LAST, rule(described("other")))
        .await
        .expect("a correction is not refused");
    repl_settle(&[a, b], ct + SECOND).await;
    let expected: &[(Uuid, &[Uuid])] = &[(FIRST, &[MATCHING, TEAM]), (OTHER_DYNAMIC, &[])];
    assert_all(&[a, b], ct, expected).await;
}

/// A temporary membership can close a loop too.
#[qs_test]
async fn test_dyngroup_loop_by_grant(server: &QueryServer) {
    let ct = setup(&[server]).await;
    repl_modify(server, ct, FIRST, rule(directly_in(STAFF))).await;
    repl_modify(server, ct, LAST, rule(is_in_group(FIRST))).await;
    repl_modify(server, ct, TEAM, add(LAST)).await;
    let mut txn = server.write(ct + SECOND).await.unwrap();
    let staff = txn.internal_search_uuid(STAFF).expect("staff");
    let ident = Identity::from_impersonate_entry_readwrite(
        txn.internal_search_uuid(UUID_IDM_ADMIN).expect("admin"),
    );
    let check = crate::plugins::dyngroup_admin::check_time_bounded_grant;
    check(&mut txn, &ident, &staff, OUTER).expect("not in a loop");
    let why = refusal(check(&mut txn, &ident, &staff, TEAM));
    assert!(
        why.contains("team@example.com matches the rule of first@"),
        "{why}"
    );

    // Someone who can't read these groups or rules hears nothing about them.
    let ident = Identity::from_impersonate_entry_readwrite(
        txn.internal_search_uuid(MATCHING).expect("person"),
    );
    let why = refusal(check(&mut txn, &ident, &staff, TEAM));
    assert!(why.contains("Ask an administrator"), "{why}");
    for hidden in ["@example.com", "matches", "names", "is a member"] {
        assert!(!why.contains(hidden), "{why}");
    }
    drop(txn);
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

/// Three servers change the groups and rules, and pull from each other, in a random order. At any
/// time nobody is in a built-in group because of a rule. In the end all have the same members,
/// and a group has none exactly while it is in one of the two relations.
#[qs_pair_test]
async fn test_repl_dyngroup_blocked_random(a: &QueryServer, b: &QueryServer) {
    let c = setup_test(Default::default()).await;
    let servers = [a, b, &c];
    let mut ct = setup(&servers).await;
    let (mut in_builtin, mut looped, mut neither) = (0, 0, 0);
    for seed in 1..=30u64 {
        let mut order = Order(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        for _ in 0..14 {
            ct += SECOND;
            let server = servers[order.below(3)];
            let turn = order.below(2) == 0;
            let switch = |member: Uuid| if turn { add(member) } else { remove(member) };
            match order.below(9) {
                0 => repl_modify(server, ct, BUILTIN, switch(OUTER)).await,
                1 => repl_modify(server, ct, OUTER, switch(TEAM)).await,
                2 => repl_modify(server, ct, TEAM, switch(DYNAMIC)).await,
                3 => repl_modify(server, ct, TEAM, switch(FIRST)).await,
                4 => {
                    let group = if turn { TEAM } else { STAFF };
                    repl_modify(server, ct, FIRST, rule(is_in_group(group))).await
                }
                5 => {
                    let group = if turn { FIRST } else { OUTER };
                    repl_modify(server, ct, LAST, rule(is_in_group(group))).await
                }
                6 => {
                    let text = if turn { "matches" } else { "none" };
                    let change = set(Attribute::Description, Value::new_utf8s(text));
                    repl_modify(server, ct, LATER, change).await
                }
                _ => {
                    let from = servers[order.below(3)];
                    if !std::ptr::eq(from, server) {
                        repl_pull(from, server, ct).await;
                    }
                }
            };
            for who in [MATCHING, LATER, WORKER] {
                assert!(!is_in(server, who, BUILTIN).await, "seed {seed}");
            }
        }
        ct += SECOND;
        repl_settle(&servers, ct).await;
        if seed % 5 == 0 {
            restart(servers[order.below(3)], ct).await;
        }

        // What a full look at the replicated data says.
        let mut lists = Vec::new();
        for group in [UUID_IDM_HIGH_PRIVILEGE, BUILTIN, OUTER, TEAM] {
            let entry = repl_entry(a, group).await;
            for member in entry.get_ava_refer(Attribute::Member).into_iter().flatten() {
                lists.push((group, *member));
            }
        }
        let within = |member: Uuid| {
            let mut above = BTreeSet::from([member]);
            for _ in 0..4 {
                let more: Vec<_> = lists
                    .iter()
                    .filter(|(_, member)| above.contains(member))
                    .map(|(group, _)| *group)
                    .collect();
                above.extend(more);
            }
            above
        };
        let first = repl_entry(a, FIRST).await;
        let names_team =
            first.get_ava_single_protofilter(Attribute::DynGroupFilter) == Some(&is_in_group(TEAM));
        let first_looped = names_team && within(FIRST).contains(&TEAM);
        for (group, looped_too) in [(DYNAMIC, false), (FIRST, first_looped)] {
            // If two servers change a list at the same time, a privileged group stays privileged,
            // and is then in `idm_high_privilege` itself.
            let above = within(group);
            let builtin = above.contains(&BUILTIN) || above.contains(&UUID_IDM_HIGH_PRIVILEGE);
            let list = members(a, group).await;
            if builtin || looped_too {
                assert!(list.is_empty(), "seed {seed}, {group}");
            } else if group == DYNAMIC {
                assert!(list.contains(&MATCHING), "seed {seed}");
            } else if !names_team {
                assert_eq!(list, BTreeSet::from([WORKER]), "seed {seed}");
            }
            in_builtin += usize::from(builtin);
            looped += usize::from(looped_too && !builtin);
            neither += usize::from(!builtin && !looped_too);
        }
        for group in [DYNAMIC, FIRST, LAST] {
            let expected: Vec<_> = members(a, group).await.into_iter().collect();
            assert_all(&servers, ct, &[(group, expected.as_slice())]).await;
        }
        ct += SECOND;
        for group in [OUTER, TEAM, DYNAMIC, FIRST] {
            repl_modify(a, ct, UUID_IDM_HIGH_PRIVILEGE, remove(group)).await;
        }
        repl_settle(&servers, ct + SECOND).await;
        ct += SECOND * 2;
    }
    assert!(
        in_builtin >= 5 && looped >= 2 && neither >= 10,
        "{in_builtin} {looped} {neither}"
    );
}
