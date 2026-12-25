//! Kubidm: two replicas give the same name or gid number to two groups, and one of the groups is
//! the only receiver of an access rule.
//!
//! Replication moves both groups to the recycle bin on every replica. The rule must keep its
//! receiver: without it the rule is not valid, and replication fails on every pull, in both
//! directions. A rule whose receiver is in the recycle bin grants nothing.
//!
//! If one of these tests fails, do not adapt the test. An upstream sync that changed
//! `post_repl_incremental` in `plugins/refint.rs` is a likely cause. See "Dangling Required
//! References" in book/src/repl/administration.md.

use super::{
    assert_repl_entry_equal, repl_entry, repl_group, repl_initialise, repl_modify, repl_pull,
    repl_settle,
};
use crate::prelude::*;
use crate::repl::proto::ConsumerState;
use std::collections::BTreeSet;

const SECOND: Duration = Duration::from_secs(1);

const RECEIVER: Uuid = uuid::uuid!("2c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a01");
const OTHER: Uuid = uuid::uuid!("2c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a02");
const RULE: Uuid = uuid::uuid!("2c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a03");
const TARGET: Uuid = uuid::uuid!("2c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a04");
/// A member of `RECEIVER`.
const MEMBER: Uuid = uuid::uuid!("2c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a05");
/// A member of `OTHER`.
const OUTSIDER: Uuid = uuid::uuid!("2c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a06");
const SECOND_RECEIVER: Uuid = uuid::uuid!("2c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a07");

fn person(uuid: Uuid, name: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Uuid, Value::Uuid(uuid)),
        (Attribute::DisplayName, Value::new_utf8s(name))
    )
}

fn group(uuid: Uuid, name: &str, member: Uuid) -> EntryInitNew {
    let mut entry = repl_group(uuid, name);
    entry.add_ava(Attribute::Member, Value::ReferN(member));
    entry
}

/// A rule that lets `receivers` read the description of `TARGET`.
fn rule(receivers: &[Uuid]) -> EntryInitNew {
    let filter = format!("{{\"eq\":[\"uuid\",\"{TARGET}\"]}}");
    let mut entry = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessControlProfile.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::AccessControlReceiverGroup.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::AccessControlTargetScope.to_value()
        ),
        (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
        (Attribute::Name, Value::new_iname("test_receiver_conflict")),
        (Attribute::Uuid, Value::Uuid(RULE)),
        (
            Attribute::AcpTargetScope,
            Value::new_json_filter_s(&filter).expect("filter")
        )
    );
    for receiver in receivers {
        entry.add_ava(Attribute::AcpReceiverGroup, Value::ReferN(*receiver));
    }
    for attr in [Attribute::Uuid, Attribute::Class, Attribute::Description] {
        entry.add_ava(Attribute::AcpSearchAttr, Value::new_iutf8n(attr.as_str()));
    }
    entry
}

fn set_name(name: &str) -> Vec<Modify> {
    vec![
        Modify::Purged(Attribute::Name),
        Modify::Present(Attribute::Name, Value::new_iname(name)),
    ]
}

fn set_gid(gid: u32) -> Vec<Modify> {
    vec![
        Modify::Present(Attribute::Class, EntryClass::PosixGroup.into()),
        Modify::Purged(Attribute::GidNumber),
        Modify::Present(Attribute::GidNumber, Value::new_uint32(gid)),
    ]
}

async fn create(server: &QueryServer, ct: Duration, entries: Vec<EntryInitNew>) {
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_create(entries).expect("Failed to create");
    txn.commit().expect("Failed to commit");
}

async fn initialise(servers: &[&QueryServer]) -> Duration {
    let ct = duration_from_epoch_now();
    for server in &servers[1..] {
        let mut from = servers[0].read().await.unwrap();
        let mut to = server.write(ct).await.unwrap();
        repl_initialise(&mut from, &mut to)
            .and_then(|_| to.commit())
            .expect("Failed to initialise");
    }
    ct + SECOND
}

/// `servers` have the rule, its receivers and the other group, and all of them are equal.
async fn setup_rule(servers: &[&QueryServer], receivers: &[Uuid]) -> Duration {
    let ct = initialise(servers).await;
    let mut target = repl_group(TARGET, "test_target");
    target.add_ava(Attribute::Description, Value::new_utf8s("secret"));
    create(
        servers[0],
        ct,
        vec![
            person(MEMBER, "test_member"),
            person(OUTSIDER, "test_outsider"),
            target,
            group(RECEIVER, "test_receiver", MEMBER),
            group(SECOND_RECEIVER, "test_second_receiver", MEMBER),
            group(OTHER, "test_other", OUTSIDER),
            rule(receivers),
        ],
    )
    .await;
    repl_settle(servers, ct + SECOND).await;
    ct + SECOND * 2
}

/// A pull that may fail. A failed pull changes nothing.
async fn try_pull(
    from: &QueryServer,
    to: &QueryServer,
    ct: Duration,
) -> Result<(), OperationError> {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    let state = to_txn.consumer_get_state()?;
    let changes = from_txn.supplier_provide_changes(state)?;
    assert!(matches!(
        to_txn.consumer_apply_changes(changes)?,
        ConsumerState::Ok
    ));
    to_txn.commit()
}

/// Can this account read `TARGET` through the rule? Nothing else gives access to it.
async fn has_access(server: &QueryServer, account: Uuid) -> bool {
    let mut txn = server.read().await.unwrap();
    let account = txn.internal_search_uuid(account).expect("account");
    let event = SearchEvent::new_impersonate_entry(
        account,
        filter!(f_and!([
            f_eq(Attribute::Uuid, PartialValue::Uuid(TARGET)),
            f_eq(Attribute::Description, PartialValue::new_utf8s("secret"))
        ])),
    );
    !txn.search(&event).expect("search").is_empty()
}

async fn receivers(server: &QueryServer, rule: Uuid) -> BTreeSet<Uuid> {
    let rule = repl_entry(server, rule).await;
    assert!(rule.mask_recycled_ts().is_some(), "the rule must stay live");
    rule.get_ava_refer(Attribute::AcpReceiverGroup)
        .cloned()
        .unwrap_or_default()
}

async fn is_live(server: &QueryServer, uuid: Uuid) -> bool {
    repl_entry(server, uuid).await.mask_recycled_ts().is_some()
}

async fn revive(server: &QueryServer, ct: Duration, uuid: Uuid) {
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_revive_uuid(uuid).expect("Failed to revive");
    txn.commit().expect("Failed to commit");
}

/// After the conflict: both groups are in the recycle bin and the rule still names its receiver,
/// the same on every replica. Nobody has access through the rule.
async fn assert_conflict_settled(servers: &[&QueryServer], rule_uuid: Uuid, receiver: Uuid) {
    for uuid in [rule_uuid, receiver, OTHER] {
        assert_repl_entry_equal(servers, uuid).await;
    }
    for server in servers {
        assert!(!is_live(server, receiver).await);
        assert!(!is_live(server, OTHER).await);
        assert_eq!(
            receivers(server, rule_uuid).await,
            BTreeSet::from([receiver])
        );
    }
}

/// Two servers rename two groups to the same name.
#[qs_pair_test]
async fn test_repl_receiver_conflict_name(a: &QueryServer, b: &QueryServer) {
    let ct = setup_rule(&[a, b], &[RECEIVER]).await;
    for server in [a, b] {
        assert!(has_access(server, MEMBER).await);
        assert!(!has_access(server, OUTSIDER).await);
    }

    repl_modify(a, ct, RECEIVER, set_name("test_same")).await;
    repl_modify(b, ct + SECOND, OTHER, set_name("test_same")).await;

    let ct = ct + SECOND * 2;
    assert_eq!(try_pull(a, b, ct).await, Ok(()));
    assert_eq!(try_pull(b, a, ct).await, Ok(()));
    repl_settle(&[a, b], ct + SECOND).await;
    assert_conflict_settled(&[a, b], RULE, RECEIVER).await;
    for server in [a, b] {
        assert!(!has_access(server, MEMBER).await);
        assert!(!has_access(server, OUTSIDER).await);
    }

    // Reviving the receiver repairs the rule on every server.
    let ct = ct + SECOND * 2;
    revive(b, ct, RECEIVER).await;
    repl_settle(&[a, b], ct + SECOND).await;
    for server in [a, b] {
        assert!(has_access(server, MEMBER).await);
        assert!(!has_access(server, OUTSIDER).await);
    }
}

/// Both servers see the conflict on their own, before either has the result of the other.
#[qs_pair_test]
async fn test_repl_receiver_conflict_seen_by_both(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let d = &crate::testkit::setup_test(Default::default()).await;
    let servers = [a, b, c, d];
    let ct = setup_rule(&servers, &[RECEIVER]).await;
    repl_modify(a, ct, RECEIVER, set_name("test_same")).await;
    repl_modify(b, ct + SECOND, OTHER, set_name("test_same")).await;

    // C and D have one change each, and then both get the other one.
    let ct = ct + SECOND * 2;
    assert!(repl_pull(a, c, ct).await);
    assert!(repl_pull(b, d, ct).await);
    assert_eq!(try_pull(b, c, ct + SECOND).await, Ok(()));
    assert_eq!(try_pull(a, d, ct + SECOND * 2).await, Ok(()));

    repl_settle(&servers, ct + SECOND * 3).await;
    assert_conflict_settled(&servers, RULE, RECEIVER).await;
    for server in servers {
        assert!(!has_access(server, MEMBER).await);
        assert!(!has_access(server, OUTSIDER).await);
    }

    // The other way to repair the rule: another receiver.
    let ct = ct + SECOND * 4;
    repl_modify(
        a,
        ct,
        RULE,
        vec![
            Modify::Purged(Attribute::AcpReceiverGroup),
            Modify::Present(Attribute::AcpReceiverGroup, Value::ReferN(SECOND_RECEIVER)),
        ],
    )
    .await;
    repl_settle(&servers, ct + SECOND).await;
    for server in servers {
        assert!(has_access(server, MEMBER).await);
        assert!(!has_access(server, OUTSIDER).await);
        assert!(server.verify().await.is_empty());
    }
}

/// A built-in receiver gets a gid number that another group has.
async fn builtin_receiver(a: &QueryServer, b: &QueryServer, receiver: Uuid) {
    let ct = initialise(&[a, b]).await;
    let rules: Vec<Uuid> = {
        let mut txn = a.read().await.unwrap();
        txn.internal_search(filter!(f_eq(
            Attribute::AcpReceiverGroup,
            PartialValue::Refer(receiver)
        )))
        .expect("rules")
        .iter()
        .filter(|rule| {
            rule.get_ava_refer(Attribute::AcpReceiverGroup)
                .is_some_and(|receivers| receivers.len() == 1)
        })
        .map(|rule| rule.get_uuid())
        .collect()
    };
    assert!(!rules.is_empty());

    create(b, ct, vec![repl_group(OTHER, "test_other")]).await;
    repl_modify(b, ct + SECOND, OTHER, set_gid(70_000)).await;
    repl_modify(a, ct + SECOND * 2, receiver, set_gid(70_000)).await;

    let ct = ct + SECOND * 3;
    assert_eq!(try_pull(a, b, ct).await, Ok(()));
    assert_eq!(try_pull(b, a, ct).await, Ok(()));
    repl_settle(&[a, b], ct + SECOND).await;
    for rule in rules {
        assert_conflict_settled(&[a, b], rule, receiver).await;
    }

    revive(a, ct + SECOND * 2, receiver).await;
    repl_settle(&[a, b], ct + SECOND * 3).await;
}

#[qs_pair_test]
async fn test_repl_receiver_conflict_gid_builtin(a: &QueryServer, b: &QueryServer) {
    builtin_receiver(a, b, UUID_IDM_RADIUS_SERVERS).await;
}

/// The same with a dynamic group.
#[qs_pair_test]
async fn test_repl_receiver_conflict_gid_all_persons(a: &QueryServer, b: &QueryServer) {
    builtin_receiver(a, b, UUID_IDM_ALL_PERSONS).await;
}

/// Only the last receiver is kept. Next to one that is live, the lost one is removed.
#[qs_pair_test]
async fn test_repl_receiver_conflict_with_live_receiver(a: &QueryServer, b: &QueryServer) {
    let ct = setup_rule(&[a, b], &[RECEIVER, SECOND_RECEIVER]).await;
    repl_modify(a, ct, RECEIVER, set_name("test_same")).await;
    repl_modify(b, ct + SECOND, OTHER, set_name("test_same")).await;
    repl_settle(&[a, b], ct + SECOND * 2).await;

    assert_repl_entry_equal(&[a, b], RULE).await;
    for server in [a, b] {
        assert_eq!(
            receivers(server, RULE).await,
            BTreeSet::from([SECOND_RECEIVER])
        );
        assert!(has_access(server, MEMBER).await);
        assert!(!has_access(server, OUTSIDER).await);
    }
}

/// Both servers create a group with the same UUID, and the rule is for the one that loses. The
/// receiver must not be kept then, because the group that wins would get the access of the rule.
///
/// Replication stops until the rule has another receiver. This is a known gap, see
/// "Known Gaps" in book/src/repl/administration.md.
#[qs_pair_test]
async fn test_repl_receiver_uuid_conflict_gives_no_access(a: &QueryServer, b: &QueryServer) {
    let own = uuid::uuid!("2c0b7a1e-93d4-4b7e-8a35-6f0d1c9e4a08");
    let ct = setup_rule(&[a, b], &[SECOND_RECEIVER]).await;
    // The older one wins, that is the group of B.
    create(b, ct, vec![group(own, "test_own_b", OUTSIDER)]).await;
    create(a, ct + SECOND, vec![group(own, "test_own_a", MEMBER)]).await;
    let set_receiver = |receiver: Uuid| {
        vec![
            Modify::Purged(Attribute::AcpReceiverGroup),
            Modify::Present(Attribute::AcpReceiverGroup, Value::ReferN(receiver)),
        ]
    };
    repl_modify(a, ct + SECOND * 2, RULE, set_receiver(own)).await;

    let ct = ct + SECOND * 3;
    for (from, to) in [(a, b), (b, a)] {
        assert!(try_pull(from, to, ct).await.is_err());
        assert!(!has_access(to, OUTSIDER).await);
    }

    repl_modify(a, ct + SECOND, RULE, set_receiver(SECOND_RECEIVER)).await;
    repl_settle(&[a, b], ct + SECOND * 2).await;
    for server in [a, b] {
        assert!(has_access(server, MEMBER).await);
        assert!(!has_access(server, OUTSIDER).await);
    }
}
