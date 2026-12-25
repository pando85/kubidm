//! Kubidm: a merge can give an entry that the schema refuses, for example if one server gave a group
//! its first temporary member, and another one made it a POSIX group. Both change the class, and only
//! the later change counts. See "Schema Conflicts" in `replication_design_and_notes.md`.

use super::{
    assert_repl_entry_equal, repl_entry, repl_initialise, repl_modify, repl_pull, repl_settle,
};
use crate::entry::merge_repair::OLDER_VERSION;
use crate::prelude::*;
use crate::value::TimeBoundedMember;
use std::sync::Arc;
use time::OffsetDateTime;

const SECOND: Duration = Duration::from_secs(1);
const WEEK: Duration = Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
const GROUP: Uuid = uuid::uuid!("7d3f8f4e-52a4-4f0b-9f0e-5a3c1d2b6e01");
const MEMBER: Uuid = uuid::uuid!("7d3f8f4e-52a4-4f0b-9f0e-5a3c1d2b6e02");
const PARENT: Uuid = uuid::uuid!("7d3f8f4e-52a4-4f0b-9f0e-5a3c1d2b6e03");

fn has_class(entry: &EntrySealedCommitted, class: EntryClass) -> bool {
    entry.attribute_equality(Attribute::Class, &class.into())
}

async fn is_live(server: &QueryServer, uuid: Uuid) -> bool {
    repl_entry(server, uuid).await.mask_recycled_ts().is_some()
}

fn add_class(class: EntryClass) -> Modify {
    Modify::Present(Attribute::Class, class.to_value())
}

fn remove_class(class: EntryClass) -> Modify {
    Modify::Removed(Attribute::Class, class.into())
}

fn grant(now: Duration) -> Vec<Modify> {
    let until = OffsetDateTime::UNIX_EPOCH + now + Duration::from_secs(86400);
    vec![
        add_class(EntryClass::TimeBoundedGrant),
        Modify::Present(
            Attribute::TimeBoundedMemberAttr,
            Value::TimeBoundedMember(TimeBoundedMember::new(MEMBER, None, until)),
        ),
    ]
}

fn end_grants() -> Vec<Modify> {
    vec![Modify::Purged(Attribute::TimeBoundedMemberAttr)]
}

fn grants_off() -> Vec<Modify> {
    vec![
        Modify::Purged(Attribute::TimeBoundedMemberAttr),
        remove_class(EntryClass::TimeBoundedGrant),
    ]
}

fn posix() -> Vec<Modify> {
    vec![add_class(EntryClass::PosixGroup)]
}

/// This doesn't add the class. A change that does is a wish to switch it on, and the later one wins.
fn change_gid(gid: u32) -> Vec<Modify> {
    vec![
        Modify::Purged(Attribute::GidNumber),
        Modify::Present(Attribute::GidNumber, Value::Uint32(gid)),
    ]
}

fn posix_off() -> Vec<Modify> {
    vec![
        remove_class(EntryClass::PosixGroup),
        Modify::Purged(Attribute::GidNumber),
    ]
}

fn policy(expiry: u32) -> Vec<Modify> {
    vec![
        add_class(EntryClass::AccountPolicy),
        Modify::Purged(Attribute::AuthSessionExpiry),
        Modify::Present(Attribute::AuthSessionExpiry, Value::Uint32(expiry)),
    ]
}

fn change_policy(expiry: u32) -> Vec<Modify> {
    policy(expiry).split_off(1)
}

fn policy_off() -> Vec<Modify> {
    vec![
        remove_class(EntryClass::AccountPolicy),
        Modify::Purged(Attribute::AuthSessionExpiry),
    ]
}

async fn delete(server: &QueryServer, ct: Duration, uuid: Uuid) {
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_delete_uuid(uuid).unwrap();
    txn.commit().unwrap();
}

async fn revive(server: &QueryServer, ct: Duration, uuid: Uuid) {
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_revive_uuid(uuid).unwrap();
    txn.commit().unwrap();
}

/// A pull of a server that runs a version without the repair.
async fn older_pull(from: &QueryServer, to: &QueryServer, ct: Duration) -> bool {
    OLDER_VERSION.set(true);
    let changed = repl_pull(from, to, ct).await;
    OLDER_VERSION.set(false);
    changed
}

/// All servers have [`GROUP`] with [`MEMBER`], and it is in [`PARENT`].
async fn setup(servers: &[&QueryServer]) -> Duration {
    let ct = duration_from_epoch_now();
    let (first, others) = servers.split_first().unwrap();
    for to in others {
        let mut from = first.read().await.unwrap();
        let mut to = to.write(ct).await.unwrap();
        repl_initialise(&mut from, &mut to)
            .and_then(|()| to.commit())
            .unwrap();
    }
    let group = |uuid: Uuid, name: &str, member: Uuid| {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::Member, Value::ReferN(member))
        )
    };
    let mut txn = first.write(ct + SECOND).await.unwrap();
    txn.internal_create(vec![
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("member")),
            (Attribute::Uuid, Value::Uuid(MEMBER)),
            (Attribute::DisplayName, Value::new_utf8s("member"))
        ),
        group(GROUP, "group", MEMBER),
        group(PARENT, "parent", GROUP),
    ])
    .unwrap();
    txn.commit().unwrap();
    repl_settle(servers, ct + SECOND * 2).await;
    ct + SECOND * 10
}

/// All servers have the same, and it is what the schema accepts. Nothing is left to pull.
async fn settled(servers: &[&QueryServer], ct: Duration, uuid: Uuid) -> Arc<EntrySealedCommitted> {
    repl_settle(servers, ct).await;
    for other in &servers[1..] {
        assert_repl_entry_equal(&[servers[0], *other], uuid).await;
    }
    for server in servers {
        let wrong = server.verify().await;
        assert!(wrong.is_empty(), "{wrong:?}");
        let mut txn = server.write(ct + SECOND).await.unwrap();
        assert_eq!(txn.kubidm_report_local_conflicts(), Ok(vec![]));
    }
    repl_entry(servers[0], uuid).await
}

/// Two servers make a change each, in both orders, and then replicate in both orders. The check gets
/// what both servers have in the end, and whether `one` was later.
async fn both_orders(
    prepare: Vec<Modify>,
    one: Vec<Modify>,
    other: Vec<Modify>,
    uuid: Uuid,
    check: impl Fn(&EntrySealedCommitted, bool),
) {
    for one_is_later in [false, true] {
        for one_pulls_first in [false, true] {
            let a = &crate::testkit::setup_test(Default::default()).await;
            let b = &crate::testkit::setup_test(Default::default()).await;
            let ct = setup(&[a, b]).await;
            if !prepare.is_empty() {
                repl_modify(a, ct, uuid, prepare.clone()).await;
                repl_settle(&[a, b], ct + SECOND).await;
            }
            let later = ct + SECOND * if one_is_later { 4 } else { 2 };
            repl_modify(a, later, uuid, one.clone()).await;
            repl_modify(b, ct + SECOND * 3, uuid, other.clone()).await;
            let servers = if one_pulls_first { [a, b] } else { [b, a] };
            println!("one is later: {one_is_later}, one pulls first: {one_pulls_first}");
            check(
                settled(&servers, ct + SECOND * 5, uuid).await.as_ref(),
                one_is_later,
            );
        }
    }
}

#[tokio::test]
async fn test_repl_schema_conflict_keeps_both_classes() {
    let now = duration_from_epoch_now();
    both_orders(vec![], grant(now), posix(), GROUP, |entry, _| {
        assert!(entry.mask_recycled_ts().is_some());
        assert!(has_class(entry, EntryClass::PosixGroup));
        assert!(entry.attribute_pres(Attribute::GidNumber));
        assert!(has_class(entry, EntryClass::TimeBoundedGrant));
        assert!(entry.attribute_pres(Attribute::TimeBoundedMemberAttr));
    })
    .await;
    both_orders(vec![], policy(900), posix(), GROUP, |entry, _| {
        assert!(entry.mask_recycled_ts().is_some());
        assert!(has_class(entry, EntryClass::PosixGroup));
        assert!(entry.attribute_pres(Attribute::AuthSessionExpiry));
    })
    .await;
}

/// One server switched something off, and the other one changed it without knowing.
#[tokio::test]
async fn test_repl_schema_conflict_switched_off() {
    let now = duration_from_epoch_now();
    both_orders(
        posix(),
        posix_off(),
        change_gid(70000),
        GROUP,
        |entry, _| {
            assert!(entry.mask_recycled_ts().is_some());
            assert!(!entry.attribute_pres(Attribute::GidNumber));
            assert!(!has_class(entry, EntryClass::PosixGroup));
        },
    )
    .await;
    both_orders(
        grant(now),
        grants_off(),
        grant(now + SECOND).split_off(1),
        GROUP,
        |entry, _| {
            assert!(entry.mask_recycled_ts().is_some());
            assert!(!entry.attribute_pres(Attribute::TimeBoundedMemberAttr));
        },
    )
    .await;
    // The class is changed on both sides.
    let mut both = grant(now + SECOND).split_off(1);
    both.extend(policy(900));
    both_orders(
        grant(now),
        grants_off(),
        both,
        GROUP,
        |entry, off_is_later| {
            assert!(entry.mask_recycled_ts().is_some());
            // If it is not, the later change has the class and the grant, and nothing is broken.
            assert_eq!(
                entry.attribute_pres(Attribute::TimeBoundedMemberAttr),
                !off_is_later
            );
            assert!(entry.attribute_pres(Attribute::AuthSessionExpiry));
        },
    )
    .await;
}

/// A policy restricts people, so in doubt it stays.
#[tokio::test]
async fn test_repl_schema_conflict_keeps_policy() {
    both_orders(
        policy(900),
        policy_off(),
        change_policy(600),
        GROUP,
        |entry, _| {
            assert!(entry.mask_recycled_ts().is_some());
            assert_eq!(
                has_class(entry, EntryClass::AccountPolicy),
                entry.attribute_pres(Attribute::AuthSessionExpiry)
            );
        },
    )
    .await;
}

/// A built-in group never goes to the recycle bin because of a merge.
#[tokio::test]
async fn test_repl_schema_conflict_builtin() {
    let now = duration_from_epoch_now();
    both_orders(
        vec![],
        grant(now),
        posix(),
        UUID_IDM_HIGH_PRIVILEGE,
        |entry, _| {
            assert!(entry.mask_recycled_ts().is_some());
            assert!(entry.attribute_pres(Attribute::GidNumber));
            assert!(entry.attribute_pres(Attribute::TimeBoundedMemberAttr));
        },
    )
    .await;
}

/// The group is deleted on one server, and gets another class later on the other one.
async fn deleted_and_changed(a: &QueryServer, b: &QueryServer, uuid: Uuid) -> Duration {
    let ct = setup(&[a, b]).await;
    delete(a, ct, uuid).await;
    repl_modify(b, ct + SECOND, uuid, posix()).await;
    ct + SECOND * 2
}

#[qs_pair_test]
async fn test_repl_schema_conflict_deleted(a: &QueryServer, b: &QueryServer) {
    let ct = deleted_and_changed(a, b, GROUP).await;
    let entry = settled(&[a, b], ct, GROUP).await;
    assert!(entry.mask_recycled_ts().is_none());

    // It can be revived, with its memberships.
    revive(b, ct + SECOND * 2, GROUP).await;
    let entry = settled(&[a, b], ct + SECOND * 3, GROUP).await;
    assert!(entry.mask_recycled_ts().is_some());
    assert!(entry.attribute_pres(Attribute::GidNumber));
    for server in [a, b] {
        assert!(repl_entry(server, MEMBER)
            .await
            .attribute_equality(Attribute::MemberOf, &PartialValue::Refer(PARENT)));
    }
}

#[qs_pair_test]
async fn test_repl_schema_conflict_deleted_builtin(a: &QueryServer, b: &QueryServer) {
    let ct = deleted_and_changed(a, b, UUID_IDM_HIGH_PRIVILEGE).await;
    let entry = settled(&[a, b], ct, UUID_IDM_HIGH_PRIVILEGE).await;
    assert!(entry.mask_recycled_ts().is_some());
}

/// A third server pulls between the grant and its end, so only that one sees an entry that the
/// schema refuses. All of them have the same changes in the end.
async fn third_server(
    a: &QueryServer,
    b: &QueryServer,
    c: &QueryServer,
    c_is_older: bool,
) -> Duration {
    let ct = setup(&[a, b, c]).await;
    repl_modify(a, ct, GROUP, grant(ct)).await;
    repl_modify(b, ct + SECOND, GROUP, posix()).await;
    if c_is_older {
        assert!(older_pull(a, c, ct + SECOND * 2).await);
        assert!(older_pull(b, c, ct + SECOND * 2).await);
        assert!(!is_live(c, GROUP).await);
    } else {
        assert!(repl_pull(a, c, ct + SECOND * 2).await);
        assert!(repl_pull(b, c, ct + SECOND * 2).await);
    }
    repl_modify(a, ct + SECOND * 3, GROUP, end_grants()).await;
    ct + SECOND * 4
}

#[qs_pair_test]
async fn test_repl_schema_conflict_same_everywhere(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let ct = third_server(a, b, c, false).await;
    let entry = settled(&[a, b, c], ct, GROUP).await;
    assert!(entry.mask_recycled_ts().is_some());
    assert!(!entry.attribute_pres(Attribute::TimeBoundedMemberAttr));

    // Nothing deletes it later.
    for server in [a, b, c] {
        let mut txn = server.write(ct + WEEK).await.unwrap();
        txn.purge_recycled().unwrap();
        txn.commit().unwrap();
    }
    let entry = settled(&[a, b, c], ct + WEEK + SECOND, GROUP).await;
    assert!(entry.mask_recycled_ts().is_some());
}

/// Only an older server sees the bad state. It is reported, and a revive there helps everywhere.
#[qs_pair_test]
async fn test_repl_schema_conflict_already_different(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let ct = third_server(a, b, c, true).await;
    repl_settle(&[a, b, c], ct).await;
    assert!(is_live(a, GROUP).await && is_live(b, GROUP).await);
    assert!(!is_live(c, GROUP).await);
    for (server, reported) in [(a, vec![]), (b, vec![]), (c, vec![GROUP])] {
        let mut txn = server.write(ct + SECOND).await.unwrap();
        assert_eq!(txn.kubidm_report_local_conflicts(), Ok(reported));
    }

    revive(c, ct + SECOND * 2, GROUP).await;
    let entry = settled(&[a, b, c], ct + SECOND * 3, GROUP).await;
    assert!(entry.mask_recycled_ts().is_some());
    assert!(entry.attribute_equality(Attribute::Member, &PartialValue::Refer(MEMBER)));
}

/// An older server moves the group to its own recycle bin, and gets the repair of the others.
#[tokio::test]
async fn test_repl_schema_conflict_older_version() {
    for (one, other) in [
        (grant(Duration::ZERO), posix()),
        (posix_off(), change_gid(70000)),
    ] {
        let older = &crate::testkit::setup_test(Default::default()).await;
        let a = &crate::testkit::setup_test(Default::default()).await;
        let b = &crate::testkit::setup_test(Default::default()).await;
        let ct = setup(&[a, b, older]).await;
        repl_modify(a, ct, GROUP, posix()).await;
        repl_settle(&[a, b, older], ct + SECOND).await;
        repl_modify(a, ct + SECOND * 2, GROUP, one).await;
        repl_modify(b, ct + SECOND * 3, GROUP, other).await;
        for _ in 0..4 {
            older_pull(a, older, ct + SECOND * 4).await;
            older_pull(b, older, ct + SECOND * 4).await;
            repl_pull(older, a, ct + SECOND * 4).await;
            repl_pull(older, b, ct + SECOND * 4).await;
            repl_pull(a, b, ct + SECOND * 4).await;
            repl_pull(b, a, ct + SECOND * 4).await;
        }
        let entry = settled(&[a, b, older], ct + SECOND * 5, GROUP).await;
        assert!(entry.mask_recycled_ts().is_some());
    }
}

/// Random changes and pulls on three servers, one of which can run an older version. The servers
/// come to a rest, and those with the repair have the same.
#[tokio::test]
async fn test_repl_schema_conflict_random_changes() {
    for seed in 0..4 {
        random_changes(seed, seed % 2 == 1, Duration::ZERO).await;
        random_changes(seed, seed % 2 == 1, SECOND).await;
    }
}

/// The clock of the second server is ahead by `skew`, and that of the third one by twice as much.
async fn random_changes(seed: u32, with_older: bool, skew: Duration) {
    let a = &crate::testkit::setup_test(Default::default()).await;
    let b = &crate::testkit::setup_test(Default::default()).await;
    let c = &crate::testkit::setup_test(Default::default()).await;
    let servers = [a, b, c];
    let mut state = seed;
    let mut next = |bound: u32| {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        (state >> 16) % bound
    };
    let mut now = setup(&servers).await;
    let mut log = Vec::new();
    for _ in 0..60 {
        now += Duration::from_millis(100);
        let on = next(3) as usize;
        let ct = now + skew * on as u32;
        let uuid = [GROUP, PARENT, UUID_IDM_HIGH_PRIVILEGE][next(3) as usize];
        let kind = next(16);
        let modify = match kind {
            0 | 1 => grant(ct),
            2 => end_grants(),
            3 => grants_off(),
            4 | 5 => posix(),
            6 => change_gid(70000 + next(5)),
            7 => posix_off(),
            8 => policy(next(1000)),
            9 => policy_off(),
            10 | 11 => {
                let mut txn = servers[on].write(ct).await.unwrap();
                let done = if kind == 10 {
                    txn.internal_delete_uuid(uuid)
                } else {
                    txn.internal_revive_uuid(uuid)
                };
                if done.is_ok() {
                    txn.commit().unwrap();
                    log.push(format!("{on}: {kind} {uuid}"));
                }
                continue;
            }
            _ => {
                let from = (on + 1 + next(2) as usize) % 3;
                log.push(format!("{on}: pull from {from}"));
                if with_older && on == 2 {
                    older_pull(servers[from], servers[on], ct).await;
                } else {
                    repl_pull(servers[from], servers[on], ct).await;
                }
                continue;
            }
        };
        let mut txn = servers[on].write(ct).await.unwrap();
        // A change of an entry in the recycle bin is refused.
        if txn
            .internal_modify_uuid(uuid, &ModifyList::new_list(modify))
            .is_ok()
        {
            txn.commit().unwrap();
            log.push(format!("{on}: {kind} {uuid}"));
        }
    }

    // The last pulls, until there is nothing left.
    now += SECOND * 3;
    let mut rounds = 0;
    loop {
        let mut changed = false;
        for (i, to) in servers.iter().enumerate() {
            let ct = now + skew * i as u32;
            for (j, from) in servers.iter().enumerate() {
                if i != j {
                    changed |= if with_older && i == 2 {
                        older_pull(from, to, ct).await
                    } else {
                        repl_pull(from, to, ct).await
                    };
                }
            }
        }
        if !changed {
            break;
        }
        rounds += 1;
        assert!(
            rounds < 8,
            "seed {seed}, skew {skew:?} doesn't settle: {log:#?}"
        );
    }
    println!("seed {seed}, {rounds} rounds: {log:#?}");
    for uuid in [GROUP, PARENT, UUID_IDM_HIGH_PRIVILEGE] {
        assert_repl_entry_equal(&[a, b], uuid).await;
        if !with_older {
            assert_repl_entry_equal(&[a, c], uuid).await;
        }
    }
}
