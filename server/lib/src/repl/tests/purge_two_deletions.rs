//! Kubidm: two servers each made a tombstone of the same deleted entry, or one of them changed the
//! entry after the other one had made its tombstone.
//!
//! The earlier tombstone wins on every server. But the server that made the later change lists the
//! entry in its RUV at that change too. Its purge has to delete the tombstone anyway, and must not
//! change what other servers get from it. See "Two Deletions of the Same Entry" in
//! book/src/developers/designs/replication_design_and_notes.md.
//!
//! A makes the earlier tombstone, B makes the later change. Nobody pulls between the two.

use super::trimmed_change_ids::{
    entry_state, node, purge, refresh, restart, Node, Pull, World, BUSY, DELETED,
};
use super::{repl_open_server, repl_qs_write, repl_settle};
use crate::be::BackendTransaction;
use crate::prelude::*;
use crate::repl::cid::Cid;
use crate::repl::ruv::ReplicationUpdateVectorTransaction;
use std::collections::{BTreeMap, BTreeSet};

/// The time between the change of A and the one of B. A purge of B in this time after
/// `CHANGELOG_MAX_AGE` has trimmed the first one, but not the second one.
const GAP: u64 = 3 * PURGE_FREQUENCY;

/// All that the RUV of a server has.
#[derive(Debug, PartialEq)]
struct Ruv {
    lists: BTreeMap<Cid, BTreeSet<u64>>,
    ranges: BTreeMap<Uuid, BTreeSet<Duration>>,
    expired: BTreeMap<Uuid, Duration>,
}

impl Ruv {
    fn new(ruv: &impl ReplicationUpdateVectorTransaction) -> Self {
        Ruv {
            lists: ruv
                .ruv_snapshot()
                .iter()
                .map(|(cid, idl)| (*cid, idl.into_iter().collect()))
                .collect(),
            ranges: ruv
                .range_snapshot()
                .iter()
                .map(|(s_uuid, range)| (*s_uuid, range.clone()))
                .collect(),
            expired: ruv
                .expired_snapshot()
                .iter()
                .map(|(s_uuid, ts)| (*s_uuid, *ts))
                .collect(),
        }
    }

    async fn of(server: &QueryServer) -> Self {
        let mut txn = server.read().await.unwrap();
        Ruv::new(txn.get_be_txn().get_ruv())
    }
}

/// The change ids that list this entry in the RUV.
async fn listed(server: &QueryServer, uuid: Uuid) -> Vec<Cid> {
    let id = {
        let mut txn = server.read().await.unwrap();
        txn.internal_search_all_uuid(uuid)
            .expect("Failed to find the entry")
            .get_id()
    };
    Ruv::of(server)
        .await
        .lists
        .into_iter()
        .filter(|(_, ids)| ids.contains(&id))
        .map(|(cid, _)| cid)
        .collect()
}

async fn purge_and_settle(world: &mut World, servers: &[&QueryServer]) {
    let ct = world.advance(PURGE_FREQUENCY);
    for server in servers {
        purge(server, ct).await;
    }
    repl_settle(servers, ct).await;
}

/// Delete these entries. After this, the next purge of each server makes their tombstones.
async fn recycle(world: &mut World, servers: &[&QueryServer], uuids: &[Uuid]) {
    let ct = world.advance(1);
    repl_qs_write(servers[0], ct, |txn| {
        for uuid in uuids {
            txn.internal_delete_uuid(*uuid).expect("Failed to delete");
        }
    })
    .await;
    repl_settle(servers, ct).await;

    for _ in 0..RECYCLEBIN_MAX_AGE / PURGE_FREQUENCY - 1 {
        purge_and_settle(world, servers).await;
    }
    world.advance(PURGE_FREQUENCY + 1);
}

/// The purge of this server makes the tombstone of `DELETED`. This is its change id.
async fn make_tombstone(world: &World, server: &QueryServer) -> Cid {
    assert_eq!(entry_state(server, DELETED).await, "recycled");
    purge(server, world.ct).await;
    assert_eq!(entry_state(server, DELETED).await, "tombstone");
    listed(server, DELETED)
        .await
        .pop()
        .expect("The tombstone is not in the RUV")
}

/// Restore `DELETED` on this server. This is the change id.
async fn restore_deleted(server: &QueryServer, ct: Duration) -> Cid {
    assert_eq!(entry_state(server, DELETED).await, "recycled");
    let mut txn = server.write(ct).await.unwrap();
    let cid = *txn.get_txn_cid();
    txn.internal_revive_uuid(DELETED)
        .expect("Failed to restore");
    txn.commit().expect("Failed to commit");
    assert_eq!(entry_state(server, DELETED).await, "live");
    cid
}

/// Purge and replicate all the time, until the next purge trims `first`, but not `second`.
/// `cut_off` only purges.
async fn run_until_due(
    world: &mut World,
    servers: &[&QueryServer],
    cut_off: Option<&QueryServer>,
    first: Cid,
    second: Cid,
) {
    let age = Duration::from_secs(CHANGELOG_MAX_AGE);
    while world.ct + Duration::from_secs(PURGE_FREQUENCY) <= first.ts + age {
        purge_and_settle(world, servers).await;
        if let Some(server) = cut_off {
            purge(server, world.ct).await;
        }
    }
    world.advance(PURGE_FREQUENCY);
    assert!(world.ct > first.ts + age && world.ct < second.ts + age);
}

/// Purge the tombstones of these entries. Nothing else may change in the RUV, except what every
/// purge does: it trims, and adds a change id without entries.
async fn purge_deletes(world: &World, server: &QueryServer, uuids: &[Uuid]) {
    let mut txn = server.write(world.ct).await.unwrap();
    let anchor = *txn.get_txn_cid();
    let trim = *txn.trim_cid();
    let deleted: BTreeSet<u64> = uuids
        .iter()
        .map(|uuid| {
            txn.internal_search_all_uuid(*uuid)
                .expect("Failed to find the entry")
                .get_id()
        })
        .collect();

    let mut expected = Ruv::new(txn.get_be_txn().get_ruv());
    expected.lists.retain(|cid, _| *cid >= trim);
    for ids in expected.lists.values_mut() {
        ids.retain(|id| !deleted.contains(id));
    }
    expected.lists.insert(anchor, BTreeSet::new());
    for (s_uuid, range) in expected.ranges.iter_mut() {
        range.retain(|ts| Cid::new(*s_uuid, *ts) >= trim);
        assert!(!range.is_empty(), "{}", world.report());
    }
    expected
        .ranges
        .entry(anchor.s_uuid)
        .or_default()
        .insert(anchor.ts);

    let purged = txn.purge_tombstones();
    assert_eq!(purged, Ok(uuids.len()), "{}", world.report());
    assert_eq!(Ruv::new(txn.get_be_txn().get_ruv()), expected);
    txn.commit().expect("Failed to commit");

    assert_eq!(Ruv::of(server).await, expected);
    for uuid in uuids {
        assert_eq!(entry_state(server, *uuid).await, "absent");
    }
    let errors = server.verify().await;
    assert!(errors.is_empty(), "{errors:?} {}", world.report());
}

/// The servers go on for longer than the changelog age. `DELETED` does not come back.
async fn keep_running(world: &mut World, servers: &[&QueryServer]) {
    for _ in 0..CHANGELOG_MAX_AGE / PURGE_FREQUENCY + 2 {
        purge_and_settle(world, servers).await;
        for server in servers {
            assert_eq!(entry_state(server, DELETED).await, "absent");
        }
    }
}

/// A and then B made a tombstone of `DELETED`, and both have the one of A now. The next purge trims
/// its change id, but not the one of B. `b_first` is whether B is the first one that pulls.
async fn two_tombstones(a: Node<'_>, b: Node<'_>, b_first: bool) -> (World, Cid, Cid) {
    let servers = [a.qs, b.qs];
    let mut world = World::new(&[a, b], &[]).await;
    recycle(&mut world, &servers, &[DELETED]).await;
    let first = make_tombstone(&world, a.qs).await;
    world.advance(GAP);
    let second = make_tombstone(&world, b.qs).await;
    assert_ne!(first.s_uuid, second.s_uuid);

    let pulls = if b_first {
        [(a, b), (b, a)]
    } else {
        [(b, a), (a, b)]
    };
    for (from, to) in pulls {
        assert_eq!(world.pull(from, to).await, Pull::Applied);
    }

    run_until_due(&mut world, &servers, None, first, second).await;
    assert_eq!(listed(a.qs, DELETED).await, [first]);
    assert_eq!(listed(b.qs, DELETED).await, [first, second]);
    (world, first, second)
}

async fn purge_two_tombstones(a: &QueryServer, b: &QueryServer, b_first: bool) {
    let (a, b) = (node("A", a), node("B", b));
    let (mut world, _first, second) = two_tombstones(a, b, b_first).await;

    purge_deletes(&world, b.qs, &[DELETED]).await;
    purge_deletes(&world, a.qs, &[DELETED]).await;
    // The later change id is still there, without an entry.
    assert!(Ruv::of(b.qs).await.lists.contains_key(&second));

    keep_running(&mut world, &[a.qs, b.qs]).await;
    world.purge_at_end(&[a, b]).await;
}

#[qs_pair_test]
async fn test_repl_purge_two_tombstones_later_one_pulls_first(a: &QueryServer, b: &QueryServer) {
    purge_two_tombstones(a, b, true).await;
}

#[qs_pair_test]
async fn test_repl_purge_two_tombstones_earlier_one_pulls_first(a: &QueryServer, b: &QueryServer) {
    purge_two_tombstones(a, b, false).await;
}

/// B restored the entry, and changed another one in the same transaction. That one stays in the
/// RUV. The same purge deletes the tombstone of a third entry, which has only one change id.
#[qs_pair_test]
async fn test_repl_purge_tombstone_with_later_change(a: &QueryServer, b: &QueryServer) {
    let (a, b) = (node("A", a), node("B", b));
    let servers = [a.qs, b.qs];
    let mut world = World::new(&[a, b], &[]).await;
    recycle(&mut world, &servers, &[DELETED, BUSY]).await;
    let first = make_tombstone(&world, a.qs).await;

    let ct = world.advance(GAP);
    let mut txn = b.qs.write(ct).await.unwrap();
    let second = *txn.get_txn_cid();
    txn.internal_revive_uuid(DELETED)
        .expect("Failed to restore");
    txn.internal_modify_uuid(
        UUID_IDM_ADMINS,
        &ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("changed")),
    )
    .expect("Failed to modify");
    txn.commit().expect("Failed to commit");
    assert_eq!(entry_state(b.qs, DELETED).await, "live");

    assert_eq!(world.pull(a, b).await, Pull::Applied);
    assert_eq!(entry_state(b.qs, DELETED).await, "tombstone");
    run_until_due(&mut world, &servers, None, first, second).await;
    assert_eq!(listed(b.qs, DELETED).await, [first, second]);
    assert_eq!(listed(b.qs, BUSY).await, [first]);

    for server in servers {
        purge_deletes(&world, server, &[DELETED, BUSY]).await;
        assert!(listed(server, UUID_IDM_ADMINS).await.contains(&second));
    }

    keep_running(&mut world, &servers).await;
    world.purge_at_end(&[a, b]).await;
}

/// A restart builds the lists from the entries, so the later change id no longer has the tombstone.
/// The purge has the same result before and after a restart, and the change ids stay.
async fn purge_and_restart(a: &QueryServer, restart_first: bool) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let mut b = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let a = node("A", a);
    let (mut world, first, second) = two_tombstones(a, node("B", &b), true).await;

    if restart_first {
        b = restart(b, dir.path(), world.ct).await;
        assert_eq!(listed(&b, DELETED).await, [first]);
    }
    purge_deletes(&world, &b, &[DELETED]).await;

    let before = Ruv::of(&b).await;
    assert!(before.lists.contains_key(&second));
    let ct = world.advance(1);
    let b = restart(b, dir.path(), ct).await;
    let after = Ruv::of(&b).await;
    for cid in before.lists.keys() {
        assert!(after.lists.contains_key(cid), "{cid:?}");
    }
    assert_eq!(after.expired, before.expired);

    keep_running(&mut world, &[a.qs, &b]).await;
    world.purge_at_end(&[a]).await;
}

#[qs_pair_test]
async fn test_repl_purge_two_tombstones_then_restart(a: &QueryServer, _b: &QueryServer) {
    purge_and_restart(a, false).await;
}

#[qs_pair_test]
async fn test_repl_purge_two_tombstones_after_restart(a: &QueryServer, _b: &QueryServer) {
    purge_and_restart(a, true).await;
}

/// A purge that is not committed changes nothing, and the next one works.
#[qs_pair_test]
async fn test_repl_purge_two_tombstones_aborted(a: &QueryServer, b: &QueryServer) {
    let (a, b) = (node("A", a), node("B", b));
    let (mut world, _first, _second) = two_tombstones(a, b, true).await;

    let before = Ruv::of(b.qs).await;
    let mut txn = b.qs.write(world.ct).await.unwrap();
    assert_eq!(txn.purge_tombstones(), Ok(1));
    drop(txn);
    assert_eq!(Ruv::of(b.qs).await, before);
    assert_eq!(entry_state(b.qs, DELETED).await, "tombstone");

    world.advance(1);
    purge_deletes(&world, b.qs, &[DELETED]).await;
    world.purge_at_end(&[a, b]).await;
}

/// C has both changes, and purges later than A and B.
#[qs_pair_test]
async fn test_repl_purge_two_tombstones_third_server(a: &QueryServer, b: &QueryServer) {
    let c = crate::testkit::setup_test(Default::default()).await;
    let (a, b, c) = (node("A", a), node("B", b), node("C", &c));
    let servers = [a.qs, b.qs, c.qs];
    let mut world = World::new(&[a, b, c], &[]).await;
    recycle(&mut world, &servers, &[DELETED]).await;
    let first = make_tombstone(&world, a.qs).await;
    world.advance(GAP);
    let second = make_tombstone(&world, b.qs).await;

    // C gets the later one first.
    assert_eq!(world.pull(b, c).await, Pull::Applied);
    assert_eq!(world.pull(a, c).await, Pull::Applied);
    run_until_due(&mut world, &servers, None, first, second).await;
    assert_eq!(listed(c.qs, DELETED).await, [first, second]);

    purge(a.qs, world.ct).await;
    purge(b.qs, world.ct).await;
    for (from, to) in [(b, c), (a, c), (c, a), (c, b)] {
        let result = world.pull(from, to).await;
        assert!(
            matches!(result, Pull::Applied | Pull::NoChanges),
            "{}",
            world.report()
        );
    }
    for (server, state) in [(a, "absent"), (b, "absent"), (c, "tombstone")] {
        assert_eq!(entry_state(server.qs, DELETED).await, state);
    }
    purge_deletes(&world, c.qs, &[DELETED]).await;

    keep_running(&mut world, &servers).await;
    world.purge_at_end(&[a, b]).await;
}

/// What a server that was cut off has of `DELETED`.
#[derive(Clone, Copy, PartialEq)]
enum OnC {
    /// A live copy that it restored itself. It knows neither the change of A nor the one of B.
    OwnCopy,
    /// The live copy that B restored. It knows the change of B, but not the tombstone of A.
    CopyOfB,
    /// The tombstone of B. It does not know the one of A.
    TombstoneOfB,
}

/// C was cut off, and A and B have purged the tombstone. C has recent changes of B, so only the
/// range of A shows that it has missed something. C must not take changes of A or B, and they must
/// not take any of C.
async fn cut_off_server(a: &QueryServer, b: &QueryServer, on_c: OnC) {
    let c = crate::testkit::setup_test(Default::default()).await;
    let (a, b, c) = (node("A", a), node("B", b), node("C", &c));
    let mut world = World::new(&[a, b, c], &[]).await;
    recycle(&mut world, &[a.qs, b.qs, c.qs], &[DELETED]).await;
    let first = make_tombstone(&world, a.qs).await;

    // Before the change of B, C pulls from B, and restores the entry.
    let before_second = first.ts + Duration::from_secs(GAP);
    if on_c == OnC::OwnCopy {
        world.advance(GAP / 2);
        world.change_busy(b).await;
        assert_eq!(world.pull(b, c).await, Pull::Applied);
        let ct = world.advance(1);
        restore_deleted(c.qs, ct).await;
    }
    world.ct = before_second;
    let second = match on_c {
        OnC::CopyOfB => restore_deleted(b.qs, world.ct).await,
        OnC::OwnCopy | OnC::TombstoneOfB => make_tombstone(&world, b.qs).await,
    };
    if on_c != OnC::OwnCopy {
        assert_eq!(world.pull(b, c).await, Pull::Applied);
        assert_eq!(listed(c.qs, DELETED).await.pop(), Some(second));
    }
    let state_on_c = match on_c {
        OnC::OwnCopy | OnC::CopyOfB => "live",
        OnC::TombstoneOfB => "tombstone",
    };
    assert_eq!(entry_state(c.qs, DELETED).await, state_on_c);

    // C is cut off.
    assert_eq!(world.pull(a, b).await, Pull::Applied);
    run_until_due(&mut world, &[a.qs, b.qs], Some(c.qs), first, second).await;
    purge_deletes(&world, a.qs, &[DELETED]).await;
    purge_deletes(&world, b.qs, &[DELETED]).await;

    purge(c.qs, world.ct).await;

    for (from, to) in [(b, c), (a, c), (c, a), (c, b)] {
        let result = world.pull(from, to).await;
        assert_eq!(
            result,
            Pull::Failed(OperationError::ReplInvalidRUVState),
            "{}",
            world.report()
        );
    }
    for (server, state) in [(a, "absent"), (b, "absent"), (c, state_on_c)] {
        assert_eq!(entry_state(server.qs, DELETED).await, state);
    }

    let ct = world.advance(1);
    refresh(b.qs, c.qs, ct).await.expect("Failed to refresh C");
    assert_eq!(entry_state(c.qs, DELETED).await, "absent");
    keep_running(&mut world, &[a.qs, b.qs, c.qs]).await;
    world.purge_at_end(&[a, b]).await;
}

/// C never heard of either deletion, and has a live copy of the entry.
#[qs_pair_test]
async fn test_repl_purge_two_tombstones_both_unknown(a: &QueryServer, b: &QueryServer) {
    cut_off_server(a, b, OnC::OwnCopy).await;
}

/// C only got the tombstone of B.
#[qs_pair_test]
async fn test_repl_purge_two_tombstones_earlier_one_unknown(a: &QueryServer, b: &QueryServer) {
    cut_off_server(a, b, OnC::TombstoneOfB).await;
}

/// B restored the entry, and C only got that.
#[qs_pair_test]
async fn test_repl_purge_tombstone_restored_copy_elsewhere(a: &QueryServer, b: &QueryServer) {
    cut_off_server(a, b, OnC::CopyOfB).await;
}
