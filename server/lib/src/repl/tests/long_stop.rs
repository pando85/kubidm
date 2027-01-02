//! Kubidm: the automatic repair of a server that was off for too long, see `repl::long_stop`.
//!
//! A starts the domain. C is off for longer than `CHANGELOG_MAX_AGE`, or only looks like it. The
//! rules of the check have their own tests next to it. Here the servers are real, and a server
//! that is not refreshed must be the same as before in every way.

use super::trimmed_change_ids::{
    backup, entry_state, node, purge, ranges, refresh, restart, restore, Node, Pull, World, BUSY,
    DELETED,
};
use super::{
    assert_repl_entry_equal, repl_entry, repl_modify, repl_open_server, repl_qs_write,
    repl_server_uuid, repl_session_live, repl_settle,
};
use crate::idm::delayed::AuthSessionRecord;
use crate::prelude::*;
use crate::repl::long_stop::{LongStopRefresh, Refusal};
use crate::repl::proto::{ReplCidRange, ReplIncrementalContext, ReplRefreshContext};
use crate::value::AuthType;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use time::OffsetDateTime;

fn temp_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("Failed to create a temporary directory")
}

/// All that a server has.
#[derive(PartialEq)]
struct Content {
    entries: BTreeMap<Uuid, Arc<EntrySealedCommitted>>,
    ranges: BTreeMap<Uuid, ReplCidRange>,
    domain: Uuid,
    server: Uuid,
}

async fn content(server: &QueryServer, ct: Duration) -> Content {
    let ranges = ranges(server).await;
    let s_uuid = repl_server_uuid(server, ct).await;
    let mut txn = server.read().await.unwrap();
    let entries = txn
        .internal_search(filter_all!(f_pres(Attribute::Class)))
        .expect("Failed to access all entries")
        .into_iter()
        .map(|entry| (entry.get_uuid(), entry))
        .collect();
    Content {
        entries,
        ranges,
        domain: txn.get_domain_uuid(),
        server: s_uuid,
    }
}

/// What the replication task does with a refresh after a long stop.
async fn repair(from: &QueryServer, to: &QueryServer, ct: Duration) -> LongStopRefresh {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    let changes = from_txn
        .supplier_provide_refresh()
        .expect("Failed to provide a refresh");
    let result = to_txn
        .consumer_apply_refresh_after_long_stop(changes)
        .expect("Failed to apply the refresh");
    if result == LongStopRefresh::Applied {
        to_txn.commit().expect("Failed to commit");
    }
    result
}

/// `to` is not refreshed from `from`, for the returned reason, and nothing of it has changed.
async fn refused(from: Node<'_>, to: Node<'_>, ct: Duration) -> Refusal {
    let before = content(to.qs, ct).await;
    let long_stop = to.qs.long_stop().expect("the server was not off for long");

    assert_eq!(
        repair(from.qs, to.qs, ct).await,
        LongStopRefresh::Refused,
        "{} from {}",
        to.name,
        from.name
    );

    assert!(
        content(to.qs, ct).await == before,
        "{} was changed",
        to.name
    );
    // It can be tried again.
    assert_eq!(to.qs.long_stop(), Some(long_stop.clone()));

    let ReplRefreshContext::V1 { ranges, .. } = from
        .qs
        .read()
        .await
        .unwrap()
        .supplier_provide_refresh()
        .expect("Failed to provide a refresh");
    long_stop
        .check(&ranges, ct)
        .expect_err("the check passed, but the refresh was refused")
}

/// `to` was not off for too long, or was refreshed since. Such a refresh does nothing.
async fn not_needed(from: Node<'_>, to: Node<'_>, ct: Duration) {
    assert_eq!(to.qs.long_stop(), None);
    let before = content(to.qs, ct).await;
    assert_eq!(repair(from.qs, to.qs, ct).await, LongStopRefresh::NotNeeded);
    assert!(
        content(to.qs, ct).await == before,
        "{} was changed",
        to.name
    );
}

/// C was off, while A and B were running. Then C has started, but not purged. With `unsent`, C
/// made a change before it stopped that A and B did not get.
async fn c_was_off(a: Node<'_>, b: Node<'_>, dir: &Path, unsent: bool) -> (World, QueryServer) {
    let c = repl_open_server(dir, duration_from_epoch_now()).await;
    let mut world = World::new(&[a, b, node("C", &c)], &[b]).await;
    if unsent {
        world.change_busy(node("C", &c)).await;
    }
    world.outage(&[a, b]).await;
    world.change_busy(b).await;
    assert_eq!(world.pull(b, a).await, Pull::Applied);

    let ct = world.advance(1);
    let c = restart(c, dir, ct).await;
    (world, c)
}

/// C has the content of A, and nothing that was deleted while it was off.
async fn assert_repaired(world: &mut World, a: Node<'_>, b: Node<'_>, c: Node<'_>) {
    assert_eq!(c.qs.long_stop(), None);
    assert_eq!(entry_state(c.qs, DELETED).await, "absent");
    assert_ne!(
        repl_session_live(c.qs, world.session.account, world.session.session).await,
        Some(true)
    );
    assert_repl_entry_equal(&[a.qs, c.qs], BUSY).await;

    // It gets changes again.
    world.change_busy(b).await;
    let result = world.pull(b, c).await;
    assert_eq!(result, Pull::Applied, "{}", world.report());
    assert_repl_entry_equal(&[b.qs, c.qs], BUSY).await;
}

/// C pulls before its first purge. Its supplier says that it has to refresh.
#[qs_pair_test]
async fn test_repl_long_stop_repair_before_purge(a: &QueryServer, b: &QueryServer) {
    let dir = temp_dir();
    let (a, b) = (node("A", a), node("B", b));
    let (mut world, c) = c_was_off(a, b, dir.path(), false).await;
    let c = node("C", &c);

    assert_eq!(world.pull(a, c).await, Pull::RefreshRequired);
    // The start-up and the pull did not hide the long stop.
    assert!(c.qs.long_stop().is_some());
    let ct = world.advance(1);
    assert_eq!(
        repair(a.qs, c.qs, ct).await,
        LongStopRefresh::Applied,
        "{}",
        world.report()
    );

    // The replication task of B wanted to do the same.
    let ct = world.advance(1);
    not_needed(b, c, ct).await;

    assert_repaired(&mut world, a, b, c).await;
    world.purge_at_end(&[a, b]).await;
}

/// C pulls after its first purge. Now it has nothing in common with the others, and they refuse.
#[qs_pair_test]
async fn test_repl_long_stop_repair_after_purge(a: &QueryServer, b: &QueryServer) {
    let dir = temp_dir();
    let (a, b) = (node("A", a), node("B", b));
    let (mut world, c) = c_was_off(a, b, dir.path(), false).await;
    let c = node("C", &c);

    purge(c.qs, world.ct).await;
    assert_eq!(world.pull(a, c).await, Pull::Unwilling);
    assert_eq!(world.pull(b, c).await, Pull::Unwilling);
    let ct = world.advance(1);
    assert_eq!(
        repair(a.qs, c.qs, ct).await,
        LongStopRefresh::Applied,
        "{}",
        world.report()
    );
    assert_repaired(&mut world, a, b, c).await;
    world.purge_at_end(&[a, b]).await;
}

/// C was changed after its start. A refresh would delete that, so only a person can start one. No
/// supplier is good enough, and it doesn't matter how long ago the change was.
#[qs_pair_test]
async fn test_repl_long_stop_own_change(a: &QueryServer, b: &QueryServer) {
    let dir = temp_dir();
    let (a, b) = (node("A", a), node("B", b));
    let (mut world, c) = c_was_off(a, b, dir.path(), false).await;
    let c = node("C", &c);

    world.change_busy(c).await;
    for purged in [false, true] {
        if purged {
            purge(c.qs, world.ct).await;
        }
        for from in [a, b] {
            let ct = world.advance(1);
            assert_eq!(refused(from, c, ct).await, Refusal::OwnChanges);
        }
    }

    let ct = world.advance(1);
    refresh(a.qs, c.qs, ct).await.expect("Failed to refresh C");
    assert_repaired(&mut world, a, b, c).await;
    world.purge_at_end(&[a, b]).await;
}

/// The session of a login is a change too.
#[qs_pair_test]
async fn test_repl_long_stop_login(a: &QueryServer, b: &QueryServer) {
    let dir = temp_dir();
    let (a, b) = (node("A", a), node("B", b));
    let (mut world, c) = c_was_off(a, b, dir.path(), false).await;

    let ct = world.advance(1);
    let origin = Url::parse("https://idm.example.com").expect("Failed to parse the origin");
    let (idms, _delayed, _audit) = IdmServer::new(c.clone(), &origin, true, ct)
        .await
        .expect("Failed to start the IDM server");
    let session_id = Uuid::new_v4();
    let mut txn = idms.proxy_write(ct).await.unwrap();
    txn.process_authsessionrecord(&AuthSessionRecord {
        target_uuid: world.session.account,
        session_id,
        cred_id: world.session.cred_id,
        label: "Auth Session".to_string(),
        expiry: None,
        issued_at: OffsetDateTime::UNIX_EPOCH + ct,
        issued_by: IdentityId::User(world.session.account),
        scope: SessionScope::ReadOnly,
        type_: AuthType::Password,
        ext_metadata: Default::default(),
    })
    .expect("Failed to store the session");
    txn.commit().expect("Failed to commit");

    let c = node("C", &c);
    let ct = world.advance(1);
    assert_eq!(refused(a, c, ct).await, Refusal::OwnChanges);
    assert_eq!(
        repl_session_live(c.qs, world.session.account, session_id).await,
        Some(true)
    );
    world.purge_at_end(&[a, b]).await;
}

/// Nothing that C does by itself in the first minutes is a change that would be lost. It turns the
/// recycle bin into tombstones, but the others know that these entries were deleted. A change that
/// was not committed does not count either.
#[qs_pair_test]
async fn test_repl_long_stop_no_own_change(a: &QueryServer, b: &QueryServer) {
    const IN_BIN: Uuid = uuid::uuid!("0d1f7f0e-52a5-4c0b-8a55-6f3a7a5c1b04");
    let dir = temp_dir();
    let c = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b, node("C", &c)], &[b]).await;

    let ct = world.advance(1);
    repl_qs_write(&c, ct, |txn| {
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("group_in_bin")),
            (Attribute::Uuid, Value::Uuid(IN_BIN))
        )])
        .expect("Failed to create the group");
    })
    .await;
    let ct = world.advance(1);
    repl_qs_write(&c, ct, |txn| {
        txn.internal_delete_uuid(IN_BIN).expect("Failed to delete");
    })
    .await;
    repl_settle(&[a.qs, b.qs, &c], ct).await;
    world.outage(&[a, b]).await;

    let ct = world.advance(1);
    let c = restart(c, dir.path(), ct).await;
    let c = node("C", &c);
    assert_eq!(entry_state(c.qs, IN_BIN).await, "recycled");
    purge(c.qs, ct).await;
    assert_eq!(entry_state(c.qs, IN_BIN).await, "tombstone");

    {
        let mut txn = c.qs.write(world.advance(1)).await.unwrap();
        txn.internal_modify_uuid(
            BUSY,
            &ModifyList::new_purge_and_set(
                Attribute::DisplayName,
                Value::new_utf8s("not committed"),
            ),
        )
        .expect("Failed to modify");
        assert!(txn.has_own_changes());
    }
    repl_qs_write(c.qs, world.advance(1), |_| {}).await;

    let ct = world.advance(1);
    assert_eq!(
        repair(a.qs, c.qs, ct).await,
        LongStopRefresh::Applied,
        "{}",
        world.report()
    );
    assert_eq!(entry_state(c.qs, IN_BIN).await, "absent");
    assert_repaired(&mut world, a, b, c).await;
    world.purge_at_end(&[a, b]).await;
}

/// Which transactions have changes that would be lost.
#[qs_test]
async fn test_repl_long_stop_has_own_changes(server: &QueryServer) {
    let ct = duration_from_epoch_now();
    let change = |txn: &mut QueryServerWriteTransaction<'_>| {
        txn.internal_modify_uuid(
            UUID_IDM_ADMINS,
            &ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("changed")),
        )
        .expect("Failed to modify");
    };

    let mut txn = server.write(ct).await.unwrap();
    assert!(!txn.has_own_changes());
    // This leaves a change id without an entry.
    txn.purge_tombstones().expect("Failed to purge tombstones");
    assert!(!txn.has_own_changes());
    change(&mut txn);
    assert!(txn.has_own_changes());
    drop(txn);

    // What a pull changes comes from the supplier.
    let mut txn = server.write(ct).await.unwrap();
    txn.consumer_apply_changes(ReplIncrementalContext::NoChangesAvailable)
        .expect("Failed to apply");
    change(&mut txn);
    assert!(!txn.has_own_changes());
}

/// C and D started with a clock that was two hours ahead, and then it was corrected. That does not
/// hide the change that C made before.
#[qs_pair_test]
async fn test_repl_long_stop_clock_corrected_after_start(a: &QueryServer, b: &QueryServer) {
    let (dir_c, dir_d) = (temp_dir(), temp_dir());
    let ct = duration_from_epoch_now();
    let c = repl_open_server(dir_c.path(), ct).await;
    let d = repl_open_server(dir_d.path(), ct).await;
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b, node("C", &c), node("D", &d)], &[b]).await;
    world.outage(&[a, b]).await;

    let ahead = world.advance(1) + Duration::from_secs(2 * 3600);
    let c = restart(c, dir_c.path(), ahead).await;
    let d = restart(d, dir_d.path(), ahead).await;
    let (c, d) = (node("C", &c), node("D", &d));
    repl_modify(
        c.qs,
        ahead + Duration::from_secs(1),
        BUSY,
        vec![
            Modify::Purged(Attribute::Description),
            Modify::Present(
                Attribute::Description,
                Value::new_utf8s("changed with the wrong clock"),
            ),
        ],
    )
    .await;

    let ct = world.advance(1);
    assert_eq!(refused(a, c, ct).await, Refusal::OwnChanges);
    assert_eq!(
        repair(a.qs, d.qs, ct).await,
        LongStopRefresh::Applied,
        "{}",
        world.report()
    );
    assert_repaired(&mut world, a, b, d).await;
    world.purge_at_end(&[a, b]).await;
}

/// Upstream servers and old release candidates forget the last change of a server when they trim
/// it, so they don't send a range for C.
#[qs_pair_test]
async fn test_repl_long_stop_supplier_without_expired(a: &QueryServer, b: &QueryServer) {
    let dir = temp_dir();
    let (a, b) = (node("A", a), node("B", b));
    let (mut world, c) = c_was_off(a, b, dir.path(), false).await;
    let ct = world.advance(1);
    let c_uuid = repl_server_uuid(&c, ct).await;
    let before = content(&c, ct).await;

    let mut changes =
        a.qs.read()
            .await
            .unwrap()
            .supplier_provide_refresh()
            .expect("Failed to provide a refresh");
    let ReplRefreshContext::V1 { ranges, .. } = &mut changes;
    assert!(ranges.remove(&c_uuid).is_some());
    let result = c
        .write(ct)
        .await
        .unwrap()
        .consumer_apply_refresh_after_long_stop(changes);
    assert_eq!(result, Ok(LongStopRefresh::Refused));

    assert!(content(&c, ct).await == before, "C was changed");
    assert!(c.long_stop().is_some());
    world.purge_at_end(&[a, b]).await;
}

/// The last change of C did not reach the others. It can be a deletion, so a person decides.
#[qs_pair_test]
async fn test_repl_long_stop_unsent_change(a: &QueryServer, b: &QueryServer) {
    let dir = temp_dir();
    let (a, b) = (node("A", a), node("B", b));
    let (mut world, c) = c_was_off(a, b, dir.path(), true).await;
    let c = node("C", &c);

    for purged in [false, true] {
        if purged {
            purge(c.qs, world.ct).await;
        }
        for from in [a, b] {
            let ct = world.advance(1);
            let s_uuid = repl_server_uuid(c.qs, ct).await;
            let Refusal::MissingChanges(missing) = refused(from, c, ct).await else {
                panic!("{} has the change {}", from.name, world.report());
            };
            assert_eq!(missing.len(), 1, "{missing:?}");
            let (missing_of, known, has) = missing[0];
            assert_eq!(missing_of, s_uuid);
            assert!(has.is_some_and(|has| has < known));
        }
    }
    let unsent = repl_entry(c.qs, BUSY).await;

    // Somebody refreshes C by hand. This is not checked. Until it is committed, nothing is different.
    let ct = world.advance(1);
    {
        let mut from_txn = a.qs.read().await.unwrap();
        let mut to_txn = c.qs.write(ct).await.unwrap();
        let changes = from_txn.supplier_provide_refresh().unwrap();
        to_txn.consumer_apply_refresh(changes).unwrap();
    }
    assert!(c.qs.long_stop().is_some());
    assert_eq!(repl_entry(c.qs, BUSY).await, unsent);

    refresh(a.qs, c.qs, ct).await.expect("Failed to refresh C");
    assert_repaired(&mut world, a, b, c).await;
    world.purge_at_end(&[a, b]).await;
}

/// The supplier was restored from a backup, and then ran for long enough. It lacks a change of A
/// that C has.
#[qs_pair_test]
async fn test_repl_long_stop_supplier_was_restored(a: &QueryServer, b: &QueryServer) {
    let (dir_c, dir_restored) = (temp_dir(), temp_dir());
    let c = repl_open_server(dir_c.path(), duration_from_epoch_now()).await;
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b, node("C", &c)], &[]).await;
    let old = backup(b.qs).await;
    world.change_busy(a).await;
    repl_settle(&[a.qs, b.qs, &c], world.ct).await;

    let ct = world.advance(1);
    let restored = restore(&old, dir_restored.path(), ct).await;
    let restored = node("restored B", &restored);
    for _ in 0..CHANGELOG_MAX_AGE / PURGE_FREQUENCY + 2 {
        let ct = world.advance(PURGE_FREQUENCY);
        purge(restored.qs, ct).await;
    }

    let ct = world.advance(1);
    let c = restart(c, dir_c.path(), ct).await;
    let c = node("C", &c);
    let ct = world.advance(1);
    let a_uuid = repl_server_uuid(a.qs, ct).await;
    let Refusal::MissingChanges(missing) = refused(restored, c, ct).await else {
        panic!("the restored server has the change {}", world.report());
    };
    let missing: Vec<_> = missing.into_iter().map(|(s_uuid, ..)| s_uuid).collect();
    assert_eq!(missing, vec![a_uuid]);
    world.purge_at_end(&[a, b]).await;
}

/// All servers were off. None of them can say that it missed nothing.
#[qs_test]
async fn test_repl_long_stop_all_servers(_server: &QueryServer) {
    let (dir_b, dir_c) = (temp_dir(), temp_dir());
    let ct = duration_from_epoch_now();
    let b = repl_open_server(dir_b.path(), ct).await;
    let c = repl_open_server(dir_c.path(), ct).await;
    let mut world = World::new(&[node("B", &b), node("C", &c)], &[]).await;

    let ct = world.advance(2 * CHANGELOG_MAX_AGE);
    let b = restart(b, dir_b.path(), ct).await;
    let c = restart(c, dir_c.path(), ct).await;
    let (b, c) = (node("B", &b), node("C", &c));

    let ct = world.advance(1);
    for (from, to) in [(b, c), (c, b)] {
        let refusal = refused(from, to, ct).await;
        assert!(
            matches!(refusal, Refusal::NotRecent(_) | Refusal::Interrupted),
            "{refusal:?}"
        );
    }

    for purges in 0..3 {
        let ct = world.advance(PURGE_FREQUENCY);
        purge(b.qs, ct).await;
        purge(c.qs, ct).await;
        for (from, to) in [(b, c), (c, b)] {
            let refusal = refused(from, to, ct).await;
            assert_eq!(refusal, Refusal::Interrupted, "{purges}");
        }
    }
}

/// B and C were off, and A was running. They are not refreshed from each other, until one of them
/// was refreshed from A.
#[qs_test]
async fn test_repl_long_stop_two_of_three_servers(a: &QueryServer) {
    let (dir_b, dir_c) = (temp_dir(), temp_dir());
    let ct = duration_from_epoch_now();
    let b = repl_open_server(dir_b.path(), ct).await;
    let c = repl_open_server(dir_c.path(), ct).await;
    let a = node("A", a);
    let mut world = World::new(&[a, node("B", &b), node("C", &c)], &[]).await;
    world.outage(&[a]).await;

    let ct = world.advance(1);
    let b = restart(b, dir_b.path(), ct).await;
    let c = restart(c, dir_c.path(), ct).await;
    let (b, c) = (node("B", &b), node("C", &c));

    let ct = world.advance(1);
    refused(b, c, ct).await;
    purge(b.qs, ct).await;
    purge(c.qs, ct).await;
    assert_eq!(refused(b, c, ct).await, Refusal::Interrupted);
    assert_eq!(refused(c, b, ct).await, Refusal::Interrupted);

    // A is good, and nothing changes it.
    not_needed(b, a, ct).await;

    assert_eq!(repair(a.qs, c.qs, ct).await, LongStopRefresh::Applied);
    assert_eq!(entry_state(c.qs, DELETED).await, "absent");
    let ct = world.advance(1);
    assert_eq!(repair(c.qs, b.qs, ct).await, LongStopRefresh::Applied);
    assert_eq!(entry_state(b.qs, DELETED).await, "absent");

    world.purge_at_end(&[a]).await;
}

/// C was running or suspended, but got no changes. Only a start can show how long a server was
/// off, so this stays with the person.
#[qs_pair_test]
async fn test_repl_long_stop_only_after_a_start(a: &QueryServer, b: &QueryServer) {
    let dir = temp_dir();
    let c = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b, node("C", &c)], &[b]).await;
    world.outage(&[a, b]).await;

    // Suspended.
    let ct = world.advance(1);
    not_needed(a, node("C", &c), ct).await;

    // Cut off. It wrote to its database all the time, so the restart shows nothing.
    purge(&c, ct).await;
    let ct = world.advance(1);
    let c = restart(c, dir.path(), ct).await;
    not_needed(a, node("C", &c), ct).await;
    world.purge_at_end(&[a, b]).await;
}

/// The record of the long stop is only in memory, and a start writes to the database.
#[qs_pair_test]
async fn test_repl_long_stop_second_start(a: &QueryServer, b: &QueryServer) {
    let dir = temp_dir();
    let (a, b) = (node("A", a), node("B", b));
    let (mut world, c) = c_was_off(a, b, dir.path(), false).await;
    assert!(c.long_stop().is_some());

    let ct = world.advance(1);
    let c = restart(c, dir.path(), ct).await;
    not_needed(a, node("C", &c), ct).await;
    world.purge_at_end(&[a, b]).await;
}

/// The clock of C was wrong when it started, so it was not really off for long.
#[qs_pair_test]
async fn test_repl_long_stop_wrong_clock(a: &QueryServer, b: &QueryServer) {
    let dir = temp_dir();
    let c = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b, node("C", &c)], &[]).await;

    let ct = world.advance(1);
    let wrong = ct + Duration::from_secs(2 * CHANGELOG_MAX_AGE);
    let c = restart(c, dir.path(), wrong).await;
    let c = node("C", &c);
    let refusal = refused(a, c, wrong).await;
    assert!(
        matches!(refusal, Refusal::NotRecent(Some(_))),
        "{refusal:?}"
    );

    // Then it was corrected.
    let ct = world.advance(1);
    let refusal = refused(a, c, ct).await;
    assert!(matches!(refusal, Refusal::NotOffForLong(_)), "{refusal:?}");
    world.purge_at_end(&[a, b]).await;
}

/// The supplier is a new server that is still in its own domain.
#[qs_pair_test]
async fn test_repl_long_stop_other_domain(a: &QueryServer, b: &QueryServer) {
    let dir = temp_dir();
    let (a, b) = (node("A", a), node("B", b));
    let (mut world, c) = c_was_off(a, b, dir.path(), false).await;
    let new = crate::testkit::setup_test(Default::default()).await;

    let ct = world.advance(1);
    purge(&new, ct).await;
    let before = content(&c, ct).await;
    assert_ne!(content(&new, ct).await.domain, before.domain);
    assert_eq!(repair(&new, &c, ct).await, LongStopRefresh::Refused);
    assert!(content(&c, ct).await == before, "C was changed");
    assert!(c.long_stop().is_some());
    world.purge_at_end(&[a, b]).await;
}

/// When a stop is too long. The time of the last commit counts, not that of the last change.
#[qs_test]
async fn test_repl_long_stop_limit(_server: &QueryServer) {
    let dir = temp_dir();
    let max_age = Duration::from_secs(CHANGELOG_MAX_AGE);
    let mut ct = duration_from_epoch_now();
    // A new database.
    let mut server = repl_open_server(dir.path(), ct).await;
    assert_eq!(server.long_stop(), None);

    for (stop, is_long) in [
        (Duration::ZERO, false),
        (max_age, false),
        (max_age + Duration::from_secs(1), true),
        (Duration::from_secs(1), false),
    ] {
        ct += stop;
        server = restart(server, dir.path(), ct).await;
        assert_eq!(server.long_stop().is_some(), is_long, "{stop:?}");
    }
    ct += max_age * 2;
    server = restart(server, dir.path(), ct).await;
    assert!(server.long_stop().is_some());

    // The clock is behind the last commit.
    let server = restart(server, dir.path(), ct - max_age * 3).await;
    assert_eq!(server.long_stop(), None);
}
