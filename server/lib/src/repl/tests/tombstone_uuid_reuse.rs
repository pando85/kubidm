//! Kubidm: an entry is created with the UUID of a deleted entry, on a replica that has already
//! purged the tombstone, while another replica still has it.
//!
//! Each replica purges tombstones on its own schedule, so this order of events is possible. The
//! replicas are named by their position: A creates the entry, B still has the tombstone.
//!
//! If one of these tests fails, do not adapt the test. Either a replica stores an entry that it
//! can't load, or a deleted entry can come back. An upstream sync that changed `merge_state` or
//! `consumer_apply_changes_v1` is a likely cause. See "An Entry Is Created Again" in
//! book/src/developers/designs/replication_design_and_notes.md.

use super::{
    assert_repl_entry_equal, repl_entry, repl_group, repl_initialise, repl_modify,
    repl_open_server, repl_pull, repl_qs_write, repl_settle,
};
use crate::be::{Backend, BackendConfig, BackendTransaction};
use crate::prelude::*;
use crate::repl::proto::{
    ConsumerState, ReplCidRange, ReplIncrementalContext, ReplIncrementalEntryV1,
};
use crate::repl::ruv::ReplicationUpdateVectorTransaction;
use crate::schema::Schema;
use kubidm_proto::backup::BackupCompression;
use kubidm_proto::internal::FsType;
use std::collections::BTreeMap;
use std::sync::Arc;

const PERSON: Uuid = uuid::uuid!("5b0f3c52-7a0e-4a5c-9d6e-0c1f5f1f7a01");
const GROUP: Uuid = uuid::uuid!("5b0f3c52-7a0e-4a5c-9d6e-0c1f5f1f7a02");
const UNSENT: Uuid = uuid::uuid!("5b0f3c52-7a0e-4a5c-9d6e-0c1f5f1f7a03");

/// The clock of the test, and what `PERSON` looked like on each replica after each step.
struct Timeline {
    ct: Duration,
    steps: Vec<String>,
}

impl Timeline {
    fn advance(&mut self, secs: u64) -> Duration {
        self.ct += Duration::from_secs(secs);
        self.ct
    }

    async fn note(&mut self, step: &str, servers: &[&QueryServer]) {
        let mut line = format!("{step}:");
        for (name, server) in ["A", "B", "C"].into_iter().zip(servers) {
            line.push_str(&format!(" [{name}: {}]", person_state(server).await));
        }
        self.steps.push(line);
    }

    fn report(&self) -> String {
        format!("\n{}\n", self.steps.join("\n"))
    }
}

/// What a replica has of `PERSON`: the entry that its UUID finds, and the number of entries that
/// were stored for it without a UUID.
async fn person_state(server: &QueryServer) -> String {
    let mut txn = server.read().await.unwrap();
    let by_uuid = match txn.internal_search_all_uuid(PERSON) {
        Ok(entry) => {
            if entry.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()) {
                "tombstone".to_string()
            } else if entry.mask_recycled_ts().is_none() {
                "recycled".to_string()
            } else {
                "live".to_string()
            }
        }
        Err(OperationError::NoMatchingEntries) => "absent".to_string(),
        Err(err) => format!("{err:?}"),
    };
    let without_uuid = txn.internal_search_conflict_uuid(PERSON).map(|entries| {
        entries
            .iter()
            .filter(|entry| !entry.attribute_pres(Attribute::Uuid))
            .count()
    });
    format!("{by_uuid}, without uuid: {without_uuid:?}")
}

fn person() -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname("reused_person")),
        (Attribute::DisplayName, Value::new_utf8s("reused_person")),
        (Attribute::Uuid, Value::Uuid(PERSON))
    )
}

async fn rename_person(server: &QueryServer, ct: Duration, display_name: &str) {
    repl_modify(
        server,
        ct,
        PERSON,
        vec![
            Modify::Purged(Attribute::DisplayName),
            Modify::Present(Attribute::DisplayName, Value::new_utf8s(display_name)),
        ],
    )
    .await;
}

/// Replace all content of `to` with that of `from`.
async fn refresh(from: &QueryServer, to: &QueryServer, ct: Duration) {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    repl_initialise(&mut from_txn, &mut to_txn).expect("Failed to refresh");
    to_txn.commit().expect("Failed to commit");
}

/// What the server does every `PURGE_FREQUENCY`.
async fn purge_tombstones(server: &QueryServer, ct: Duration) {
    repl_qs_write(server, ct, |txn| {
        txn.purge_tombstones().expect("Failed to purge tombstones");
    })
    .await;
}

/// `PERSON` was deleted, and all replicas have its tombstone. It is older than the trim window
/// one second after the returned time plus half of that window.
async fn setup_tombstone(servers: &[&QueryServer]) -> Timeline {
    let mut timeline = new_timeline();
    let a = servers[0];
    repl_qs_write(a, timeline.ct, |txn| {
        txn.internal_create(vec![person(), repl_group(GROUP, "reuse_group")])
            .expect("Failed to create entries");
    })
    .await;
    for server in &servers[1..] {
        refresh(a, server, timeline.ct).await;
    }
    repl_settle(servers, timeline.ct).await;

    let ct = timeline.advance(1);
    repl_qs_write(a, ct, |txn| {
        txn.internal_delete_uuid(PERSON).expect("Failed to delete");
    })
    .await;
    repl_settle(servers, ct).await;

    let ct = timeline.advance(RECYCLEBIN_MAX_AGE + 1);
    repl_qs_write(a, ct, |txn| {
        txn.purge_recycled().expect("Failed to purge recycled");
    })
    .await;
    repl_settle(servers, ct).await;

    // Purges run all the time and mark that a replica is alive, so that none is lagging later.
    // The tombstone is too young for this one.
    let ct = timeline.advance(CHANGELOG_MAX_AGE / 2);
    for server in servers {
        purge_tombstones(server, ct).await;
    }
    repl_settle(servers, ct).await;
    timeline.note("deleted and replicated", servers).await;
    for server in servers {
        let state = repl_entry(server, PERSON).await;
        assert!(state.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    }
    timeline
}

/// The replicas in `purged` purge the tombstone. Then A creates `PERSON` again as a member of
/// `GROUP`.
async fn create_again(timeline: &mut Timeline, servers: &[&QueryServer], purged: &[&QueryServer]) {
    let ct = timeline.advance(CHANGELOG_MAX_AGE / 2 + 1);
    for server in purged {
        purge_tombstones(server, ct).await;
    }
    timeline.note("tombstone purged", servers).await;

    let ct = timeline.advance(1);
    repl_qs_write(servers[0], ct, |txn| {
        txn.internal_create(vec![person()])
            .expect("Failed to create the entry again");
        txn.internal_modify_uuid(
            GROUP,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(PERSON)),
        )
        .expect("Failed to add the member");
    })
    .await;
    timeline.note("created again on A", servers).await;
}

/// As `create_again`, and B pulls.
async fn create_again_on_a(
    timeline: &mut Timeline,
    servers: &[&QueryServer],
    purged: &[&QueryServer],
) {
    create_again(timeline, servers, purged).await;
    let ct = timeline.advance(1);
    assert!(repl_pull(servers[0], servers[1], ct).await);
    timeline.note("B pulled from A", servers).await;
}

/// B purges its tombstone. Then A changes one attribute of `PERSON`, and B pulls.
async fn change_on_a_after_purge_on_b(timeline: &mut Timeline, a: &QueryServer, b: &QueryServer) {
    let ct = timeline.advance(10);
    purge_tombstones(b, ct).await;
    repl_settle(&[a, b], ct).await;
    timeline.note("B purged its tombstone", &[a, b]).await;

    let ct = timeline.advance(10);
    rename_person(a, ct, "first change").await;
    let ct = timeline.advance(1);
    repl_pull(a, b, ct).await;
    timeline.note("changed on A, B pulled", &[a, b]).await;
}

/// The database of a stopped server can be opened.
fn open_database(dir: &std::path::Path) -> Result<(), OperationError> {
    let schema = Schema::new().expect("Failed to init schema");
    let idxmeta = {
        let schema_txn = schema.write();
        schema_txn.reload_idxmeta()
    };
    let config = BackendConfig::new(Some(&dir.join("test.db")), 1, FsType::Generic, Some(2048));
    Backend::new(config, idxmeta, false).map(|_| ())
}

/// If every replica has purged the tombstone, the UUID can be used again.
#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_after_all_purged(a: &QueryServer, b: &QueryServer) {
    let mut timeline = setup_tombstone(&[a, b]).await;
    create_again_on_a(&mut timeline, &[a, b], &[a, b]).await;
    change_on_a_after_purge_on_b(&mut timeline, a, b).await;

    let ct = timeline.advance(1);
    repl_settle(&[a, b], ct).await;
    assert_repl_entry_equal(&[a, b], PERSON).await;
    assert_repl_entry_equal(&[a, b], GROUP).await;
}

async fn has_member(server: &QueryServer) -> bool {
    repl_entry(server, GROUP)
        .await
        .get_ava_refer(Attribute::Member)
        .is_some_and(|members| members.contains(&PERSON))
}

/// B can load everything that it stored, can make a backup, and has the entry. It finds the entry
/// by name, and knows its groups.
#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_consumer_database(a: &QueryServer, b: &QueryServer) {
    let mut timeline = setup_tombstone(&[a, b]).await;
    create_again_on_a(&mut timeline, &[a, b], &[a]).await;
    change_on_a_after_purge_on_b(&mut timeline, a, b).await;

    let ct = timeline.advance(10);
    rename_person(a, ct, "second change").await;
    let ct = timeline.advance(1);
    repl_pull(a, b, ct).await;
    timeline.note("changed on A again, B pulled", &[a, b]).await;

    let backup = {
        let mut b_txn = b.read().await.unwrap();
        b_txn
            .get_be_txn()
            .backup(Vec::new(), BackupCompression::NoCompression)
    };

    b.clear_cache().await.expect("Failed to clear the cache");
    timeline.note("B reads from its database", &[a, b]).await;
    let errors = b.verify().await;

    assert!(
        backup.is_ok() && errors.is_empty(),
        "{}backup of B: {backup:?}\nverify of B: {errors:?}",
        timeline.report()
    );
    assert_repl_entry_equal(&[a, b], PERSON).await;
    assert_repl_entry_equal(&[a, b], GROUP).await;
    assert!(has_member(b).await);

    let mut b_txn = b.read().await.unwrap();
    assert_eq!(b_txn.name_to_uuid("reused_person"), Ok(PERSON));
    assert!(b_txn
        .internal_search_uuid(PERSON)
        .expect("Failed to find the entry")
        .get_ava_refer(Attribute::MemberOf)
        .is_some_and(|groups| groups.contains(&GROUP)));
}

/// B starts again on its database, has the entry, and gets the next change of it.
#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_consumer_restart(a: &QueryServer, _b: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let b = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let mut timeline = setup_tombstone(&[a, &b]).await;
    create_again_on_a(&mut timeline, &[a, &b], &[a]).await;
    change_on_a_after_purge_on_b(&mut timeline, a, &b).await;

    drop(b);
    assert_eq!(
        open_database(dir.path()),
        Ok(()),
        "B can't open its database: {}",
        timeline.report()
    );

    let ct = timeline.advance(10);
    let b = repl_open_server(dir.path(), ct).await;
    assert_repl_entry_equal(&[a, &b], PERSON).await;

    // Replication goes on. Only B pulls: its start also changed built-in entries, and A has
    // already trimmed the first change ids of these. Pulling them would add those ids to the RUV
    // of A again, but only for the pulled entries, which the check at the end of the test reports.
    let ct = timeline.advance(1);
    rename_person(a, ct, "changed after the restart").await;
    let ct = timeline.advance(1);
    assert!(repl_pull(a, &b, ct).await);
    assert_repl_entry_equal(&[a, &b], PERSON).await;
}

/// What B stored for the entry never deletes the entry on A. B keeps running, so it still has
/// everything in memory, and empties its recycle bin later.
#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_supplier_keeps_entry(a: &QueryServer, b: &QueryServer) {
    let mut timeline = setup_tombstone(&[a, b]).await;
    create_again_on_a(&mut timeline, &[a, b], &[a]).await;
    change_on_a_after_purge_on_b(&mut timeline, a, b).await;

    let ct = timeline.advance(RECYCLEBIN_MAX_AGE + 1);
    repl_qs_write(b, ct, |txn| {
        txn.purge_recycled().expect("Failed to purge recycled");
    })
    .await;
    timeline.note("B purged its recycle bin", &[a, b]).await;
    repl_pull(b, a, ct).await;
    timeline.note("A pulled from B", &[a, b]).await;

    assert!(
        repl_entry(a, PERSON).await.mask_recycled_ts().is_some(),
        "the entry was deleted on A: {}",
        timeline.report()
    );
}

/// The entry stays a member of its group on A.
#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_supplier_keeps_membership(
    a: &QueryServer,
    b: &QueryServer,
) {
    let mut timeline = setup_tombstone(&[a, b]).await;
    create_again_on_a(&mut timeline, &[a, b], &[a]).await;
    let ct = timeline.advance(1);
    repl_settle(&[a, b], ct).await;
    timeline.note("A pulled from B", &[a, b]).await;

    assert!(
        has_member(a).await,
        "the group lost its member on A: {}",
        timeline.report()
    );
}

/// C has purged the tombstone in time, but pulls from B before it pulls from A. It still gets the
/// entry.
#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_through_other_replica(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let servers = [a, b, c];
    let mut timeline = setup_tombstone(&servers).await;
    create_again_on_a(&mut timeline, &servers, &[a, c]).await;

    let ct = timeline.advance(1);
    repl_pull(b, c, ct).await;
    timeline.note("C pulled from B", &servers).await;
    repl_pull(a, c, ct).await;
    timeline.note("C pulled from A", &servers).await;

    let found = {
        let mut c_txn = c.read().await.unwrap();
        c_txn.internal_search_uuid(PERSON).map(|_| ())
    };
    assert_eq!(
        found,
        Ok(()),
        "C does not have the entry: {}",
        timeline.report()
    );
}

/// `B` and `C` still have the tombstone when `A` creates the entry. Whatever the order of the
/// pulls, all have the entry afterwards, with the change ids of A, and the exchange ends.
async fn created_again_in_order(a: &QueryServer, b: &QueryServer, pulls: &[(usize, usize)]) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let servers = [a, b, c];
    let mut timeline = setup_tombstone(&servers).await;
    create_again(&mut timeline, &servers, &[a]).await;
    let created = repl_entry(a, PERSON).await;

    for (from, to) in pulls {
        let ct = timeline.advance(1);
        repl_pull(servers[*from], servers[*to], ct).await;
    }
    let ct = timeline.advance(1);
    repl_settle(&servers, ct).await;
    timeline.note("settled", &servers).await;

    assert_eq!(
        repl_entry(a, PERSON).await.get_changestate(),
        created.get_changestate(),
        "{}",
        timeline.report()
    );
    assert_repl_entry_equal(&servers, PERSON).await;
    assert_repl_entry_equal(&servers, GROUP).await;
    assert!(has_member(c).await);

    // The purge of the tombstone comes too late now. The entry stays, and replicates.
    let ct = timeline.advance(10);
    for server in servers {
        purge_tombstones(server, ct).await;
    }
    let ct = timeline.advance(1);
    rename_person(c, ct, "changed on C").await;
    repl_settle(&servers, ct).await;
    assert_repl_entry_equal(&servers, PERSON).await;
    assert!(repl_entry(a, PERSON).await.mask_recycled_ts().is_some());
    assert!(c.verify().await.is_empty());
}

#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_order_chain(a: &QueryServer, b: &QueryServer) {
    created_again_in_order(a, b, &[(0, 1), (1, 2)]).await;
}

#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_order_star(a: &QueryServer, b: &QueryServer) {
    created_again_in_order(a, b, &[(0, 2), (0, 1)]).await;
}

/// The replicas with the tombstone pull from each other, and A from them, before they pull from A.
#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_order_tombstones_first(a: &QueryServer, b: &QueryServer) {
    created_again_in_order(a, b, &[(1, 2), (2, 1), (1, 0), (2, 0), (0, 2), (2, 1)]).await;
}

/// One state of `PERSON`, as it is stored and as a replica that has nothing of it would get it.
struct Snapshot {
    stored: Arc<EntrySealedCommitted>,
    sent: EntryIncrementalNew,
}

impl Snapshot {
    fn at(&self) -> Cid {
        *self.stored.get_changestate().at()
    }
}

/// What a supplier sends of an entry to a consumer that has all changes up to `after`.
async fn send_after(
    server: &QueryServer,
    entry: &EntrySealedCommitted,
    after: Duration,
) -> ReplIncrementalEntryV1 {
    let txn = server.read().await.unwrap();
    let ranges: BTreeMap<Uuid, ReplCidRange> = entry
        .get_changestate()
        .cid_iter()
        .into_iter()
        .map(|cid| {
            let range = ReplCidRange {
                ts_min: after,
                ts_max: Duration::MAX,
            };
            (cid.s_uuid, range)
        })
        .collect();
    ReplIncrementalEntryV1::new(entry, txn.get_schema(), &ranges)
}

async fn snapshot(server: &QueryServer) -> Snapshot {
    let stored = repl_entry(server, PERSON).await;
    let sent = send_after(server, &stored, Duration::ZERO).await;
    Snapshot {
        stored,
        sent: EntryIncrementalNew::rehydrate(sent).expect("Failed to rehydrate"),
    }
}

/// Every order of merging `states` has the result `expected`.
async fn assert_merge(server: &QueryServer, states: &[&Snapshot], expected: &Snapshot) {
    let orders: &[&[usize]] = match states.len() {
        2 => &[&[0, 1], &[1, 0]],
        3 => &[
            &[0, 1, 2],
            &[0, 2, 1],
            &[1, 0, 2],
            &[1, 2, 0],
            &[2, 0, 1],
            &[2, 1, 0],
        ],
        _ => panic!("Unsupported number of states"),
    };
    let txn = server.read().await.unwrap();
    let schema = txn.get_schema();
    let txn_cid = Cid::new_count(u64::MAX);
    let trim_cid = Cid::new_zero();

    for order in orders {
        // As `incremental_prepare` does for an entry that is not known yet.
        let mut merged = EntrySealedCommitted::stub_sealed_committed_id(1, &states[order[0]].sent);
        for i in order.iter() {
            merged = states[*i]
                .sent
                .merge_state(&merged, schema, &txn_cid, &trim_cid)
                .validate_repl(schema)
                .seal(schema);
        }
        assert_eq!(
            merged.get_changestate(),
            expected.stored.get_changestate(),
            "order {order:?}"
        );
        assert_eq!(
            merged.get_ava_set(Attribute::Class),
            expected.stored.get_ava_set(Attribute::Class),
            "order {order:?}"
        );
        assert!(merged.attribute_equality(Attribute::Uuid, &PartialValue::Uuid(PERSON)));
    }
}

/// Delete `PERSON`, and wait until it is a tombstone.
async fn delete_to_tombstone(timeline: &mut Timeline, server: &QueryServer) {
    let ct = timeline.advance(1);
    repl_qs_write(server, ct, |txn| {
        txn.internal_delete_uuid(PERSON).expect("Failed to delete");
    })
    .await;
    let ct = timeline.advance(RECYCLEBIN_MAX_AGE + 1);
    repl_qs_write(server, ct, |txn| {
        txn.purge_recycled().expect("Failed to purge recycled");
    })
    .await;
}

async fn create_person(server: &QueryServer, ct: Duration) {
    repl_qs_write(server, ct, |txn| {
        txn.internal_create(vec![person()])
            .expect("Failed to create the entry");
    })
    .await;
}

fn new_timeline() -> Timeline {
    Timeline {
        ct: duration_from_epoch_now(),
        steps: Vec::new(),
    }
}

/// The states of an entry that is deleted, created again, and deleted again, each more than the
/// trim window after the tombstone before it. The latest state wins, whatever the order, and a
/// change can't be applied without the entry that it belongs to.
#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_merge_order(a: &QueryServer, _b: &QueryServer) {
    let mut timeline = new_timeline();
    create_person(a, timeline.ct).await;
    let old = snapshot(a).await;
    delete_to_tombstone(&mut timeline, a).await;
    let old_tombstone = snapshot(a).await;

    let ct = timeline.advance(CHANGELOG_MAX_AGE + 1);
    purge_tombstones(a, ct).await;
    let ct = timeline.advance(1);
    create_person(a, ct).await;
    let new = snapshot(a).await;
    delete_to_tombstone(&mut timeline, a).await;
    let new_tombstone = snapshot(a).await;

    assert_merge(a, &[&old, &old_tombstone], &old_tombstone).await;
    assert_merge(a, &[&old_tombstone, &new], &new).await;
    assert_merge(a, &[&new, &new_tombstone], &new_tombstone).await;
    assert_merge(a, &[&old_tombstone, &new_tombstone], &new_tombstone).await;
    assert_merge(a, &[&old_tombstone, &new, &new_tombstone], &new_tombstone).await;
    assert_merge(a, &[&old, &old_tombstone, &new_tombstone], &new_tombstone).await;

    // A change that came after the creation is sent without the uuid.
    let old_change = send_after(a, &old.stored, old.at().ts).await;
    assert!(old_change.is_missing_base(None));
    assert!(!old_change.is_missing_base(Some(&old.stored)));
    assert!(!old_change.is_missing_base(Some(&old_tombstone.stored)));
    // The older one of two live entries wins, and would replace ours.
    assert!(old_change.is_missing_base(Some(&new.stored)));

    let new_change = send_after(a, &new.stored, new.at().ts).await;
    assert!(new_change.is_missing_base(None));
    assert!(!new_change.is_missing_base(Some(&new.stored)));
    assert!(new_change.is_missing_base(Some(&old_tombstone.stored)));
    assert!(!new_change.is_missing_base(Some(&new_tombstone.stored)));
    assert!(!new_change.is_missing_base(Some(&old.stored)));

    // Complete entries and tombstones need nothing.
    for state in [&old, &old_tombstone, &new, &new_tombstone] {
        let sent = send_after(a, &state.stored, Duration::ZERO).await;
        assert!(!sent.is_missing_base(None));
    }
}

/// No copy of the deleted entry wins over its tombstone: not the original, not one that another
/// replica created at the same time, not one from a refresh, and not a revived one.
#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_old_copies_stay_deleted(a: &QueryServer, b: &QueryServer) {
    let mut timeline = new_timeline();
    refresh(a, b, timeline.ct).await;

    // Both create it. The one of B is later and becomes a conflict copy, with another uuid.
    let ct = timeline.advance(1);
    create_person(a, ct).await;
    let ct = timeline.advance(10);
    create_person(b, ct).await;
    let original = snapshot(a).await;
    let concurrent = snapshot(b).await;
    let ct = timeline.advance(1);
    repl_pull(a, b, ct).await;
    let copies = {
        let mut b_txn = b.read().await.unwrap();
        b_txn
            .internal_search_conflict_uuid(PERSON)
            .expect("Failed to search conflicts")
    };
    assert_eq!(copies.len(), 1);
    assert_ne!(copies[0].get_uuid(), PERSON);
    assert_eq!(*copies[0].get_changestate().at(), concurrent.at());

    // A refresh keeps the creation change id.
    let ct = timeline.advance(1);
    refresh(a, b, ct).await;
    let refreshed = snapshot(b).await;
    assert_eq!(refreshed.at(), original.at());

    // So does the recycle bin.
    let ct = timeline.advance(1);
    repl_qs_write(a, ct, |txn| {
        txn.internal_delete_uuid(PERSON).expect("Failed to delete");
    })
    .await;
    let ct = timeline.advance(1);
    repl_qs_write(a, ct, |txn| {
        txn.internal_revive_uuid(PERSON).expect("Failed to revive");
    })
    .await;
    let revived = snapshot(a).await;
    assert!(revived.stored.mask_recycled_ts().is_some());
    assert_eq!(revived.at(), original.at());

    delete_to_tombstone(&mut timeline, a).await;
    let tombstone = snapshot(a).await;
    for copy in [&original, &concurrent, &refreshed, &revived] {
        assert!(copy.at() < tombstone.at());
        assert_merge(a, &[copy, &tombstone], &tombstone).await;
    }
}

/// Pull like the replication task does: an error rolls back, everything else is committed.
async fn try_pull(
    from: &QueryServer,
    to: &QueryServer,
    ct: Duration,
) -> Result<ConsumerState, OperationError> {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    let state = to_txn.consumer_get_state().expect("Failed to get state");
    let changes = from_txn
        .supplier_provide_changes(state)
        .expect("Failed to provide changes");
    assert!(matches!(changes, ReplIncrementalContext::V1 { .. }));
    let state = to_txn.consumer_apply_changes(changes)?;
    to_txn.commit().expect("Failed to commit");
    Ok(state)
}

async fn ruv_range(server: &QueryServer) -> BTreeMap<Uuid, ReplCidRange> {
    let mut txn = server.read().await.unwrap();
    txn.get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get the RUV range")
}

/// B pulls from A, but A can't pull from B, so A never sees that the entry was deleted. It never
/// comes back on B, and B is not refreshed from A.
#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_stale_supplier(a: &QueryServer, b: &QueryServer) {
    let mut timeline = new_timeline();
    create_person(a, timeline.ct).await;
    refresh(a, b, timeline.ct).await;
    delete_to_tombstone(&mut timeline, b).await;

    // A purges and B pulls all the time, so B is not lagging.
    let ct = timeline.advance(1);
    purge_tombstones(a, ct).await;
    assert!(repl_pull(a, b, ct).await);
    let ct = timeline.advance(CHANGELOG_MAX_AGE / 2);
    purge_tombstones(a, ct).await;
    purge_tombstones(b, ct).await;
    assert!(repl_pull(a, b, ct).await);

    // While B has the tombstone, a change of the old entry is ignored.
    let ct = timeline.advance(1);
    rename_person(a, ct, "first change").await;
    assert!(repl_pull(a, b, ct).await);
    timeline.note("changed on A, B pulled", &[a, b]).await;
    assert!(repl_entry(b, PERSON)
        .await
        .attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    // Once it is purged, the change is refused, and nothing is stored.
    let ct = timeline.advance(CHANGELOG_MAX_AGE / 2 + 1);
    purge_tombstones(b, ct).await;
    let ct = timeline.advance(1);
    rename_person(a, ct, "second change").await;
    let before = ruv_range(b).await;
    let ct = timeline.advance(1);
    assert!(matches!(
        try_pull(a, b, ct).await,
        Err(OperationError::InvalidEntryState)
    ));
    assert_eq!(ruv_range(b).await, before);
    assert_eq!(person_state(b).await, "absent, without uuid: Ok(0)");
}

/// B has ignored the new entry, as servers without the fix do. The next change of it is refused
/// as a whole, also if the entry is new: B is never told to refresh, because that could lose what
/// only B has. A can still pull that from B, before B is refreshed by hand.
#[qs_pair_test]
async fn test_repl_tombstone_uuid_reuse_missing_entry_is_refused(a: &QueryServer, b: &QueryServer) {
    let mut timeline = new_timeline();
    repl_qs_write(a, timeline.ct, |txn| {
        txn.internal_create(vec![repl_group(GROUP, "reuse_group")])
            .expect("Failed to create the group");
    })
    .await;
    refresh(a, b, timeline.ct).await;

    // B gets the ranges, but not the entry.
    let ct = timeline.advance(1);
    create_person(a, ct).await;
    {
        let mut a_txn = a.read().await.unwrap();
        let mut b_txn = b.write(ct).await.unwrap();
        let state = b_txn.consumer_get_state().expect("Failed to get state");
        let mut changes = a_txn
            .supplier_provide_changes(state)
            .expect("Failed to provide changes");
        let ReplIncrementalContext::V1 { entries, .. } = &mut changes else {
            panic!("incremental replication is not possible");
        };
        entries.retain(|entry| entry.uuid != PERSON);
        assert!(matches!(
            b_txn.consumer_apply_changes(changes),
            Ok(ConsumerState::Ok)
        ));
        b_txn.commit().expect("Failed to commit");
    }

    let ct = timeline.advance(1);
    repl_modify(
        a,
        ct,
        GROUP,
        vec![Modify::Present(
            Attribute::Description,
            Value::new_utf8s("changed"),
        )],
    )
    .await;
    let ct = timeline.advance(1);
    rename_person(a, ct, "changed").await;

    let ct = timeline.advance(1);
    repl_qs_write(b, ct, |txn| {
        txn.internal_create(vec![repl_group(UNSENT, "unsent_group")])
            .expect("Failed to create the group");
    })
    .await;

    let before = ruv_range(b).await;
    for _ in 0..2 {
        let ct = timeline.advance(1);
        assert!(matches!(
            try_pull(a, b, ct).await,
            Err(OperationError::InvalidEntryState)
        ));
        assert_eq!(ruv_range(b).await, before);
        assert_eq!(person_state(b).await, "absent, without uuid: Ok(0)");
        assert!(!repl_entry(b, GROUP)
            .await
            .attribute_pres(Attribute::Description));
    }

    let ct = timeline.advance(1);
    assert!(repl_pull(b, a, ct).await);
    let ct = timeline.advance(1);
    refresh(a, b, ct).await;
    assert_repl_entry_equal(&[a, b], PERSON).await;
    assert_repl_entry_equal(&[a, b], GROUP).await;
    assert_repl_entry_equal(&[a, b], UNSENT).await;
}
