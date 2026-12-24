//! Kubidm: an entry is created with the UUID of a deleted entry, on a replica that has already
//! purged the tombstone, while another replica still has it.
//!
//! Each replica purges tombstones on its own schedule, so this order of events is possible. The
//! replicas are named by their position: A creates the entry, B still has the tombstone.

use super::{
    assert_repl_entry_equal, repl_entry, repl_group, repl_initialise, repl_modify,
    repl_open_server, repl_pull, repl_qs_write, repl_settle,
};
use crate::be::{Backend, BackendConfig, BackendTransaction};
use crate::prelude::*;
use crate::schema::Schema;
use kubidm_proto::backup::BackupCompression;
use kubidm_proto::internal::FsType;

const PERSON: Uuid = uuid::uuid!("5b0f3c52-7a0e-4a5c-9d6e-0c1f5f1f7a01");
const GROUP: Uuid = uuid::uuid!("5b0f3c52-7a0e-4a5c-9d6e-0c1f5f1f7a02");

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
    let mut timeline = Timeline {
        ct: duration_from_epoch_now(),
        steps: Vec::new(),
    };
    let a = servers[0];
    repl_qs_write(a, timeline.ct, |txn| {
        txn.internal_create(vec![person(), repl_group(GROUP, "reuse_group")])
            .expect("Failed to create entries");
    })
    .await;
    for server in &servers[1..] {
        let mut from_txn = a.read().await.unwrap();
        let mut to_txn = server.write(timeline.ct).await.unwrap();
        repl_initialise(&mut from_txn, &mut to_txn).expect("Failed to refresh");
        to_txn.commit().expect("Failed to commit");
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
/// `GROUP`, and B pulls.
async fn create_again_on_a(
    timeline: &mut Timeline,
    servers: &[&QueryServer],
    purged: &[&QueryServer],
) {
    let (a, b) = (servers[0], servers[1]);
    let ct = timeline.advance(CHANGELOG_MAX_AGE / 2 + 1);
    for server in purged {
        purge_tombstones(server, ct).await;
    }
    timeline.note("tombstone purged", servers).await;

    let ct = timeline.advance(1);
    repl_qs_write(a, ct, |txn| {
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

    let ct = timeline.advance(1);
    assert!(repl_pull(a, b, ct).await);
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

/// B can load everything that it stored, can make a backup, and has the entry.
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
}

/// B starts again on its database, and has the entry.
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
    repl_settle(&[a, &b], ct).await;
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
        repl_entry(a, GROUP)
            .await
            .get_ava_refer(Attribute::Member)
            .is_some_and(|members| members.contains(&PERSON)),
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
