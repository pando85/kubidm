//! Kubidm: change ids that were trimmed from the RUV, and entries that still have them.
//!
//! A purge trims the RUV, but an entry keeps the change ids of its attributes for good. These
//! tests check what the RUV of a server has after it stored such an entry again, and what other
//! servers get from it. The start of a range in the RUV is how a supplier sees that a consumer was
//! away for too long, see "Lagging / Advanced Consumers" in
//! book/src/developers/designs/replication_design_and_notes.md.
//!
//! A starts the domain. C is the server that is away for longer than `CHANGELOG_MAX_AGE`.

use super::{
    repl_modify, repl_open_backend, repl_open_server, repl_qs_write, repl_revoke_session,
    repl_server_uuid, repl_session_live, repl_session_setup, repl_settle, ReplSessionSetup,
};
use crate::be::BackendTransaction;
use crate::prelude::*;
use crate::repl::proto::{ReplCidRange, ReplIncrementalContext, ReplRuvRange};
use kubidm_proto::backup::BackupCompression;
use std::collections::{BTreeMap, BTreeSet};

/// Changed on several servers before C goes away, and on B when C is about to return.
pub(super) const BUSY: Uuid = uuid::uuid!("0d1f7f0e-52a5-4c0b-8a55-6f3a7a5c1b01");
/// Created on A. Deleted while C is away.
pub(super) const DELETED: Uuid = uuid::uuid!("0d1f7f0e-52a5-4c0b-8a55-6f3a7a5c1b02");
/// Created on the last server, which is C if there is one. Deleted while C is away.
const DELETED_LAST: Uuid = uuid::uuid!("0d1f7f0e-52a5-4c0b-8a55-6f3a7a5c1b03");

#[derive(Clone, Copy)]
pub(super) struct Node<'a> {
    pub(super) name: &'static str,
    pub(super) qs: &'a QueryServer,
}

pub(super) fn node<'a>(name: &'static str, qs: &'a QueryServer) -> Node<'a> {
    Node { name, qs }
}

/// What a consumer got when it pulled.
#[derive(Debug, PartialEq)]
pub(super) enum Pull {
    NoChanges,
    Applied,
    RefreshRequired,
    Unwilling,
    Failed(OperationError),
}

/// `to` pulls once from `from` and commits, like the replication task does.
async fn pull_once(from: &QueryServer, to: &QueryServer, ct: Duration) -> Pull {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();

    let state = to_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");
    let changes = match from_txn.supplier_provide_changes(state) {
        Ok(changes) => changes,
        Err(err) => return Pull::Failed(err),
    };
    let result = match &changes {
        ReplIncrementalContext::NoChangesAvailable => Pull::NoChanges,
        ReplIncrementalContext::V1 { .. } => Pull::Applied,
        ReplIncrementalContext::RefreshRequired => Pull::RefreshRequired,
        ReplIncrementalContext::UnwillingToSupply => Pull::Unwilling,
        ReplIncrementalContext::DomainMismatch => panic!("the servers are in different domains"),
    };
    match to_txn
        .consumer_apply_changes(changes)
        .and_then(|_| to_txn.commit())
    {
        Ok(()) => result,
        Err(err) => Pull::Failed(err),
    }
}

/// What the server does at start-up and then every `PURGE_FREQUENCY`, in this order.
pub(super) async fn purge(server: &QueryServer, ct: Duration) {
    repl_qs_write(server, ct, |txn| {
        txn.purge_tombstones().expect("Failed to purge tombstones");
    })
    .await;
    repl_qs_write(server, ct, |txn| {
        txn.purge_recycled().expect("Failed to purge recycled");
    })
    .await;
}

/// Stop the server and start it on the same database. The daemon purges and pulls after this. It
/// starts the purge first, but does not wait for it.
pub(super) async fn restart(
    server: QueryServer,
    dir: &std::path::Path,
    ct: Duration,
) -> QueryServer {
    drop(server);
    repl_open_server(dir, ct).await
}

pub(super) async fn backup(server: &QueryServer) -> Vec<u8> {
    let mut backup = Vec::new();
    let mut txn = server.read().await.unwrap();
    txn.get_be_txn()
        .backup(&mut backup, BackupCompression::NoCompression)
        .expect("Failed to back up");
    backup
}

/// Restore a backup into an empty directory and start the server.
pub(super) async fn restore(backup: &[u8], dir: &std::path::Path, ct: Duration) -> QueryServer {
    {
        let (be, _schema) = repl_open_backend(dir);
        let mut txn = be.write().expect("Failed to open the backend");
        txn.restore(backup, BackupCompression::NoCompression)
            .expect("Failed to restore");
        txn.commit().expect("Failed to commit");
    }
    repl_open_server(dir, ct).await
}

/// What `automatic_refresh` does after `Pull::RefreshRequired`.
pub(super) async fn refresh(
    from: &QueryServer,
    to: &QueryServer,
    ct: Duration,
) -> Result<(), OperationError> {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    let changes = from_txn.supplier_provide_refresh()?;
    to_txn.consumer_apply_refresh(changes)?;
    to_txn.commit()
}

pub(super) async fn ranges(server: &QueryServer) -> BTreeMap<Uuid, ReplCidRange> {
    let mut txn = server.read().await.unwrap();
    let ReplRuvRange::V1 { ranges, .. } = txn
        .consumer_get_state()
        .expect("Unable to access RUV range");
    ranges
}

/// Where the range of each server starts.
async fn range_starts(server: &QueryServer) -> BTreeMap<Uuid, Duration> {
    ranges(server)
        .await
        .into_iter()
        .map(|(s_uuid, range)| (s_uuid, range.ts_min))
        .collect()
}

pub(super) async fn entry_state(server: &QueryServer, uuid: Uuid) -> &'static str {
    let mut txn = server.read().await.unwrap();
    match txn.internal_search_all_uuid(uuid) {
        Ok(entry) => {
            if entry.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()) {
                "tombstone"
            } else if entry.mask_recycled_ts().is_none() {
                "recycled"
            } else {
                "live"
            }
        }
        Err(OperationError::NoMatchingEntries) => "absent",
        Err(err) => panic!("Unable to search the entry: {err:?}"),
    }
}

fn person(uuid: Uuid, name: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )
}

fn servers_of<'a>(nodes: &[Node<'a>]) -> Vec<&'a QueryServer> {
    nodes.iter().map(|node| node.qs).collect()
}

/// The clock of a test, its entries, and what happened, for the message of a failed test.
pub(super) struct World {
    start: Duration,
    pub(super) ct: Duration,
    pub(super) session: ReplSessionSetup,
    names: BTreeMap<Uuid, &'static str>,
    steps: Vec<String>,
}

impl World {
    /// All servers have the same content. `editors` have each changed another attribute of `BUSY`,
    /// so it has a change id of A and of each of them.
    pub(super) async fn new(nodes: &[Node<'_>], editors: &[Node<'_>]) -> Self {
        let ct = duration_from_epoch_now();
        let servers = servers_of(nodes);
        let session = repl_session_setup(&servers, ct).await;
        let mut world = World {
            start: ct,
            ct,
            session,
            names: BTreeMap::new(),
            steps: Vec::new(),
        };
        for node in nodes {
            world.add_name(*node).await;
        }

        let ct = world.advance(1);
        repl_qs_write(servers[0], ct, |txn| {
            txn.internal_create(vec![
                person(BUSY, "busy_person"),
                person(DELETED, "deleted_person"),
            ])
            .expect("Failed to create entries");
        })
        .await;
        repl_settle(&servers, ct).await;

        let ct = world.advance(1);
        repl_qs_write(servers[servers.len() - 1], ct, |txn| {
            txn.internal_create(vec![person(DELETED_LAST, "deleted_person_last")])
                .expect("Failed to create the entry");
        })
        .await;
        repl_settle(&servers, ct).await;

        assert!(editors.len() <= 2);
        for (editor, attr) in editors
            .iter()
            .zip([Attribute::Description, Attribute::LegalName])
        {
            let ct = world.advance(1);
            repl_modify(
                editor.qs,
                ct,
                BUSY,
                vec![Modify::Present(attr, Value::new_utf8s("early change"))],
            )
            .await;
            repl_settle(&servers, ct).await;
        }

        // Every server has made a change that all others know.
        let ct = world.advance(PURGE_FREQUENCY);
        for server in &servers {
            purge(server, ct).await;
        }
        repl_settle(&servers, ct).await;
        world.note("all in sync", nodes).await;
        world
    }

    async fn add_name(&mut self, node: Node<'_>) {
        let s_uuid = repl_server_uuid(node.qs, self.ct).await;
        self.names.insert(s_uuid, node.name);
    }

    pub(super) fn advance(&mut self, secs: u64) -> Duration {
        self.ct += Duration::from_secs(secs);
        self.ct
    }

    fn seconds(&self, ts: Duration) -> String {
        if ts.is_zero() {
            "zero".to_string()
        } else {
            format!("{}s", ts.saturating_sub(self.start).as_secs())
        }
    }

    /// Record the ranges in the RUV of these servers.
    async fn note(&mut self, step: &str, nodes: &[Node<'_>]) {
        let mut line = format!("[{}] {step}", self.seconds(self.ct));
        for node in nodes {
            line.push_str(&format!("\n    RUV of {}:", node.name));
            for (s_uuid, range) in ranges(node.qs).await {
                line.push_str(&format!(
                    " {}={}..{}",
                    self.names.get(&s_uuid).copied().unwrap_or("other"),
                    self.seconds(range.ts_min),
                    self.seconds(range.ts_max)
                ));
            }
        }
        self.steps.push(line);
    }

    /// Record what these servers have of the entries that changed while C was away.
    async fn note_content(&mut self, step: &str, nodes: &[Node<'_>]) {
        let mut line = format!("[{}] {step}", self.seconds(self.ct));
        for node in nodes {
            line.push_str(&format!(
                "\n    content of {}: deleted_person={} deleted_person_last={} revoked session is live={:?}",
                node.name,
                entry_state(node.qs, DELETED).await,
                entry_state(node.qs, DELETED_LAST).await,
                repl_session_live(node.qs, self.session.account, self.session.session).await
            ));
        }
        self.steps.push(line);
    }

    pub(super) fn report(&self) -> String {
        format!("\n{}\n", self.steps.join("\n"))
    }

    /// C is away. The other servers purge and replicate all the time. At the start a session is
    /// revoked and two entries are deleted. At the end both tombstones are purged, and all of these
    /// changes are older than the RUV.
    pub(super) async fn outage(&mut self, live: &[Node<'_>]) {
        let servers = servers_of(live);
        let ct = self.advance(10);
        repl_modify(
            servers[0],
            ct,
            self.session.account,
            repl_revoke_session(self.session.session),
        )
        .await;
        repl_qs_write(servers[0], ct, |txn| {
            for uuid in [DELETED, DELETED_LAST] {
                txn.internal_delete_uuid(uuid).expect("Failed to delete");
            }
        })
        .await;
        repl_settle(&servers, ct).await;

        for _ in 0..(RECYCLEBIN_MAX_AGE + CHANGELOG_MAX_AGE) / PURGE_FREQUENCY + 5 {
            let ct = self.advance(PURGE_FREQUENCY);
            for server in &servers {
                purge(server, ct).await;
                repl_settle(&servers, ct).await;
            }
        }

        for server in &servers {
            assert_eq!(entry_state(server, DELETED).await, "absent");
            assert_eq!(entry_state(server, DELETED_LAST).await, "absent");
            assert_ne!(
                repl_session_live(server, self.session.account, self.session.session).await,
                Some(true)
            );
        }
        self.note("C was away", live).await;
    }

    /// Change `BUSY` on this server.
    pub(super) async fn change_busy(&mut self, on: Node<'_>) {
        let ct = self.advance(1);
        repl_modify(
            on.qs,
            ct,
            BUSY,
            vec![
                Modify::Purged(Attribute::DisplayName),
                Modify::Present(Attribute::DisplayName, Value::new_utf8s("late change")),
            ],
        )
        .await;
        self.steps
            .push(format!("[{}] change on {}", self.seconds(ct), on.name));
    }

    pub(super) async fn pull(&mut self, from: Node<'_>, to: Node<'_>) -> Pull {
        let ct = self.advance(1);
        let result = pull_once(from.qs, to.qs, ct).await;
        self.note(
            &format!("{} pulled from {}: {result:?}", to.name, from.name),
            &[to],
        )
        .await;
        result
    }

    /// The servers run for longer than the changelog age.
    async fn keep_running(&mut self, nodes: &[Node<'_>]) {
        let mut results = BTreeSet::new();
        for _ in 0..CHANGELOG_MAX_AGE / PURGE_FREQUENCY + 2 {
            let ct = self.advance(PURGE_FREQUENCY);
            for node in nodes {
                purge(node.qs, ct).await;
            }
            for to in nodes {
                for from in nodes {
                    if from.name != to.name {
                        let result = pull_once(from.qs, to.qs, ct).await;
                        results.insert(format!("{} from {}: {result:?}", to.name, from.name));
                    }
                }
            }
        }
        self.note(&format!("kept running, pulls were {results:?}"), nodes)
            .await;
    }

    /// The check at the end of a `qs_pair_test` needs a complete RUV, see
    /// `test_repl_trimmed_ids_verify_after_pull`.
    pub(super) async fn purge_at_end(&mut self, nodes: &[Node<'_>]) {
        let ct = self.advance(PURGE_FREQUENCY);
        for node in nodes {
            purge(node.qs, ct).await;
        }
    }
}

async fn change_builtin(world: &mut World, on: Node<'_>) {
    let ct = world.advance(1);
    repl_modify(
        on.qs,
        ct,
        UUID_IDM_ADMINS,
        vec![
            Modify::Purged(Attribute::Description),
            Modify::Present(Attribute::Description, Value::new_utf8s("late change")),
        ],
    )
    .await;
}

/// A pull adds new changes to the RUV. It does not change where the ranges start.
#[qs_pair_test]
async fn test_repl_trimmed_ids_range_start_after_pull(a: &QueryServer, b: &QueryServer) {
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b], &[b]).await;
    world.outage(&[a, b]).await;
    let before = range_starts(a.qs).await;

    change_builtin(&mut world, b).await;
    assert_eq!(world.pull(b, a).await, Pull::Applied);

    assert_eq!(range_starts(a.qs).await, before, "{}", world.report());
}

/// The RUV matches the entries after the pull of an old entry.
#[qs_pair_test]
async fn test_repl_trimmed_ids_verify_after_pull(a: &QueryServer, b: &QueryServer) {
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b], &[b]).await;
    world.outage(&[a, b]).await;

    change_builtin(&mut world, b).await;
    assert_eq!(world.pull(b, a).await, Pull::Applied);

    let errors = a.qs.verify().await;
    assert!(errors.is_empty(), "{errors:?} {}", world.report());
}

/// C was away for too long, and nothing was changed lately. Both servers tell it to refresh.
#[qs_pair_test]
async fn test_repl_trimmed_ids_away_too_long_no_late_change(a: &QueryServer, b: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let c = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b, node("C", &c)], &[b]).await;
    world.outage(&[a, b]).await;

    let ct = world.advance(1);
    let c = restart(c, dir.path(), ct).await;
    let c = node("C", &c);
    world.note("C started", &[c]).await;
    let from_b = world.pull(b, c).await;
    let from_a = world.pull(a, c).await;

    assert_eq!(
        (from_b, from_a),
        (Pull::RefreshRequired, Pull::RefreshRequired),
        "{}",
        world.report()
    );
}

/// As before, but A has just pulled a change of an old entry. C pulls before its first purge.
#[qs_pair_test]
async fn test_repl_trimmed_ids_away_too_long(a: &QueryServer, b: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let c = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b, node("C", &c)], &[b]).await;
    world.outage(&[a, b]).await;

    world.change_busy(b).await;
    assert_eq!(world.pull(b, a).await, Pull::Applied);

    let ct = world.advance(1);
    let c = restart(c, dir.path(), ct).await;
    let c = node("C", &c);
    world.note("C started", &[c]).await;
    let from_b = world.pull(b, c).await;
    let from_a = world.pull(a, c).await;
    world.note_content("after the pulls of C", &[a, c]).await;
    if from_a == Pull::Applied {
        world.keep_running(&[a, b, c]).await;
        world.note_content("later", &[a, b, c]).await;
    }

    assert_eq!(
        (from_b, from_a),
        (Pull::RefreshRequired, Pull::RefreshRequired),
        "{}",
        world.report()
    );
}

/// As before, but the first purge of C is done when it pulls.
#[qs_pair_test]
async fn test_repl_trimmed_ids_away_too_long_after_purge(a: &QueryServer, b: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let c = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b, node("C", &c)], &[b]).await;
    world.outage(&[a, b]).await;

    world.change_busy(b).await;
    assert_eq!(world.pull(b, a).await, Pull::Applied);

    let ct = world.advance(1);
    let c = restart(c, dir.path(), ct).await;
    let c = node("C", &c);
    purge(c.qs, ct).await;
    world.note("C started and purged", &[c]).await;
    let from_b = world.pull(b, c).await;
    let from_a = world.pull(a, c).await;
    world.purge_at_end(&[a, b]).await;

    // Nothing of C is known to A and B anymore, and the other way round.
    assert_eq!(
        (from_b, from_a),
        (Pull::Unwilling, Pull::Unwilling),
        "{}",
        world.report()
    );
}

/// The entry that A pulled has old change ids of A only. The range of B is enough to see that C was
/// away for too long.
#[qs_pair_test]
async fn test_repl_trimmed_ids_of_one_server(a: &QueryServer, b: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let c = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b, node("C", &c)], &[]).await;
    world.outage(&[a, b]).await;

    world.change_busy(b).await;
    assert_eq!(world.pull(b, a).await, Pull::Applied);

    let ct = world.advance(1);
    let c = restart(c, dir.path(), ct).await;
    let from_a = world.pull(a, node("C", &c)).await;
    world.purge_at_end(&[a, b]).await;

    assert_eq!(from_a, Pull::RefreshRequired, "{}", world.report());
}

/// Three servers keep running. `editor_d` is whether the entry that A pulls has an old change id
/// of D too, and not only of A and B.
async fn away_too_long_three_servers(a: &QueryServer, b: &QueryServer, editor_d: bool) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let c = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let d = crate::testkit::setup_test(Default::default()).await;
    let (a, b, d) = (node("A", a), node("B", b), node("D", &d));
    let editors = if editor_d { vec![b, d] } else { vec![b] };
    let mut world = World::new(&[a, b, d, node("C", &c)], &editors).await;
    world.outage(&[a, b, d]).await;

    world.change_busy(b).await;
    assert_eq!(world.pull(b, a).await, Pull::Applied);

    let ct = world.advance(1);
    let c = restart(c, dir.path(), ct).await;
    let c = node("C", &c);
    let from_a = world.pull(a, c).await;
    world.note_content("after the pull of C", &[a, c]).await;
    world.purge_at_end(&[a, b]).await;

    assert_eq!(from_a, Pull::RefreshRequired, "{}", world.report());
}

#[qs_pair_test]
async fn test_repl_trimmed_ids_of_two_of_three_servers(a: &QueryServer, b: &QueryServer) {
    away_too_long_three_servers(a, b, false).await;
}

#[qs_pair_test]
async fn test_repl_trimmed_ids_of_three_servers(a: &QueryServer, b: &QueryServer) {
    away_too_long_three_servers(a, b, true).await;
}

/// The other direction: C was away for too long, has started and purged, and A pulls from it. C is
/// the one that is behind, so A is never told to refresh from it.
#[qs_pair_test]
async fn test_repl_trimmed_ids_pull_from_returned_server(a: &QueryServer, b: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let c = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let (a, b) = (node("A", a), node("B", b));
    let mut world = {
        let c = node("C", &c);
        World::new(&[a, b, c], &[b, c]).await
    };
    world.outage(&[a, b]).await;

    let ct = world.advance(1);
    let c = restart(c, dir.path(), ct).await;
    let c = node("C", &c);
    purge(c.qs, ct).await;
    world.note("C started and purged", &[c]).await;
    let before = world.pull(c, a).await;

    world.change_busy(b).await;
    assert_eq!(world.pull(b, a).await, Pull::Applied);
    let after = world.pull(c, a).await;

    if after == Pull::RefreshRequired {
        let ct = world.advance(1);
        let result = refresh(c.qs, a.qs, ct).await;
        world
            .note_content(&format!("A was refreshed from C: {result:?}"), &[a, b])
            .await;
    }

    assert_eq!(
        (before, after),
        (Pull::Unwilling, Pull::Unwilling),
        "{}",
        world.report()
    );
}

/// C was suspended and not stopped, like a virtual machine. A pulls from it before C has written
/// anything, so C does not know yet how much time has passed.
#[qs_pair_test]
async fn test_repl_trimmed_ids_pull_from_resumed_server(a: &QueryServer, b: &QueryServer) {
    let c = crate::testkit::setup_test(Default::default()).await;
    let (a, b, c) = (node("A", a), node("B", b), node("C", &c));
    let mut world = World::new(&[a, b, c], &[b]).await;
    world.outage(&[a, b]).await;
    let before = world.pull(c, a).await;

    world.change_busy(b).await;
    assert_eq!(world.pull(b, a).await, Pull::Applied);
    let after = world.pull(c, a).await;

    if after == Pull::Applied {
        world.pull(a, b).await;
        world.note_content("after the pulls", &[a, b]).await;
    }

    assert_eq!(
        (before, after),
        (Pull::Unwilling, Pull::Unwilling),
        "{}",
        world.report()
    );
}

/// The RUV is the same after a restart, when it is built from the database.
#[qs_pair_test]
async fn test_repl_trimmed_ids_range_start_after_restart(a: &QueryServer, _b: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let b = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let a = node("A", a);
    let mut world = {
        let b = node("B", &b);
        let mut world = World::new(&[a, b], &[b]).await;
        world.outage(&[a, b]).await;
        world.change_busy(a).await;
        assert_eq!(world.pull(a, b).await, Pull::Applied);
        world
    };
    let running = range_starts(&b).await;

    let ct = world.advance(1);
    let b = restart(b, dir.path(), ct).await;
    world.note("B started again", &[node("B", &b)]).await;

    assert_eq!(running, range_starts(&b).await, "{}", world.report());
}

/// D joins or is repaired with a refresh from A. Then it has the same ranges as A, and tells C to
/// refresh like A does.
#[qs_pair_test]
async fn test_repl_trimmed_ids_after_refresh(a: &QueryServer, b: &QueryServer) {
    let dir_c = tempfile::tempdir().expect("Failed to create a temporary directory");
    let dir_d = tempfile::tempdir().expect("Failed to create a temporary directory");
    let c = repl_open_server(dir_c.path(), duration_from_epoch_now()).await;
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b, node("C", &c)], &[b]).await;
    world.outage(&[a, b]).await;
    let supplier = range_starts(a.qs).await;

    let ct = world.advance(1);
    let d = repl_open_server(dir_d.path(), ct).await;
    let ct = world.advance(1);
    refresh(a.qs, &d, ct).await.expect("Failed to refresh D");
    world.add_name(node("D", &d)).await;
    world
        .note("D was refreshed from A", &[a, node("D", &d)])
        .await;
    let refreshed = range_starts(&d).await;

    let ct = world.advance(1);
    let c = restart(c, dir_c.path(), ct).await;
    let c = node("C", &c);
    let from_d = world.pull(node("D", &d), c).await;
    world.note_content("after the pull of C", &[a, c]).await;

    // Only for the message: does D keep these ranges after a restart, and until when?
    let ct = world.advance(1);
    let d = restart(d, dir_d.path(), ct).await;
    let d = node("D", &d);
    world.note("D started again", &[d]).await;
    let ct = world.advance(1);
    purge(d.qs, ct).await;
    world.note("D purged", &[d]).await;
    world.pull(d, a).await;

    assert_eq!(
        (refreshed, from_d),
        (supplier, Pull::RefreshRequired),
        "{}",
        world.report()
    );
}

/// A server is refreshed from A while A still has a tombstone of B, and B has made no change for
/// longer than the changelog age. So the ranges of A no longer have B. The refreshed server must
/// still delete the tombstone at its next purge, also after a restart, and also if it is restored
/// from a backup that it made before that purge.
#[qs_pair_test]
async fn test_repl_trimmed_ids_tombstone_after_refresh(a: &QueryServer, b: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let dir_restored = tempfile::tempdir().expect("Failed to create a temporary directory");
    let (a, b) = (node("A", a), node("B", b));
    let mut world = World::new(&[a, b], &[]).await;

    let ct = world.advance(1);
    repl_qs_write(b.qs, ct, |txn| {
        txn.internal_delete_uuid(DELETED).expect("Failed to delete");
    })
    .await;
    for _ in 0..RECYCLEBIN_MAX_AGE / PURGE_FREQUENCY + 2 {
        let ct = world.advance(PURGE_FREQUENCY);
        purge(b.qs, ct).await;
        repl_settle(&[a.qs, b.qs], ct).await;
        if entry_state(b.qs, DELETED).await == "tombstone" {
            break;
        }
    }

    // B is gone. A has a change, but has not purged yet.
    world.advance(CHANGELOG_MAX_AGE);
    world.change_busy(a).await;
    world.note("before the refresh", &[a]).await;
    assert_eq!(entry_state(a.qs, DELETED).await, "tombstone");

    let ct = world.advance(1);
    let d = repl_open_server(dir.path(), ct).await;
    let ct = world.advance(1);
    refresh(a.qs, &d, ct).await.expect("Failed to refresh D");
    let backup = backup(&d).await;
    let ct = world.advance(1);
    let d = restart(d, dir.path(), ct).await;
    let restored = restore(&backup, dir_restored.path(), ct).await;

    for (name, server) in [("D", &d), ("restored D", &restored)] {
        world.note("started again", &[node(name, server)]).await;
        let before = entry_state(server, DELETED).await;
        let ct = world.advance(1);
        purge(server, ct).await;
        let after = entry_state(server, DELETED).await;
        assert_eq!(
            (before, after),
            ("tombstone", "absent"),
            "{name} {}",
            world.report()
        );
    }
}

/// A was away for too long and has just started. Until its first purge it has no ranges to give. A
/// server that is refreshed from it would have no overlap with it, and could never pull from it.
#[qs_pair_test]
async fn test_repl_trimmed_ids_refresh_before_first_purge(a: &QueryServer, b: &QueryServer) {
    // The start only commits, it changes nothing.
    let ct = duration_from_epoch_now() + Duration::from_secs(CHANGELOG_MAX_AGE + PURGE_FREQUENCY);
    repl_qs_write(a, ct, |_txn| {}).await;

    let before = ranges(b).await;
    let ct = ct + Duration::from_secs(1);
    assert_eq!(
        refresh(a, b, ct).await,
        Err(OperationError::ReplInvalidRUVState)
    );
    assert_eq!(ranges(b).await, before);

    purge(a, ct).await;
    let ct = ct + Duration::from_secs(1);
    assert_eq!(refresh(a, b, ct).await, Ok(()));
    assert_eq!(ranges(a).await, ranges(b).await);
    assert_eq!(pull_once(a, b, ct).await, Pull::NoChanges);
}

/// T was cut off for almost as long as the changelog age, and is accepted, because it still has its
/// last change that A knew. But A had just trimmed the changes of T, so A gets the range of T as if
/// it had never known T. A was also refreshed while C
/// was away, so T is the only server that A and C both know, and only that range can show that C was
/// away for too long.
#[qs_pair_test]
async fn test_repl_trimmed_ids_range_of_a_server_trimmed_before(a: &QueryServer, t: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let c = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let (a, t) = (node("A", a), node("T", t));
    let mut world = World::new(&[t, a, node("C", &c)], &[a]).await;

    // C is away, and A gets a new server uuid.
    let ct = world.advance(1);
    refresh(t.qs, a.qs, ct).await.expect("Failed to refresh A");
    world.add_name(node("new A", a.qs)).await;
    world.outage(&[t, a]).await;

    // The last change of T that A knows, and later a change of A that T knows.
    let t_last = world.advance(PURGE_FREQUENCY);
    purge(t.qs, t_last).await;
    assert_eq!(world.pull(t, a).await, Pull::Applied);
    let ct = world.advance(PURGE_FREQUENCY / 2);
    purge(a.qs, ct).await;
    assert_eq!(world.pull(a, t).await, Pull::Applied);

    // T is cut off until A has just trimmed it. It still purges, the last time just before that. So
    // it has recent changes, and still the last one that A knew.
    let t_uuid = repl_server_uuid(t.qs, world.ct).await;
    let trimmed = t_last + Duration::from_secs(CHANGELOG_MAX_AGE + 1);
    while world.ct + Duration::from_secs(PURGE_FREQUENCY) < trimmed {
        let ct = world.advance(PURGE_FREQUENCY);
        purge(a.qs, ct).await;
        purge(t.qs, ct).await;
    }
    world.ct = trimmed;
    purge(a.qs, trimmed).await;
    world.note("A trimmed T", &[a, t]).await;
    assert!(!ranges(a.qs).await.contains_key(&t_uuid));

    // T is back in time.
    assert_eq!(world.pull(t, a).await, Pull::Applied);
    assert_eq!(range_starts(a.qs).await.get(&t_uuid), Some(&t_last));

    let ct = world.advance(1);
    let c = restart(c, dir.path(), ct).await;
    let c = node("C", &c);
    world.note("C started", &[c]).await;
    let from_a = world.pull(a, c).await;
    world.note_content("after the pull of C", &[a, t, c]).await;

    assert_eq!(from_a, Pull::RefreshRequired, "{}", world.report());
}

/// `to` does not get the changes of `from`, directly or through others, until the purge of `to` has
/// dropped the range of `from`. In that time an entry is deleted on `from`, and its tombstone is
/// purged there. The other way still works, and `links` too.
async fn one_way_outage(
    world: &mut World,
    from: Node<'_>,
    to: Node<'_>,
    nodes: &[Node<'_>],
    links: &[(Node<'_>, Node<'_>)],
) {
    let ct = world.advance(10);
    repl_qs_write(from.qs, ct, |txn| {
        txn.internal_delete_uuid(DELETED).expect("Failed to delete");
    })
    .await;

    for _ in 0..(RECYCLEBIN_MAX_AGE + CHANGELOG_MAX_AGE) / PURGE_FREQUENCY + 5 {
        let ct = world.advance(PURGE_FREQUENCY);
        for node in nodes {
            purge(node.qs, ct).await;
        }
        for (link_from, link_to) in links {
            assert_eq!(
                pull_once(link_from.qs, link_to.qs, ct).await,
                Pull::Applied,
                "{} from {}",
                link_to.name,
                link_from.name
            );
        }
    }
    world.note("one way only", nodes).await;
    assert_eq!(entry_state(from.qs, DELETED).await, "absent");
    let from_uuid = repl_server_uuid(from.qs, world.ct).await;
    assert!(!ranges(to.qs).await.contains_key(&from_uuid));
}

/// B can't pull from A for too long, but A can pull from B. So A knows the range of B, and there is
/// an overlap. B must not take the changes that A still has for all changes of A, also after a
/// restart. A refresh repairs it.
#[qs_pair_test]
async fn test_repl_trimmed_ids_one_way_two_servers(a: &QueryServer, _b: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let b = repl_open_server(dir.path(), duration_from_epoch_now()).await;
    let a = node("A", a);
    let mut world = {
        let b = node("B", &b);
        let mut world = World::new(&[a, b], &[b]).await;
        one_way_outage(&mut world, a, b, &[a, b], &[(b, a)]).await;
        world
    };

    let refused = Pull::Failed(OperationError::ReplInvalidRUVState);
    let before = ranges(&b).await;
    assert_eq!(world.pull(a, node("B", &b)).await, refused);
    assert_eq!(ranges(&b).await, before);

    let ct = world.advance(1);
    let b = restart(b, dir.path(), ct).await;
    let b = node("B", &b);
    let after_restart = world.pull(a, b).await;
    let ct = world.advance(PURGE_FREQUENCY);
    purge(b.qs, ct).await;
    let after_purge = world.pull(a, b).await;
    world.note_content("refused", &[a, b]).await;
    assert_eq!(after_restart, refused, "{}", world.report());
    assert_eq!(after_purge, refused, "{}", world.report());

    // A still gets the changes of B, so nothing is lost by the refresh.
    assert_eq!(world.pull(b, a).await, Pull::Applied);
    let ct = world.advance(1);
    refresh(a.qs, b.qs, ct).await.expect("Failed to refresh B");
    assert_eq!(entry_state(b.qs, DELETED).await, "absent");
    let ct = world.advance(PURGE_FREQUENCY);
    purge(a.qs, ct).await;
    purge(b.qs, ct).await;
    assert_eq!(world.pull(a, b).await, Pull::Applied);
    assert_eq!(world.pull(b, a).await, Pull::Applied);
}

/// As before, but A and B only have the range of D in common. D does not pull from A, so B can't
/// get the changes of A from D.
#[qs_pair_test]
async fn test_repl_trimmed_ids_one_way_three_servers(a: &QueryServer, b: &QueryServer) {
    let d = crate::testkit::setup_test(Default::default()).await;
    let (a, b, d) = (node("A", a), node("B", b), node("D", &d));
    let mut world = World::new(&[a, b, d], &[b]).await;
    one_way_outage(&mut world, a, b, &[a, b, d], &[(d, a), (d, b)]).await;

    let from_a = world.pull(a, b).await;
    world.note_content("after the pull of B", &[a, b]).await;
    assert_eq!(
        from_a,
        Pull::Failed(OperationError::ReplInvalidRUVState),
        "{}",
        world.report()
    );
}

/// Nobody can pull from A for too long. In that time E joins, or is repaired, with a refresh from D.
/// The content of D misses the deletion on A, and D has trimmed A. So E must refuse A like D does.
#[qs_pair_test]
async fn test_repl_trimmed_ids_refresh_during_outage(a: &QueryServer, d: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let (a, d) = (node("A", a), node("D", d));
    let mut world = World::new(&[a, d], &[d]).await;
    one_way_outage(&mut world, a, d, &[a, d], &[(d, a)]).await;

    let ct = world.advance(1);
    let e = repl_open_server(dir.path(), ct).await;
    let ct = world.advance(1);
    refresh(d.qs, &e, ct).await.expect("Failed to refresh E");
    // It is not a range on E either.
    assert_eq!(ranges(&e).await, ranges(d.qs).await);
    let after_refresh = world.pull(a, node("E", &e)).await;

    let ct = world.advance(1);
    let e = restart(e, dir.path(), ct).await;
    let e = node("E", &e);
    let after_restart = world.pull(a, e).await;
    world.note_content("refused", &[a, d, e]).await;

    let refused = Pull::Failed(OperationError::ReplInvalidRUVState);
    assert_eq!(after_refresh, refused, "{}", world.report());
    assert_eq!(after_restart, refused, "{}", world.report());
}

/// T was away for almost exactly the changelog age, and has purged its last change that the others
/// know. A has trimmed it too, D has not yet. A refuses T, so A does not pass the short range of T
/// on to D. Only D itself, until its next purge, is told to refresh if it pulls from T.
#[qs_pair_test]
async fn test_repl_trimmed_ids_returned_at_the_limit(a: &QueryServer, t: &QueryServer) {
    let d = crate::testkit::setup_test(Default::default()).await;
    let (a, t, d) = (node("A", a), node("T", t), node("D", &d));
    let mut world = World::new(&[a, t, d], &[]).await;

    let t_last = world.advance(PURGE_FREQUENCY);
    purge(t.qs, t_last).await;
    repl_settle(&[a.qs, t.qs, d.qs], t_last).await;
    let ct = world.advance(PURGE_FREQUENCY / 2);
    purge(a.qs, ct).await;
    purge(d.qs, ct).await;
    repl_settle(&[a.qs, t.qs, d.qs], ct).await;

    let trimmed = t_last + Duration::from_secs(CHANGELOG_MAX_AGE + 1);
    while world.ct + Duration::from_secs(PURGE_FREQUENCY) < trimmed {
        let ct = world.advance(PURGE_FREQUENCY);
        purge(a.qs, ct).await;
        purge(d.qs, ct).await;
        repl_settle(&[a.qs, d.qs], ct).await;
    }
    world.ct = trimmed;
    purge(a.qs, trimmed).await;
    assert_eq!(world.pull(a, t).await, Pull::Applied);
    let ct = world.advance(1);
    purge(t.qs, ct).await;
    world.note("T is back", &[a, t, d]).await;

    let a_from_t = world.pull(t, a).await;
    let d_from_a = world.pull(a, d).await;
    let d_from_t = world.pull(t, d).await;
    assert_eq!(
        (a_from_t, d_from_a, d_from_t),
        (
            Pull::Failed(OperationError::ReplInvalidRUVState),
            Pull::Applied,
            Pull::RefreshRequired
        ),
        "{}",
        world.report()
    );

    // After its next purge D refuses T like A does.
    let ct = world.advance(PURGE_FREQUENCY);
    purge(d.qs, ct).await;
    assert_eq!(
        world.pull(t, d).await,
        Pull::Failed(OperationError::ReplInvalidRUVState)
    );
}
