//! Kubidm: API tokens of one account that change on more than one server before they replicate.
//!
//! See `merge_newer_api_tokens` in `entry.rs` for the rule. A deleted token must stay deleted. A
//! new token can be lost, and then it is refused everywhere.

use super::{
    assert_repl_entry_equal, repl_entry, repl_initialise, repl_modify, repl_open_server, repl_pull,
    repl_settle, repl_settle_pair, FirstPull,
};
use crate::idm::scim::GenerateScimSyncTokenEvent;
use crate::idm::server::{IdmServer, IdmServerTransaction};
use crate::idm::serviceaccount::{DestroyApiTokenEvent, GenerateApiTokenEvent};
use crate::prelude::*;
use crate::value::{ApiToken, ApiTokenScope};
use compact_jwt::JwsCompact;
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;

const TOKENS: Attribute = Attribute::ApiTokenSession;

fn new_token(ct: Duration) -> (Uuid, Vec<Modify>) {
    let token_id = Uuid::new_v4();
    let token = ApiToken {
        label: "token".to_string(),
        expiry: None,
        issued_at: OffsetDateTime::UNIX_EPOCH + ct,
        issued_by: IdentityId::User(UUID_ADMIN),
        scope: ApiTokenScope::ReadOnly,
    };
    let modify = Modify::Present(TOKENS, Value::ApiToken(token_id, token));
    (token_id, vec![modify])
}

async fn create(server: &QueryServer, account: Uuid, ct: Duration) -> Uuid {
    let (token_id, modify) = new_token(ct);
    repl_modify(server, ct, account, modify).await;
    token_id
}

async fn delete(server: &QueryServer, account: Uuid, token_id: Uuid, ct: Duration) {
    let modify = Modify::Removed(TOKENS, PartialValue::Refer(token_id));
    repl_modify(server, ct, account, vec![modify]).await;
}

async fn tokens(server: &QueryServer, account: Uuid) -> BTreeSet<Uuid> {
    repl_entry(server, account)
        .await
        .get_ava_as_apitoken_map(TOKENS)
        .map(|tokens| tokens.keys().copied().collect())
        .unwrap_or_default()
}

#[track_caller]
fn assert_tokens(name: &str, found: &BTreeSet<Uuid>, expected: &[Uuid]) {
    assert_eq!(
        found,
        &expected.iter().copied().collect::<BTreeSet<_>>(),
        "wrong tokens on {name}"
    );
}

async fn service_account(server: &QueryServer, name: &str, ct: Duration) -> Uuid {
    let account = Uuid::new_v4();
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::ServiceAccount.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Uuid, Value::Uuid(account)),
        (Attribute::DisplayName, Value::new_utf8s(name))
    )])
    .expect("Failed to create the service account");
    txn.commit().expect("Failed to commit");
    account
}

async fn refresh(from: &QueryServer, to: &QueryServer, ct: Duration) {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    repl_initialise(&mut from_txn, &mut to_txn).expect("Failed to refresh");
    to_txn.commit().expect("Failed to commit");
}

/// A service account with `count` tokens on both servers.
async fn setup(a: &QueryServer, b: &QueryServer, ct: Duration, count: u64) -> (Uuid, Vec<Uuid>) {
    let account = service_account(b, "test_service", ct).await;
    let mut token_ids = vec![];
    for i in 1..=count {
        token_ids.push(create(b, account, ct + Duration::from_secs(i)).await);
    }
    refresh(b, a, ct + Duration::from_secs(5)).await;
    (account, token_ids)
}

/// A deletes a token, then B creates one, before they replicate. `count` tokens exist before.
async fn delete_vs_create(a: &QueryServer, b: &QueryServer, first: FirstPull, count: u64) {
    let ct = duration_from_epoch_now();
    let at = |secs: u64| ct + Duration::from_secs(secs);
    let (account, before) = setup(a, b, ct, count).await;

    delete(a, account, before[0], at(10)).await;
    let new = create(b, account, at(20)).await;
    repl_settle_pair(a, b, first, at(30)).await;

    let mut expected = before[1..].to_vec();
    expected.push(new);
    assert_tokens("A", &tokens(a, account).await, &expected);
    assert_tokens("B", &tokens(b, account).await, &expected);
    assert_repl_entry_equal(&[a, b], account).await;
}

#[qs_pair_test]
async fn test_repl_api_token_delete_last_vs_create_b_first(a: &QueryServer, b: &QueryServer) {
    delete_vs_create(a, b, FirstPull::BFromA, 1).await
}

#[qs_pair_test]
async fn test_repl_api_token_delete_last_vs_create_a_first(a: &QueryServer, b: &QueryServer) {
    delete_vs_create(a, b, FirstPull::AFromB, 1).await
}

#[qs_pair_test]
async fn test_repl_api_token_delete_one_vs_create_b_first(a: &QueryServer, b: &QueryServer) {
    delete_vs_create(a, b, FirstPull::BFromA, 2).await
}

#[qs_pair_test]
async fn test_repl_api_token_delete_one_vs_create_a_first(a: &QueryServer, b: &QueryServer) {
    delete_vs_create(a, b, FirstPull::AFromB, 2).await
}

/// Each server deletes another token.
#[qs_pair_test]
async fn test_repl_api_token_both_delete(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let at = |secs: u64| ct + Duration::from_secs(secs);
    let (account, before) = setup(a, b, ct, 3).await;

    delete(a, account, before[0], at(10)).await;
    delete(b, account, before[1], at(20)).await;
    repl_settle_pair(a, b, FirstPull::BFromA, at(30)).await;

    assert_tokens("A", &tokens(a, account).await, &before[2..]);
    assert_tokens("B", &tokens(b, account).await, &before[2..]);
    assert_repl_entry_equal(&[a, b], account).await;
}

/// The known cost, which the book describes: both servers create tokens before they replicate. Only
/// those that were issued after the last change of the other server are left.
#[qs_pair_test]
async fn test_repl_api_token_both_create(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let at = |secs: u64| ct + Duration::from_secs(secs);
    let (account, before) = setup(a, b, ct, 1).await;

    let _lost = create(b, account, at(10)).await;
    let _lost = create(a, account, at(20)).await;
    let last = create(b, account, at(30)).await;
    repl_settle_pair(a, b, FirstPull::BFromA, at(40)).await;

    assert_tokens("A", &tokens(a, account).await, &[before[0], last]);
    assert_tokens("B", &tokens(b, account).await, &[before[0], last]);
    assert_repl_entry_equal(&[a, b], account).await;
}

/// The tokens of a sync account have the same type, and follow the same rule.
#[qs_pair_test]
async fn test_repl_api_token_sync_account(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let at = |secs: u64| ct + Duration::from_secs(secs);
    let account = Uuid::new_v4();
    let present = |modify: Vec<Modify>| -> Vec<Modify> {
        modify
            .into_iter()
            .map(|modify| match modify {
                Modify::Present(_, value) => Modify::Present(Attribute::SyncTokenSession, value),
                other => other,
            })
            .collect()
    };

    let mut txn = b.write(ct).await.unwrap();
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::SyncAccount.to_value()),
        (Attribute::Name, Value::new_iname("test_sync")),
        (Attribute::Uuid, Value::Uuid(account))
    )])
    .expect("Failed to create the sync account");
    txn.commit().expect("Failed to commit");
    let (_, modify) = new_token(at(1));
    repl_modify(b, at(1), account, present(modify)).await;
    refresh(b, a, at(2)).await;

    let purge = vec![Modify::Purged(Attribute::SyncTokenSession)];
    repl_modify(a, at(10), account, purge).await;
    let (new, modify) = new_token(at(20));
    repl_modify(b, at(20), account, present(modify)).await;
    repl_settle_pair(a, b, FirstPull::BFromA, at(30)).await;

    for (name, server) in [("A", a), ("B", b)] {
        let entry = repl_entry(server, account).await;
        let found = entry
            .get_ava_as_apitoken_map(Attribute::SyncTokenSession)
            .expect("no tokens");
        assert_tokens(name, &found.keys().copied().collect(), &[new]);
    }
}

/// A token that the server issues, so with the issue time that it stores.
async fn issue(idms: &IdmServer, account: Uuid, ct: Duration) -> JwsCompact {
    let mut txn = idms.proxy_write(ct).await.unwrap();
    let token = txn
        .service_account_generate_api_token(
            &GenerateApiTokenEvent::new_internal(account, "token", None),
            ct,
        )
        .expect("Unable to issue a token");
    txn.commit().expect("Failed to commit");
    token
}

/// The clock of B was an hour ahead, and is right again. Its change ids are still ahead, but its new
/// tokens stay, those of a sync account too.
#[qs_pair_test]
async fn test_repl_api_token_clock_was_ahead(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let at = |secs: u64| ct + Duration::from_secs(secs);
    let origin = Url::parse("https://idm.example.com").unwrap();
    refresh(b, a, ct).await;
    let (idms_b, _delayed_b, _audit_b) = IdmServer::new(b.clone(), &origin, true, ct)
        .await
        .expect("Unable to start the IDM server");
    service_account(b, "clock_was_ahead", at(3600)).await;

    let account = service_account(b, "test_service", at(10)).await;
    let sync_account = Uuid::new_v4();
    let mut txn = b.write(at(11)).await.unwrap();
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::SyncAccount.to_value()),
        (Attribute::Name, Value::new_iname("test_sync")),
        (Attribute::Uuid, Value::Uuid(sync_account))
    )])
    .expect("Failed to create the sync account");
    txn.commit().expect("Failed to commit");

    for i in 1..=4 {
        let now = at(20 * i);
        issue(&idms_b, account, now).await;
        // A sync account has one token, so the old one is replaced.
        let mut txn = idms_b.proxy_write(now).await.unwrap();
        txn.qs_write
            .internal_modify_uuid(
                sync_account,
                &ModifyList::new_purge(Attribute::SyncTokenSession),
            )
            .expect("Unable to delete the token");
        txn.scim_sync_generate_token(
            &GenerateScimSyncTokenEvent::new_internal(sync_account, "token"),
            now,
        )
        .expect("Unable to issue a token");
        txn.commit().expect("Failed to commit");

        let now = now + Duration::from_secs(5);
        repl_settle_pair(a, b, FirstPull::AFromB, now).await;
        for (name, server) in [("A", a), ("B", b)] {
            assert_eq!(tokens(server, account).await.len(), i as usize, "{name}");
            assert!(
                repl_entry(server, sync_account)
                    .await
                    .get_ava_as_apitoken_map(Attribute::SyncTokenSession)
                    .is_some_and(|tokens| tokens.len() == 1),
                "{name} has no sync token"
            );
        }
    }
}

/// Two requests on one server: the one that started first is written last, and A pulls in between.
#[qs_pair_test]
async fn test_repl_api_token_requests_overtake(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let at = |millis: u64| ct + Duration::from_millis(millis);
    let origin = Url::parse("https://idm.example.com").unwrap();
    refresh(b, a, ct).await;
    let (idms_b, _delayed_b, _audit_b) = IdmServer::new(b.clone(), &origin, true, ct)
        .await
        .expect("Unable to start the IDM server");
    let account = service_account(b, "test_service", at(1000)).await;

    issue(&idms_b, account, at(2001)).await;
    repl_pull(b, a, at(2002)).await;
    issue(&idms_b, account, at(2000)).await;
    repl_settle(&[a, b], at(3000)).await;
    assert_eq!(tokens(a, account).await.len(), 2);
    assert_eq!(tokens(b, account).await.len(), 2);
}

/// What the servers accept, with tokens that they issued.
#[qs_pair_test]
async fn test_repl_api_token_accepted(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let at = |secs: u64| ct + Duration::from_secs(secs);
    let origin = Url::parse("https://idm.example.com").unwrap();

    let account = service_account(b, "test_service", ct).await;
    let (idms_b, _delayed_b, _audit_b) = IdmServer::new(b.clone(), &origin, true, ct)
        .await
        .expect("Unable to start the IDM server");
    let old = issue(&idms_b, account, at(1)).await;
    refresh(b, a, at(2)).await;
    let (idms_a, _delayed_a, _audit_a) = IdmServer::new(a.clone(), &origin, true, ct)
        .await
        .expect("Unable to start the IDM server");

    let old_id = *tokens(a, account).await.first().expect("no token");
    let mut txn = idms_a.proxy_write(at(10)).await.unwrap();
    txn.service_account_destroy_api_token(&DestroyApiTokenEvent::new_internal(account, old_id))
        .expect("Unable to delete the token");
    txn.commit().expect("Failed to commit");
    let new = issue(&idms_b, account, at(20)).await;
    repl_settle_pair(a, b, FirstPull::BFromA, at(30)).await;

    let ct = at(20) + AUTH_TOKEN_GRACE_WINDOW + Duration::from_secs(1);
    for (name, idms) in [("A", &idms_a), ("B", &idms_b)] {
        let mut txn = idms.proxy_read().await.unwrap();
        assert!(
            txn.validate_client_auth_info_to_ident(old.clone().into(), ct)
                .is_err(),
            "{name} accepts the deleted token"
        );
        assert!(
            txn.validate_client_auth_info_to_ident(new.clone().into(), ct)
                .is_ok(),
            "{name} refuses the new token"
        );
    }
}

/// The result of a merge is a change of this server, and it still replicates after a restart.
#[qs_pair_test]
async fn test_repl_api_token_merge_survives_restart(a: &QueryServer, _b: &QueryServer) {
    let dir = tempfile::tempdir().unwrap();
    let ct = duration_from_epoch_now();
    let at = |secs: u64| ct + Duration::from_secs(secs);

    let (account, new) = {
        let b = &repl_open_server(dir.path(), ct).await;
        let (account, before) = setup(a, b, ct, 1).await;
        let new = create(b, account, at(20)).await;
        // A's change is older, and only B knows it.
        delete(a, account, before[0], at(10)).await;
        assert!(repl_pull(a, b, at(30)).await);
        assert_tokens("B", &tokens(b, account).await, &[new]);
        (account, new)
    };

    let b = &repl_open_server(dir.path(), at(40)).await;
    repl_settle(&[a, b], at(50)).await;
    assert_tokens("A", &tokens(a, account).await, &[new]);
    assert_tokens("B", &tokens(b, account).await, &[new]);
}

/// A fixed pseudo random sequence, so that a failure can be reproduced.
struct Sequence(u32);

impl Sequence {
    fn next(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_mul(1664525).wrapping_add(1013904223);
        (self.0 >> 16) as usize % bound
    }
}

/// Three servers whose clocks are `ahead` of the slowest one by so many seconds. They create and
/// delete tokens of one account and pull from each other, in random orders.
struct Cluster<'a> {
    servers: [&'a QueryServer; 3],
    ahead: [u64; 3],
    account: Uuid,
    /// The clock of the slowest server. The times below are from it too.
    now: Duration,
    created: BTreeMap<Uuid, Duration>,
    deleted: BTreeMap<Uuid, Duration>,
}

impl Cluster<'_> {
    fn clock(&self, server: usize) -> Duration {
        self.now + Duration::from_secs(self.ahead[server])
    }

    fn max_ahead(&self) -> u64 {
        self.ahead.into_iter().max().unwrap_or_default()
    }

    /// The deleted tokens that must stay deleted: all that were older than the difference of the
    /// clocks. A later change of any server then has a later time than the token.
    fn must_be_gone(&self) -> BTreeSet<Uuid> {
        self.deleted
            .iter()
            .filter(|(token_id, deleted_at)| {
                **deleted_at - self.created[token_id] > Duration::from_secs(self.max_ahead())
            })
            .map(|(token_id, _)| *token_id)
            .collect()
    }

    /// Create a token, or delete one that this server has.
    async fn change(&mut self, on: usize, sequence: &mut Sequence) {
        // Long enough that most tokens are older than the difference of the clocks when they go.
        let pause = 1 + sequence.next(1 + 2 * self.max_ahead() as usize);
        self.now += Duration::from_secs(pause as u64);
        let ct = self.clock(on);
        let known: Vec<_> = tokens(self.servers[on], self.account)
            .await
            .into_iter()
            .collect();
        // Tokens have random ids, so choose by age.
        let mut known: Vec<_> = known
            .into_iter()
            .map(|id| (self.created[&id], id))
            .collect();
        known.sort_unstable();
        if known.is_empty() || sequence.next(2) == 0 {
            let token_id = create(self.servers[on], self.account, ct).await;
            self.created.insert(token_id, self.now);
        } else {
            let (_, token_id) = known[sequence.next(known.len())];
            delete(self.servers[on], self.account, token_id, ct).await;
            self.deleted.entry(token_id).or_insert(self.now);
        }
    }

    async fn pull(&mut self, from: usize, to: usize) -> bool {
        repl_pull(self.servers[from], self.servers[to], self.clock(to)).await
    }

    async fn settle(&mut self) {
        self.now += Duration::from_secs(1);
        for _ in 0..8 {
            let mut changed = false;
            for (from, to) in [(0, 1), (1, 2), (2, 0), (1, 0), (2, 1), (0, 2)] {
                changed |= self.pull(from, to).await;
            }
            if !changed {
                return;
            }
        }
        panic!("the servers keep exchanging changes");
    }

    async fn check_deleted(&self, when: &str) {
        let must_be_gone = self.must_be_gone();
        for (i, server) in self.servers.iter().enumerate() {
            let found = tokens(server, self.account).await;
            assert!(
                found.is_disjoint(&must_be_gone),
                "{when}: server {i} has a deleted token"
            );
        }
    }
}

async fn cluster_start<'a>(
    servers: [&'a QueryServer; 3],
    ahead: [u64; 3],
    name: &str,
    now: Duration,
) -> Cluster<'a> {
    let account = service_account(servers[0], name, now + Duration::from_secs(ahead[0])).await;
    let mut cluster = Cluster {
        servers,
        ahead,
        account,
        now,
        created: BTreeMap::new(),
        deleted: BTreeMap::new(),
    };
    cluster.settle().await;
    cluster
}

/// Random changes and pulls, and all servers settle now and then.
async fn random_orders(a: &QueryServer, b: &QueryServer, ahead: [u64; 3], seeds: u32) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let mut now = duration_from_epoch_now();
    // The servers replicate for the first time with clocks that agree.
    refresh(a, b, now).await;
    refresh(a, c, now).await;
    let servers = [a, b, c];
    let (mut created, mut deleted) = (0, 0);

    for seed in 0..seeds {
        let mut sequence = Sequence(seed.wrapping_mul(7919) + 1);
        let mut cluster = cluster_start(servers, ahead, &format!("service_{seed}"), now).await;
        for round in 0..3 {
            for _ in 0..10 {
                if sequence.next(5) < 3 {
                    let on = sequence.next(3);
                    cluster.change(on, &mut sequence).await;
                } else {
                    let to = sequence.next(3);
                    let from = (to + 1 + sequence.next(2)) % 3;
                    cluster.pull(from, to).await;
                }
            }
            cluster.settle().await;
            cluster
                .check_deleted(&format!("seed {seed}, round {round}"))
                .await;
            if ahead == [0; 3] {
                assert_repl_entry_equal(&servers, cluster.account).await;
            }
        }
        now = cluster.now;
        created += cluster.created.len();
        deleted += cluster.must_be_gone().len();
    }
    // So that this test keeps testing something.
    assert!(created > 50 && deleted > 25, "{created} {deleted}");
}

#[qs_pair_test]
async fn test_repl_api_token_random_orders(a: &QueryServer, b: &QueryServer) {
    random_orders(a, b, [0; 3], 12).await
}

#[qs_pair_test]
async fn test_repl_api_token_random_orders_clocks_differ(a: &QueryServer, b: &QueryServer) {
    random_orders(a, b, [0, 5, 20], 12).await
}

/// Changes that replicate before the next one, on random servers: nothing is lost.
#[qs_pair_test]
async fn test_repl_api_token_one_change_at_a_time(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let now = duration_from_epoch_now();
    refresh(a, b, now).await;
    refresh(a, c, now).await;
    let servers = [a, b, c];
    let mut sequence = Sequence(1);
    let mut cluster = cluster_start(servers, [0; 3], "test_service", now).await;

    for _ in 0..40 {
        let on = sequence.next(3);
        cluster.change(on, &mut sequence).await;
        cluster.settle().await;
        let expected: Vec<_> = cluster
            .created
            .keys()
            .filter(|token_id| !cluster.deleted.contains_key(token_id))
            .copied()
            .collect();
        for (i, server) in servers.iter().enumerate() {
            let found = tokens(server, cluster.account).await;
            assert_tokens(&format!("server {i}"), &found, &expected);
        }
    }
}

/// The clock of A is behind that of B by less than the age of the token that A deletes.
#[qs_pair_test]
async fn test_repl_api_token_delete_on_a_slow_server(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let ahead = Duration::from_secs(60);
    let at = |secs: u64| ct + Duration::from_secs(secs);
    let account = service_account(b, "test_service", ct).await;
    let old = create(b, account, at(1)).await;
    // The last change has a later time than the deletion below.
    let other = create(b, account, at(90) + ahead).await;
    refresh(b, a, at(91)).await;

    delete(a, account, old, at(100)).await;
    for i in 0..4 {
        repl_pull(a, b, at(110 + i) + ahead).await;
        repl_pull(b, a, at(110 + i)).await;
    }

    assert_tokens("A", &tokens(a, account).await, &[other]);
    assert_tokens("B", &tokens(b, account).await, &[other]);
}
