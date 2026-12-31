//! Kubidm: a pull rebuilds the indexes only if the schema of the consumer changes with it, and the
//! indexes are right after every pull.
//!
//! An index that misses an entry gives wrong search and access results without any error. If one of
//! these tests fails, do not adapt the test. An upstream sync that changed
//! `consumer_apply_changes_v1` is a likely cause. See "Indexes After a Pull" in
//! book/src/developers/designs/replication_design_and_notes.md.

use super::{
    repl_entry, repl_group, repl_initialise, repl_modify, repl_pull, repl_qs_write, repl_settle,
};
use crate::be::REINDEX_COUNT;
use crate::prelude::*;
use crate::testkit::assert_indexes_match_entries;
use crate::value::OauthClaimMapJoin;

const PERSON: Uuid = uuid::uuid!("3d9d2c0e-54a5-4d0c-8f0e-6a2b7c1e4b01");
const EARLIER: Uuid = uuid::uuid!("3d9d2c0e-54a5-4d0c-8f0e-6a2b7c1e4b02");
const GROUP: Uuid = uuid::uuid!("3d9d2c0e-54a5-4d0c-8f0e-6a2b7c1e4b03");
const GROUP_A: Uuid = uuid::uuid!("3d9d2c0e-54a5-4d0c-8f0e-6a2b7c1e4b04");
const GROUP_B: Uuid = uuid::uuid!("3d9d2c0e-54a5-4d0c-8f0e-6a2b7c1e4b05");
const CLIENT: Uuid = uuid::uuid!("3d9d2c0e-54a5-4d0c-8f0e-6a2b7c1e4b06");

fn person(uuid: Uuid, name: &str, display_name: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(display_name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )
}

fn set(attr: Attribute, value: Value) -> Vec<Modify> {
    vec![Modify::Purged(attr.clone()), Modify::Present(attr, value)]
}

/// Run `$work`, and return how often it rebuilt the indexes of any server.
macro_rules! rebuilds {
    ($work:expr) => {{
        let before = REINDEX_COUNT.get();
        $work;
        REINDEX_COUNT.get() - before
    }};
}

async fn refresh_from(from: &QueryServer, to: &QueryServer, ct: Duration) {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    repl_initialise(&mut from_txn, &mut to_txn)
        .and_then(|()| to_txn.commit())
        .expect("Failed to refresh");
}

/// `to` pulls the changes of `from`. That must not rebuild the indexes, and they must be right.
async fn pull_without_rebuild(from: &QueryServer, to: &QueryServer, ct: Duration) {
    assert_eq!(rebuilds!(assert!(repl_pull(from, to, ct).await)), 0);
    assert_indexes_match_entries(to).await;
}

async fn find(server: &QueryServer, attr: Attribute, value: PartialValue) -> Vec<Uuid> {
    let mut found: Vec<Uuid> = server
        .read()
        .await
        .unwrap()
        .internal_search(filter!(f_eq(attr, value)))
        .expect("Failed to search")
        .iter()
        .map(|entry| entry.get_uuid())
        .collect();
    found.sort_unstable();
    found
}

async fn find_display_name(server: &QueryServer, display_name: &str) -> Vec<Uuid> {
    find(
        server,
        Attribute::DisplayName,
        PartialValue::new_utf8s(display_name),
    )
    .await
}

#[qs_pair_test]
async fn test_repl_pull_keeps_indexes(server_a: &QueryServer, server_b: &QueryServer) {
    let (a, b) = (server_a, server_b);
    let ct = duration_from_epoch_now();
    // A refresh replaces everything, so it does rebuild.
    assert!(rebuilds!(refresh_from(a, b, ct).await) > 0);
    assert_indexes_match_entries(b).await;

    // Create.
    let ct = ct + Duration::from_secs(1);
    repl_qs_write(a, ct, |txn| {
        txn.internal_create(vec![
            person(PERSON, "first_name", "First Name"),
            repl_group(GROUP, "pulled_group"),
        ])
        .expect("Failed to create");
    })
    .await;
    pull_without_rebuild(a, b, ct).await;
    assert_eq!(find_display_name(b, "First Name").await, vec![PERSON]);
    assert_eq!(
        find(b, Attribute::Name, PartialValue::new_iname("first_name")).await,
        vec![PERSON]
    );

    // Change values. The old ones must not be found any more.
    let ct = ct + Duration::from_secs(1);
    let mut changes = set(Attribute::Name, Value::new_iname("second_name"));
    changes.extend(set(Attribute::DisplayName, Value::new_utf8s("Second Name")));
    repl_modify(a, ct, PERSON, changes).await;
    pull_without_rebuild(a, b, ct).await;
    assert!(find_display_name(b, "First Name").await.is_empty());
    assert_eq!(find_display_name(b, "Second Name").await, vec![PERSON]);
    {
        let mut txn = b.read().await.unwrap();
        assert!(txn.name_to_uuid("first_name").is_err());
        assert_eq!(txn.name_to_uuid("second_name"), Ok(PERSON));
        assert!(txn
            .uuid_to_rdn(PERSON)
            .is_ok_and(|rdn| rdn.starts_with("spn=second_name@")));
    }

    // The consumer calculates `memberof` itself.
    let ct = ct + Duration::from_secs(1);
    let member = vec![Modify::Present(Attribute::Member, Value::ReferN(PERSON))];
    repl_modify(a, ct, GROUP, member).await;
    pull_without_rebuild(a, b, ct).await;
    assert_eq!(
        find(b, Attribute::MemberOf, PartialValue::Refer(GROUP)).await,
        vec![PERSON]
    );

    // Delete and revive.
    let ct = ct + Duration::from_secs(1);
    repl_qs_write(a, ct, |txn| {
        txn.internal_delete_uuid(PERSON).expect("Failed to delete");
    })
    .await;
    pull_without_rebuild(a, b, ct).await;
    assert!(find_display_name(b, "Second Name").await.is_empty());
    assert!(b.read().await.unwrap().name_to_uuid("second_name").is_err());

    let ct = ct + Duration::from_secs(1);
    repl_qs_write(a, ct, |txn| {
        txn.internal_revive_uuid(PERSON).expect("Failed to revive");
    })
    .await;
    pull_without_rebuild(a, b, ct).await;
    assert_eq!(find_display_name(b, "Second Name").await, vec![PERSON]);

    // Both servers create a group with the same name. The plugins change entries for that.
    let ct = ct + Duration::from_secs(1);
    for (server, uuid) in [(a, GROUP_A), (b, GROUP_B)] {
        repl_qs_write(server, ct, |txn| {
            txn.internal_create(vec![repl_group(uuid, "same_name")])
                .expect("Failed to create");
        })
        .await;
    }
    assert_eq!(rebuilds!(repl_settle(&[a, b], ct).await), 0);
    assert_indexes_match_entries(a).await;
    assert_indexes_match_entries(b).await;
}

/// The consumer has an older schema that does not index an attribute. The schema that it gets with
/// the pull does.
#[qs_pair_test]
async fn test_repl_pull_rebuilds_for_new_index(server_a: &QueryServer, server_b: &QueryServer) {
    let (a, b) = (server_a, server_b);
    let ct = duration_from_epoch_now();
    refresh_from(a, b, ct).await;

    repl_qs_write(b, ct, |txn| {
        txn.run_without_index(DOMAIN_LEVEL_1_12, &Attribute::DisplayName)
            .expect("Failed to change the schema");
    })
    .await;

    // This one is in no index.
    let ct = ct + Duration::from_secs(1);
    repl_qs_write(b, ct, |txn| {
        txn.internal_create(vec![person(EARLIER, "earlier", "Same Display Name")])
            .expect("Failed to create");
    })
    .await;

    // The supplier has another level, but the pull does not change ours.
    let ct = ct + Duration::from_secs(1);
    repl_qs_write(a, ct, |txn| {
        txn.internal_create(vec![person(PERSON, "pulled", "Same Display Name")])
            .expect("Failed to create");
    })
    .await;
    assert!(rebuilds!(assert!(repl_pull(a, b, ct).await)) > 0);
    assert_eq!(
        b.read().await.unwrap().get_domain_version(),
        DOMAIN_LEVEL_1_12
    );
    assert_indexes_match_entries(b).await;
    assert_eq!(
        find_display_name(b, "Same Display Name").await,
        vec![PERSON, EARLIER]
    );

    // Now the pull brings the domain entry, and with it the new level, together with an entry that
    // needs the new index.
    repl_qs_write(b, ct, |txn| {
        txn.run_without_index(DOMAIN_LEVEL_1_12, &Attribute::DisplayName)
            .expect("Failed to change the schema");
    })
    .await;
    let ct = ct + Duration::from_secs(1);
    let renamed = set(Attribute::DisplayName, Value::new_utf8s("Renamed Earlier"));
    repl_modify(b, ct, EARLIER, renamed).await;
    let ct = ct + Duration::from_secs(1);
    repl_qs_write(a, ct, |txn| {
        txn.set_domain_display_name("New Domain Display Name")
            .expect("Failed to change the domain");
        txn.internal_modify_uuid(
            PERSON,
            &ModifyList::new_list(set(
                Attribute::DisplayName,
                Value::new_utf8s("Renamed Pulled"),
            )),
        )
        .expect("Failed to modify");
    })
    .await;
    assert!(rebuilds!(assert!(repl_pull(a, b, ct).await)) > 0);
    assert_eq!(
        b.read().await.unwrap().get_domain_version(),
        DOMAIN_TGT_LEVEL
    );
    assert_indexes_match_entries(b).await;
    assert!(find_display_name(b, "Same Display Name").await.is_empty());
    assert_eq!(find_display_name(b, "Renamed Earlier").await, vec![EARLIER]);
    assert_eq!(find_display_name(b, "Renamed Pulled").await, vec![PERSON]);

    // From now on both have the same schema.
    let ct = ct + Duration::from_secs(1);
    let renamed = set(Attribute::DisplayName, Value::new_utf8s("Renamed Again"));
    repl_modify(a, ct, PERSON, renamed).await;
    pull_without_rebuild(a, b, ct).await;
    assert_eq!(find_display_name(b, "Renamed Again").await, vec![PERSON]);
}

/// A group is in two claims of an OAuth2 client, so its index key is there twice. After it is
/// removed from one of them, the client must still be found by the group, or a deleted group stays
/// in the client.
#[qs_pair_test]
async fn test_repl_pull_group_in_two_claims(server_a: &QueryServer, server_b: &QueryServer) {
    let (a, b) = (server_a, server_b);
    let ct = duration_from_epoch_now();
    refresh_from(a, b, ct).await;

    let claim =
        |name: &str| Value::OauthClaimMap(name.to_string(), OauthClaimMapJoin::CommaSeparatedValue);
    let claim_value =
        |name: &str| Value::OauthClaimValue(name.to_string(), GROUP, ["value".to_string()].into());
    let ct = ct + Duration::from_secs(1);
    repl_qs_write(a, ct, |txn| {
        txn.internal_create(vec![
            repl_group(GROUP, "claim_group"),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (
                    Attribute::Class,
                    EntryClass::OAuth2ResourceServer.to_value()
                ),
                (
                    Attribute::Class,
                    EntryClass::OAuth2ResourceServerPublic.to_value()
                ),
                (Attribute::Name, Value::new_iname("claim_client")),
                (Attribute::Uuid, Value::Uuid(CLIENT)),
                (Attribute::DisplayName, Value::new_utf8s("claim_client")),
                (
                    Attribute::OAuth2RsOriginLanding,
                    Value::new_url_s("https://demo.example.com").unwrap()
                ),
                (Attribute::OAuth2RsClaimMap, claim("claim_a")),
                (Attribute::OAuth2RsClaimMap, claim_value("claim_a")),
                (Attribute::OAuth2RsClaimMap, claim("claim_b")),
                (Attribute::OAuth2RsClaimMap, claim_value("claim_b"))
            ),
        ])
        .expect("Failed to create");
    })
    .await;
    pull_without_rebuild(a, b, ct).await;

    let ct = ct + Duration::from_secs(1);
    repl_modify(
        a,
        ct,
        CLIENT,
        vec![Modify::Removed(
            Attribute::OAuth2RsClaimMap,
            PartialValue::OauthClaim("claim_a".to_string(), GROUP),
        )],
    )
    .await;
    assert_indexes_match_entries(a).await;
    pull_without_rebuild(a, b, ct).await;

    let ct = ct + Duration::from_secs(1);
    repl_qs_write(b, ct, |txn| {
        txn.internal_delete_uuid(GROUP).expect("Failed to delete");
    })
    .await;
    assert!(!repl_entry(b, CLIENT)
        .await
        .attribute_pres(Attribute::OAuth2RsClaimMap));
    pull_without_rebuild(b, a, ct).await;
}
