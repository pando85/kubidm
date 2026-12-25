//! Kubidm: the repair of changed built-in access rules at start up, across replicas on mixed
//! versions. See `server::builtin_acp_repair`.

use super::{assert_repl_entry_equal, repl_entry, repl_initialise, repl_modify, repl_settle};
use crate::entry::merge_repair::OLDER_VERSION;
use crate::event::ReviveRecycledEvent;
use crate::prelude::*;
use crate::server::builtin_acp_repair::tests::{
    assert_repaired, is_older_definition, older_definition, repair, LISTED,
};

async fn setup(a: &QueryServer, b: &QueryServer, ct: Duration) {
    let mut a_txn = a.write(ct).await.unwrap();
    let mut b_txn = b.read().await.unwrap();
    repl_initialise(&mut b_txn, &mut a_txn)
        .and_then(|_| a_txn.commit())
        .expect("initialise");
}

/// Two nodes that start with the fix before they have replicated write the same repair. This
/// is not a conflict, and the next start of either writes nothing.
#[qs_pair_test]
async fn test_repl_builtin_acp_repair_on_both(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    setup(a, b, ct).await;
    repl_modify(a, ct, LISTED, older_definition()).await;
    repl_settle(&[a, b], ct).await;
    assert!(is_older_definition(&repl_entry(b, LISTED).await));

    let ct = ct + Duration::from_secs(1);
    repair(a, ct).await;
    repair(b, ct).await;
    repl_settle(&[a, b], ct).await;
    assert_repl_entry_equal(&[a, b], LISTED).await;
    let repaired = repl_entry(a, LISTED).await;
    assert_repaired(&repaired);

    let ct = ct + Duration::from_secs(1);
    for server in [a, b] {
        repair(server, ct).await;
        assert_eq!(
            repl_entry(server, LISTED).await.get_changestate(),
            repaired.get_changestate()
        );
    }
}

/// A node on an older version can bring the older rule back, also on the upgraded nodes. Its
/// own upgrade ends that on every node, and keeps what an administrator changed elsewhere in
/// the rule at the same time.
#[qs_pair_test]
async fn test_repl_builtin_acp_repair_after_older_node(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    setup(a, b, ct).await;
    assert_repaired(&repl_entry(a, LISTED).await);

    // B is older, and rewrites its built-in rules.
    let ct = ct + Duration::from_secs(1);
    repl_modify(b, ct, LISTED, older_definition()).await;
    repl_settle(&[a, b], ct).await;
    assert!(is_older_definition(&repl_entry(a, LISTED).await));

    // B is upgraded, while an administrator restricts the rule on A.
    let ct = ct + Duration::from_secs(1);
    repair(b, ct).await;
    repl_modify(
        a,
        ct,
        LISTED,
        vec![Modify::Present(
            Attribute::AcpReauthMaxAge,
            Value::Uint32(300),
        )],
    )
    .await;
    repl_settle(&[a, b], ct).await;
    assert_repl_entry_equal(&[a, b], LISTED).await;
    let repaired = repl_entry(a, LISTED).await;
    assert_repaired(&repaired);
    assert_eq!(
        repaired.get_ava_single_uint32(Attribute::AcpReauthMaxAge),
        Some(300)
    );
}

/// The repair and an older write at the same time do not mix, also in the parts of the rule
/// that already were right where the repair was made.
#[qs_pair_test]
async fn test_repl_builtin_acp_repair_does_not_mix(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    setup(a, b, ct).await;
    // Only one attribute differs on A.
    let search_attr = Modify::Present(
        Attribute::AcpSearchAttr,
        Value::new_iutf8n(Attribute::LegalName.as_str()),
    );
    repl_modify(a, ct, LISTED, vec![search_attr]).await;
    repl_settle(&[a, b], ct).await;

    // B writes the older rule just before A repairs its own copy.
    repl_modify(b, ct + Duration::from_secs(1), LISTED, older_definition()).await;
    let ct = ct + Duration::from_secs(2);
    repair(a, ct).await;
    repl_settle(&[a, b], ct).await;
    assert_repl_entry_equal(&[a, b], LISTED).await;
    assert_repaired(&repl_entry(a, LISTED).await);
}

/// The classes of the rule change on one node and its attributes on another one, so the merged
/// rule is invalid. Returns the time to go on from.
async fn change_class_and_attribute(a: &QueryServer, b: &QueryServer) -> Duration {
    let ct = duration_from_epoch_now();
    setup(a, b, ct).await;
    repl_modify(a, ct, LISTED, older_definition()).await;
    repl_settle(&[a, b], ct).await;

    // A removes the create class, and B then changes an attribute of it.
    repair(a, ct + Duration::from_secs(1)).await;
    let ct = ct + Duration::from_secs(2);
    let create_attr = Modify::Present(
        Attribute::AcpCreateAttr,
        Value::new_iutf8n(Attribute::DisplayName.as_str()),
    );
    repl_modify(b, ct, LISTED, vec![create_attr]).await;
    ct
}

/// The rule stays live, and keeps only what its classes allow.
#[qs_pair_test]
async fn test_repl_builtin_acp_repair_and_change(a: &QueryServer, b: &QueryServer) {
    let ct = change_class_and_attribute(a, b).await;
    repl_settle(&[a, b], ct).await;
    assert_repl_entry_equal(&[a, b], LISTED).await;
    let rule = repl_entry(a, LISTED).await;
    assert!(rule.mask_recycled().is_some());
    assert!(!rule.attribute_pres(Attribute::AcpCreateAttr));
    assert_repaired(&rule);
}

/// An older version recycles the rule instead. The next start makes it valid but leaves it there,
/// and an administrator can then revive it.
#[qs_pair_test]
async fn test_repl_builtin_acp_repair_of_a_recycled_rule(a: &QueryServer, b: &QueryServer) {
    let ct = change_class_and_attribute(a, b).await;
    OLDER_VERSION.set(true);
    repl_settle(&[a, b], ct).await;
    OLDER_VERSION.set(false);
    for server in [a, b] {
        assert!(repl_entry(server, LISTED).await.mask_recycled().is_none());
    }

    let revive = |txn: &mut QueryServerWriteTransaction<'_>| {
        let admin = txn.internal_search_uuid(UUID_ADMIN).expect("admin");
        txn.revive_recycled(&ReviveRecycledEvent::new_impersonate_entry(
            admin,
            filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(LISTED))),
        ))
    };

    // It can be revived as it is, without the attribute that its classes don't allow. This is not
    // committed.
    let ct = ct + Duration::from_secs(1);
    let mut txn = a.write(ct).await.unwrap();
    assert_eq!(revive(&mut txn), Ok(()));
    let revived = txn.internal_search_uuid(LISTED).unwrap();
    assert!(!revived.attribute_pres(Attribute::AcpCreateAttr));
    drop(txn);

    // The repair does not revive it, but then an administrator can.
    repair(a, ct).await;
    assert!(repl_entry(a, LISTED).await.mask_recycled().is_none());
    let mut txn = a.write(ct).await.unwrap();
    assert_eq!(revive(&mut txn), Ok(()));
    txn.commit().expect("commit");

    // B starts before it has received that. Its write does not undo the revive.
    let ct = ct + Duration::from_secs(1);
    let stale = repl_entry(b, LISTED).await;
    repair(b, ct).await;
    let corrected = repl_entry(b, LISTED).await;
    assert!(corrected.mask_recycled().is_none());
    assert_ne!(corrected.get_changestate(), stale.get_changestate());

    repl_settle(&[a, b], ct).await;
    for server in [a, b] {
        let revived = repl_entry(server, LISTED).await;
        assert!(revived.mask_recycled().is_some());
        assert_repaired(&revived);
        let txn = server.write(ct).await.unwrap();
        assert!(txn
            .get_accesscontrols()
            .get_search()
            .iter()
            .any(|acp| acp.acp.uuid() == LISTED));
    }
}
