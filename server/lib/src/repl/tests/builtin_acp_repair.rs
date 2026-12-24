//! Kubidm: the repair of changed built-in access rules at start up, across replicas on mixed
//! versions. See `server::builtin_acp_repair`.

use super::{assert_repl_entry_equal, repl_entry, repl_initialise, repl_modify, repl_settle};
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
