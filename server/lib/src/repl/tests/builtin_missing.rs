//! Kubidm: migrations of replicas in which built-in entries were deleted. See
//! `server::builtin_missing`.

use super::{assert_repl_entry_equal, repl_initialise, repl_settle};
use crate::prelude::*;
use crate::server::builtin_missing::tests::{
    assert_still_deleted, delete, remigrate, stored, Deleted, DELETED,
};

/// Two nodes that have the same tombstones and both run the migrations agree afterwards, and
/// neither has written to a tombstone.
#[qs_pair_test]
async fn test_repl_remigrate_with_tombstoned_builtins(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut a_txn = a.write(ct).await.unwrap();
    let mut b_txn = b.read().await.unwrap();
    repl_initialise(&mut b_txn, &mut a_txn)
        .and_then(|_| a_txn.commit())
        .expect("initialise");
    drop(b_txn);

    let ct = delete(a, ct, &DELETED, Deleted::Tombstone).await;
    repl_settle(&[a, b], ct).await;
    let before = stored(a, &DELETED).await;
    assert_still_deleted(b, &before, Deleted::Tombstone).await;

    let ct = ct + Duration::from_secs(1);
    remigrate(a, ct).await;
    remigrate(b, ct).await;
    repl_settle(&[a, b], ct + Duration::from_secs(1)).await;

    for server in [a, b] {
        assert_still_deleted(server, &before, Deleted::Tombstone).await;
    }
    for uuid in DELETED.into_iter().chain([
        // They refer to a deleted entry in what this version ships.
        UUID_IDM_HIGH_PRIVILEGE,
        UUID_IDM_PEOPLE_SELF_DISPLAY_NAME_WRITE,
        UUID_IDM_ACP_SELF_DISPLAY_NAME_WRITE,
    ]) {
        assert_repl_entry_equal(&[a, b], uuid).await;
    }
}
