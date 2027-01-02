use crate::{
    be::BackendTransaction,
    credential::{
        tests::{auth_result, webauthn_credential},
        Credential,
    },
    prelude::*,
    repl::{
        entry::State,
        proto::{ConsumerState, ReplIncrementalContext, ReplRuvRange},
        ruv::{RangeDiffStatus, ReplicationUpdateVector, ReplicationUpdateVectorTransaction},
    },
    server::keys::KeyProvidersTransaction,
    value::{AuthType, KeyStatus, OAuth2Session, Session, SessionState},
};
use crypto_glue::{traits::DecodePem, x509::Certificate};
use kubidm_lib_crypto::CryptoPolicy;
use std::collections::BTreeMap;
use time::OffsetDateTime;
use webauthn_rs_core::proto::Credential as WebauthnCredential;

mod api_tokens;
mod approval_gate;
mod builtin_acp_repair;
mod builtin_missing;
mod credential_sessions;
mod dyngroup_blocked;
mod extension_level_8;
mod index_content;
mod jit_access;
mod long_stop;
mod migration_change_ids;
mod purge_two_deletions;
mod receiver_conflict;
mod restore_protections;
mod schema_conflict;
mod scim_target_result;
mod stale_memberof;
mod tombstone_uuid_reuse;
mod trimmed_change_ids;

fn repl_initialise(
    from: &mut QueryServerReadTransaction<'_>,
    to: &mut QueryServerWriteTransaction<'_>,
) -> Result<(), OperationError> {
    // First, build the refresh context.
    let refresh_context = from.supplier_provide_refresh()?;

    // Apply it to the server
    to.consumer_apply_refresh(refresh_context)?;

    // Need same d_uuid
    assert_eq!(from.get_domain_uuid(), to.get_domain_uuid());

    // Ruvs are the same now
    let a_ruv_range = from
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = to
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert_eq!(a_ruv_range, b_ruv_range);

    Ok(())
}

fn repl_incremental(
    from: &mut QueryServerReadTransaction<'_>,
    to: &mut QueryServerWriteTransaction<'_>,
) {
    let a_ruv_range = to
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range from");
    let b_ruv_range = from
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range to");

    // These are equal if there is nothing to replicate.
    trace!(?a_ruv_range);
    trace!(?b_ruv_range);

    // Now setup the consumer state for the next incremental replication.
    let a_ruv_range = to.consumer_get_state().expect("Unable to access RUV range");

    // Incremental.
    // Should now be on the other partner.

    // Get the changes.
    let changes = from
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    trace!(?changes, "supplying changes");

    // Check the changes = should be empty.
    to.consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    // RUV should be consistent again.
    let a_ruv_range = to
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = from
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);

    // May need to be "is subset" for future when we are testing
    // some more complex scenarios.
    let valid = match ReplicationUpdateVector::range_diff(&a_ruv_range, &b_ruv_range) {
        RangeDiffStatus::Ok(require) => require.is_empty(),
        _ => false,
    };
    assert!(valid);
}

#[qs_pair_test]
async fn test_repl_refresh_basic(server_a: &QueryServer, server_b: &QueryServer) {
    // Rebuild / refresh the content of server a with the content from b.

    // To ensure we have a spectrum of content, we do some setup here such as creating
    // tombstones.

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());

    // Verify the content of server_a and server_b are identical.
    let mut server_a_txn = server_a.read().await.unwrap();

    let domain_entry_a = server_a_txn
        .internal_search_uuid(UUID_DOMAIN_INFO)
        .expect("Failed to access domain info");

    let domain_entry_b = server_b_txn
        .internal_search_uuid(UUID_DOMAIN_INFO)
        .expect("Failed to access domain info");

    // Same d_vers / domain info.
    assert_eq!(domain_entry_a, domain_entry_b);

    trace!(
        "domain_changestate a {:#?}",
        domain_entry_a.get_changestate()
    );
    trace!(
        "domain_changestate b {:#?}",
        domain_entry_b.get_changestate()
    );

    // Compare that their change states are identical too.
    assert_eq!(
        domain_entry_a.get_changestate(),
        domain_entry_b.get_changestate()
    );

    // There is some metadata here we should also consider testing such as key
    // reloads? These are done at the IDM level, but this is QS level, so do we need to change
    // these tests? Or should they be separate repl tests later?
    assert_eq!(*server_a_txn.d_info, *server_b_txn.d_info);

    // Now assert everything else in the db matches.

    let entries_a = server_a_txn
        .internal_search(filter_all!(f_pres(Attribute::Class)))
        .map(|ents| {
            ents.into_iter()
                .map(|e| (e.get_uuid(), e))
                .collect::<BTreeMap<_, _>>()
        })
        .expect("Failed to access all entries");

    let entries_b = server_a_txn
        .internal_search(filter_all!(f_pres(Attribute::Class)))
        .map(|ents| {
            ents.into_iter()
                .map(|e| (e.get_uuid(), e))
                .collect::<BTreeMap<_, _>>()
        })
        .expect("Failed to access all entries");

    // Basically do a select * then put into btreemaps and compare them all.

    // Need to have the same length!
    assert_eq!(entries_a.len(), entries_b.len());

    // We don't use the uuid-keys here since these are compared internally, they are
    // just to sort the two sets.
    std::iter::zip(entries_a.values(), entries_b.values()).for_each(|(ent_a, ent_b)| {
        assert_eq!(ent_a, ent_b);
        assert_eq!(ent_a.get_changestate(), ent_b.get_changestate());
    });

    // Done! The entry content are identical as are their replication metadata. We are good
    // to go!

    // Both servers will be post-test validated.
}

// Test that adding an entry to one side replicates correctly.
// Kubidm: a fresh server has created its own domain and has only its own changes in its
// RUV. A refreshed server holds a domain created elsewhere, a server that applied an
// incremental has its supplier's changes in its RUV. Startup readiness relies on this.
#[qs_pair_test]
async fn test_repl_has_synced_after_refresh_and_incremental(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    assert_eq!(server_a.replication_has_synced().await, Ok(false));
    assert_eq!(server_b.replication_has_synced().await, Ok(false));

    // Refresh a from b.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    assert_eq!(server_a.replication_has_synced().await, Ok(true));
    // b created the domain and has not pulled anything: its database can not tell it from
    // a fresh replica. That is why a node without automatic_refresh is never treated as
    // fresh.
    assert_eq!(server_b.replication_has_synced().await, Ok(false));
    assert_eq!(server_b.replication_created_domain().await, Ok(false));

    // A change made on a reaches b with an incremental.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(Uuid::new_v4())),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let mut server_a_txn = server_a.read().await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    assert_eq!(server_b.replication_has_synced().await, Ok(true));
    assert_eq!(server_a.replication_created_domain().await, Ok(false));
    assert_eq!(server_b.replication_created_domain().await, Ok(true));
}

// Kubidm: a refreshed server whose supplier has been gone longer than the changelog loses
// the supplier from its RUV, but still knows it has synced: it must stay ready on restart.
#[qs_pair_test]
async fn test_repl_has_synced_survives_ruv_trim(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_b_txn = server_b.read().await.unwrap();
    let ReplRuvRange::V1 {
        ranges: b_ranges, ..
    } = server_b_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");
    let b_servers: Vec<Uuid> = b_ranges.keys().copied().collect();
    assert!(!b_servers.is_empty());

    // Refresh a from b.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // b is gone for longer than the changelog: trimming removes it from a's RUV.
    let ct = ct + Duration::from_secs(CHANGELOG_MAX_AGE * 4);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_tombstones().is_ok());
    server_a_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.read().await.unwrap();
    let ReplRuvRange::V1 {
        ranges: a_ranges, ..
    } = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");
    drop(server_a_txn);
    assert!(b_servers.iter().all(|b| !a_ranges.contains_key(b)));

    assert_eq!(server_a.replication_has_synced().await, Ok(true));
}

// Kubidm: the maintenance handoff fence against real replication data. A fence captured on
// the drained node A, while it holds the single writer permit, is not satisfied by B until B
// pulled A's final history incrementally, and is satisfied once it did. The fence holds
// writes on A but not the supplier reads B pulls from.
#[qs_pair_test]
async fn test_repl_maintenance_fence_satisfied_by_incremental(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    use crate::maintenance::FenceSatisfaction;

    // Before any refresh the nodes are in different domains: B can never satisfy A's fence.
    let mut server_a_txn = server_a.read().await.unwrap();
    let a_fence = server_a_txn
        .maintenance_replication_fence()
        .expect("Unable to capture the fence of A");
    drop(server_a_txn);
    let mut server_b_txn = server_b.read().await.unwrap();
    let b_fence = server_b_txn
        .maintenance_replication_fence()
        .expect("Unable to capture the fence of B");
    drop(server_b_txn);
    assert_eq!(
        a_fence.satisfaction(&b_fence),
        FenceSatisfaction::DomainMismatch
    );

    // Refresh B from A: B now holds all of A's history.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    assert!(repl_initialise(&mut server_a_txn, &mut server_b_txn)
        .and_then(|_| server_b_txn.commit())
        .is_ok());
    drop(server_a_txn);

    // A takes a write that B has not seen.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        )])
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Drain A as the maintenance control plane does: hold its single writer permit, then
    // capture the fence. A cannot take another write while the fence is held.
    let a_write_fence = server_a
        .write(duration_from_epoch_now())
        .await
        .unwrap()
        .into_maintenance_write_fence();
    assert!(server_a.write(duration_from_epoch_now()).await.is_err());
    let mut server_a_txn = server_a.read().await.unwrap();
    let a_fence = server_a_txn
        .maintenance_replication_fence()
        .expect("Unable to capture the fence of A");
    assert_eq!(a_fence.satisfaction(&a_fence), FenceSatisfaction::Satisfied);

    // B is in A's domain but has not seen A's last write.
    let mut server_b_txn = server_b.read().await.unwrap();
    let b_fence = server_b_txn
        .maintenance_replication_fence()
        .expect("Unable to capture the fence of B");
    drop(server_b_txn);
    assert_eq!(a_fence.domain_uuid, b_fence.domain_uuid);
    assert_eq!(
        a_fence.satisfaction(&b_fence),
        FenceSatisfaction::Unsatisfied
    );

    // B pulls A's fenced history incrementally: A's supplier read works under the fence.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    let mut server_b_txn = server_b.read().await.unwrap();
    assert!(server_b_txn.internal_search_uuid(t_uuid).is_ok());
    let b_fence = server_b_txn
        .maintenance_replication_fence()
        .expect("Unable to capture the fence of B");
    drop(server_b_txn);
    assert_eq!(a_fence.satisfaction(&b_fence), FenceSatisfaction::Satisfied);

    // B moving ahead of the fence (its own write) keeps it satisfied.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            (Attribute::Uuid, Value::Uuid(Uuid::new_v4()))
        )])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");
    let mut server_b_txn = server_b.read().await.unwrap();
    let b_fence = server_b_txn
        .maintenance_replication_fence()
        .expect("Unable to capture the fence of B");
    drop(server_b_txn);
    assert_eq!(a_fence.satisfaction(&b_fence), FenceSatisfaction::Satisfied);

    // Releasing the fence lets A write again.
    drop(a_write_fence);
    assert!(server_a.write(duration_from_epoch_now()).await.is_ok());
}

#[qs_pair_test]
async fn test_repl_increment_basic_entry_add(server_a: &QueryServer, server_b: &QueryServer) {
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());

    //  - incremental - no changes should be present
    let mut server_a_txn = server_a.read().await.unwrap();
    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");
    // End the read.
    drop(server_a_txn);

    // Get the changes.
    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    // Check the changes = should be empty.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    server_a_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    // Do a ruv check - should still be the same.
    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert_eq!(a_ruv_range, b_ruv_range);

    server_a_txn.commit().expect("Failed to commit");

    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    // Assert the entry is not on A.
    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert!(a_ruv_range != b_ruv_range);

    // Now setup the consumer state for the next incremental replication.
    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");
    // End the read.
    drop(server_a_txn);

    // Incremental.
    // Should now be on the other partner.

    // Get the changes.
    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    // Check the changes = should be empty.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    server_a_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    // RUV should be consistent again.
    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert_eq!(a_ruv_range, b_ruv_range);

    // Assert the entry is now present, and the same on both sides
    let e1 = server_a_txn
        .internal_search_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Test that adding an entry to one side, then recycling it replicates correctly.
#[qs_pair_test]
async fn test_repl_increment_basic_entry_recycle(server_a: &QueryServer, server_b: &QueryServer) {
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    // Now recycle it.
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A.

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Test that adding an entry to one side, then recycling it, and tombstoning it
// replicates correctly.
#[qs_pair_test]
async fn test_repl_increment_basic_entry_tombstone(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    // Now recycle it.
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now move past the recyclebin time.
    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    // Clean out the recycle bin.
    assert!(server_b_txn.purge_recycled().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A.

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Test that adding an entry -> tombstone then the tombstone is trimmed raises
// a replication error.
#[qs_pair_test]
async fn test_repl_increment_consumer_lagging_tombstone(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    // Now recycle it.
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now move past the recyclebin time.
    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    // Clean out the recycle bin.
    assert!(server_b_txn.purge_recycled().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now move past the tombstone trim time.
    let ct = ct + Duration::from_secs(CHANGELOG_MAX_AGE + 1);

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    // Clean out the recycle bin.
    assert!(server_b_txn.purge_tombstones().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A *or* B.

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );
    assert_eq!(
        server_b_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    // The ruvs must be different
    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert!(a_ruv_range != b_ruv_range);

    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    assert!(matches!(changes, ReplIncrementalContext::RefreshRequired));

    let result = server_a_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    assert!(matches!(result, ConsumerState::RefreshRequired));

    drop(server_a_txn);
    drop(server_b_txn);
}

// Write state cases.

// Create Entry an B -> A
// Write to A
// A -> B becomes consistent.

#[qs_pair_test]
async fn test_repl_increment_basic_bidirectional_write(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    //               from               to
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    // Now perform a write on A
    assert!(server_a_txn
        .internal_modify_uuid(t_uuid, &ModifyList::new_purge(Attribute::Description))
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Incremental repl in the reverse direction.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    //               from               to
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // They are consistent again.
    assert_eq!(e1, e2);
    assert!(e1.get_ava_set(Attribute::Description).is_none());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Create Entry on A
// Delete an attr of the entry on A
// Should send the empty attr + changestate state to B

#[qs_pair_test]
async fn test_repl_increment_basic_deleted_attr(server_a: &QueryServer, server_b: &QueryServer) {
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Delete an attribute so that the changestate doesn't reflect it's
    // presence
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    assert!(server_a_txn
        .internal_modify_uuid(t_uuid, &ModifyList::new_purge(Attribute::Description))
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Incremental repl in the reverse direction.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    //               from               to
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // They are consistent again.
    assert!(e1.get_ava_set(Attribute::Description).is_none());
    assert_eq!(e1, e2);

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();
    assert_eq!(e1_cs, e2_cs);
    assert!(e1_cs.get_attr_cid(&Attribute::Description).is_some());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Create Entry on A -> B
// Write to both
// B -> A and A -> B become consistent.

#[qs_pair_test]
async fn test_repl_increment_simultaneous_bidirectional_write(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    //               from               to
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    // Now perform a write on A
    assert!(server_a_txn
        .internal_modify_uuid(
            t_uuid,
            &ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("repl_test"))
        )
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Also write to B.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    assert!(server_b_txn
        .internal_modify_uuid(
            t_uuid,
            &ModifyList::new_purge_and_set(Attribute::DisplayName, Value::new_utf8s("repl_test"))
        )
        .is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // Incremental repl in the both directions.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    //               from               to
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    //               from               to
    repl_incremental(&mut server_b_txn, &mut server_a_txn);
    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Validate they are the same again.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // They are consistent again.
    assert_eq!(e1, e2);
    assert_eq!(
        e1.get_ava_single_utf8(Attribute::Description),
        Some("repl_test")
    );
    assert_eq!(
        e1.get_ava_single_utf8(Attribute::DisplayName),
        Some("repl_test")
    );
}

// Create entry on A -> B
// Recycle
// Recycle propagates from A -> B
// TS on B
// B -> A TS

#[qs_pair_test]
async fn test_repl_increment_basic_bidirectional_lifecycle(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    //               from               to
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Delete on A
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.internal_delete_uuid(t_uuid).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Repl A -> B
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // They are consistent again.
    assert_eq!(e1, e2);
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Recycled.into()));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // At an earlier time make a change on A.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.internal_revive_uuid(t_uuid).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Now move past the recyclebin time.
    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);

    // Now TS on B.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.purge_recycled().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Repl A -> B - B will silently reject the update due to the TS state on B.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // They are NOT consistent.
    assert!(e1 != e2);
    // E1 from A is NOT a tombstone ... yet.
    assert!(!e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    // E2 from B is a tombstone!
    assert!(e2.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Repl B -> A - will have a TS at the end.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // Ts on both.
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Create entry on A -> B
// Recycle on Both A/B
// Recycle propagates from A -> B, B -> A, keep latest.
// We already know the recycle -> ts state is good from other tests.

#[qs_pair_test]
async fn test_repl_increment_basic_bidirectional_recycle(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Assert the entry is not on A.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    //               from               to
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // On both servers, at separate timestamps, run the recycle.
    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.internal_delete_uuid(t_uuid).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    let ct = ct + Duration::from_secs(2);
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Send server a -> b - ignored.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // They are equal, but their CL states are not. e2 should have been
    // retained due to being the latest!
    assert_eq!(e1, e2);
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Recycled.into()));

    // Remember entry comparison doesn't compare last_mod_cid.
    assert!(e1.get_last_changed() < e2.get_last_changed());

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();

    let valid = match (e1_cs.current(), e2_cs.current()) {
        (
            State::Live {
                at: _,
                changes: changes_left,
            },
            State::Live {
                at: _,
                changes: changes_right,
            },
        ) => match (
            changes_left.get(&Attribute::Class),
            changes_right.get(&Attribute::Class),
        ) {
            (Some(cid_left), Some(cid_right)) => cid_left < cid_right,
            _ => false,
        },
        _ => false,
    };
    assert!(valid);

    // Now go the other way. They'll be equal again.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();
    assert_eq!(e1_cs, e2_cs);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Create + recycle entry on B -> A
// TS on Both,
// TS resolves to lowest AT.

#[qs_pair_test]
async fn test_repl_increment_basic_bidirectional_tombstone(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    // And then recycle it.
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now setup repl
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now on both servers, perform a recycle -> ts at different times.
    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_recycled().is_ok());
    server_a_txn.commit().expect("Failed to commit");

    let ct = ct + Duration::from_secs(1);
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.purge_recycled().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now do B -> A - no change on A as it's TS was earlier.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    assert!(e2.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    trace!("{:?}", e1.get_last_changed());
    trace!("{:?}", e2.get_last_changed());
    assert!(e1.get_last_changed() < e2.get_last_changed());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // A -> B - B should now have the A TS time.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    assert!(e2.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    assert_eq!(e1.get_last_changed(), e2.get_last_changed());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// conflict cases.

// both add entry with same uuid - only one can win!
#[qs_pair_test]
async fn test_repl_increment_creation_uuid_conflict(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now create the same entry on both servers.
    let t_uuid = Uuid::new_v4();
    let e_init = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname("testperson1")),
        (Attribute::Uuid, Value::Uuid(t_uuid)),
        (Attribute::Description, Value::new_utf8s("testperson1")),
        (Attribute::DisplayName, Value::new_utf8s("testperson1"))
    );

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.internal_create(vec![e_init.clone(),]).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Get a new time.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.internal_create(vec![e_init.clone(),]).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Replicate A to B. B should ignore.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    let e1_acc = server_a_txn
        .internal_search_all_uuid(UUID_IDM_ALL_ACCOUNTS)
        .expect("Unable to access new entry.");
    let e2_acc = server_b_txn
        .internal_search_all_uuid(UUID_IDM_ALL_ACCOUNTS)
        .expect("Unable to access entry.");

    trace!("TESTMARKER 0");
    trace!(?e1);
    trace!(?e2);
    trace!(?e1_acc);
    trace!(?e2_acc);

    trace!("{:?}", e1.get_last_changed());
    trace!("{:?}", e2.get_last_changed());
    // e2 from b will be smaller as it's the older entry.
    assert!(e1.get_last_changed() > e2.get_last_changed());

    // Check that no conflict entries exist yet.
    let cnf_a = server_a_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.");
    assert!(cnf_a.is_empty());
    let cnf_b = server_b_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.");
    assert!(cnf_b.is_empty());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Replicate B to A. A should replace with B, and create the
    // conflict entry as it's the origin of the conflict.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    let e1_acc = server_a_txn
        .internal_search_all_uuid(UUID_IDM_ALL_ACCOUNTS)
        .expect("Unable to access new entry.");
    let e2_acc = server_b_txn
        .internal_search_all_uuid(UUID_IDM_ALL_ACCOUNTS)
        .expect("Unable to access entry.");

    trace!("TESTMARKER 1");
    trace!(?e1);
    trace!(?e2);
    trace!(?e1_acc);
    trace!(?e2_acc);

    assert_eq!(e1.get_last_changed(), e2.get_last_changed());

    let cnf_a = server_a_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.")
        // Should be a vec.
        .pop()
        .expect("No conflict entries present");
    assert_eq!(
        cnf_a.get_ava_single_iname(Attribute::Name),
        Some("testperson1")
    );

    let cnf_b = server_b_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.");
    assert!(cnf_b.is_empty());

    trace!("TESTMARKER 2");
    trace!(?cnf_a);
    trace!(?cnf_b);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // At this point server a now has the conflict entry, and we have to confirm
    // it can be sent to b.

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    // Now the repl should have caused the conflict to be on both sides.
    let cnf_a = server_a_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.")
        // Should be a vec.
        .pop()
        .expect("No conflict entries present");

    let cnf_b = server_b_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.")
        // Should be a vec.
        .pop()
        .expect("No conflict entries present");

    trace!("TESTMARKER 3");
    trace!(?cnf_a);
    trace!(?cnf_b);

    assert_eq!(cnf_a.get_last_changed(), cnf_b.get_last_changed());

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    let e1_acc = server_a_txn
        .internal_search_all_uuid(UUID_IDM_ALL_ACCOUNTS)
        .expect("Unable to access new entry.");
    let e2_acc = server_b_txn
        .internal_search_all_uuid(UUID_IDM_ALL_ACCOUNTS)
        .expect("Unable to access entry.");

    trace!("TESTMARKER 4");
    trace!(?e1);
    trace!(?e2);
    trace!(?e1_acc);
    trace!(?e2_acc);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// both add entry with same uuid, but one becomes ts - ts always wins.
#[qs_pair_test]
async fn test_repl_increment_create_tombstone_uuid_conflict(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now create the same entry on both servers.
    let t_uuid = Uuid::new_v4();
    let e_init = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname("testperson1")),
        (Attribute::Uuid, Value::Uuid(t_uuid)),
        (Attribute::Description, Value::new_utf8s("testperson1")),
        (Attribute::DisplayName, Value::new_utf8s("testperson1"))
    );

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.internal_create(vec![e_init.clone(),]).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Since A was added second, this should normal be the entry that loses in the
    // conflict resolve case, but here because it's tombstoned, we actually see it
    // persist

    // Get a new time.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.internal_create(vec![e_init.clone(),]).is_ok());
    // Immediately send it to the shadow realm
    assert!(server_a_txn.internal_delete_uuid(t_uuid).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Tombstone the entry.
    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_recycled().is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Do B -> A - no change on A. Normally this would create the conflict
    // on A since it's the origin, but here since it's a TS it now takes
    // precedence.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    assert!(e1 != e2);
    // E1 from A is a ts
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    // E2 from B is not a TS
    assert!(!e2.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now A -> B - this should cause B to become a TS even though it's AT is
    // earlier.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    assert_eq!(e1, e2);
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// both add entry with same uuid, both become ts - merge, take lowest AT.
#[qs_pair_test]
async fn test_repl_increment_create_tombstone_conflict(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now create the same entry on both servers.
    let t_uuid = Uuid::new_v4();
    let e_init = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname("testperson1")),
        (Attribute::Uuid, Value::Uuid(t_uuid)),
        (Attribute::Description, Value::new_utf8s("testperson1")),
        (Attribute::DisplayName, Value::new_utf8s("testperson1"))
    );

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.internal_create(vec![e_init.clone(),]).is_ok());
    // Immediately send it to the shadow realm
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Get a new time.
    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.internal_create(vec![e_init.clone(),]).is_ok());
    // Immediately send it to the shadow realm
    assert!(server_a_txn.internal_delete_uuid(t_uuid).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Tombstone on both sides.
    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.purge_recycled().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_recycled().is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Since B was tombstoned first, it is the tombstone that should persist.

    // This means A -> B - no change on B, it's the persisting tombstone.
    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert!(e1.get_last_changed() > e2.get_last_changed());
    // Yet, they are both TS. Curious.
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));
    assert!(e2.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // B -> A - A should now have the lower AT reflected.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);
    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Tombstone.into()));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Test schema conflict state - add attr A on one side, and then remove the supporting
// class on the other. On repl both sides move to conflict.
#[qs_pair_test]
async fn test_repl_increment_schema_conflict(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Setup the entry we plan to break.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now at this point we need to write to both sides. The order *does* matter
    // here because we need the displayname write to happen *after* the purge
    // on the B node.

    // This is a really rare/wild change to swap an object out to a group but it
    // works well for our test here.
    let ct = ct + Duration::from_secs(1);
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let modlist = ModifyList::new_list(vec![
        Modify::Removed(Attribute::Class, EntryClass::Person.into()),
        Modify::Removed(Attribute::Class, EntryClass::Account.into()),
        Modify::Present(Attribute::Class, EntryClass::Group.into()),
        Modify::Purged(Attribute::NameHistory),
        Modify::Purged(Attribute::DisplayName),
    ]);
    assert!(server_b_txn.internal_modify_uuid(t_uuid, &modlist).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // On A we'll change the displayname which is predicated on being a person still
    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn
        .internal_modify_uuid(
            t_uuid,
            &ModifyList::new_purge_and_set(
                Attribute::DisplayName,
                Value::Utf8("Updated displayname".to_string())
            )
        )
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Now we have to replicate again. It shouldn't matter *which* direction we go first
    // because *both* should end in the conflict state.
    //
    // B -> A
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");

    trace!(?e1);

    assert!(e1.attribute_equality(Attribute::Class, &EntryClass::Conflict.into()));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // A -> B
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert!(e2.attribute_equality(Attribute::Class, &EntryClass::Conflict.into()));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Test RUV content when a server's changes have been trimmed out and are not present
// in a refresh. This is not about tombstones, this is about attribute state.
#[qs_pair_test]
async fn test_repl_increment_consumer_lagging_attributes(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // Now setup bidirectional replication. We only need to trigger B -> A
    // here because that's all that has changes.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Okay, now we do a change on B and then we'll push time ahead of changelog
    // ruv trim. This should mean that the indexes to find those changes are lost.
    let ct = ct + Duration::from_secs(1);
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn
        .internal_modify_uuid(
            t_uuid,
            &ModifyList::new_purge_and_set(
                Attribute::DisplayName,
                Value::Utf8("Updated displayname".to_string())
            )
        )
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now we advance the time.
    let ct = ct + Duration::from_secs(CHANGELOG_MAX_AGE + 1);

    // And setup the ruv trim. This is triggered by purge/reap tombstones.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.purge_tombstones().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Okay, ready to go. When we do A -> B or B -> A we should get appropriate
    // errors regarding the delay state.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    assert!(matches!(changes, ReplIncrementalContext::RefreshRequired));

    let result = server_a_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    assert!(matches!(result, ConsumerState::RefreshRequired));

    drop(server_a_txn);
    drop(server_b_txn);

    // Reverse it!
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    let b_ruv_range = server_b_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    let changes = server_a_txn
        .supplier_provide_changes(b_ruv_range)
        .expect("Unable to generate supplier changes");

    assert!(matches!(changes, ReplIncrementalContext::UnwillingToSupply));

    let result = server_b_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    assert!(matches!(result, ConsumerState::Ok));

    drop(server_a_txn);
    drop(server_b_txn);
}

// Test two synchronised nodes where no changes occurred in a TS/RUV window.
#[qs_pair_test]
async fn test_repl_increment_consumer_ruv_trim_past_valid(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry. We need at least one change on B, else it won't have anything
    // to ship in it's RUV to A.
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // Now setup bidirectional replication. We only need to trigger B -> A
    // here because that's all that has changes.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Everything is consistent!

    // Compare RUV's

    // Push time ahead past a changelog max age.
    let ct = ct + Duration::from_secs(CHANGELOG_MAX_AGE * 4);

    // And setup the ruv trim. This is triggered by purge/reap tombstones.
    // Apply this to both nodes so that they shift their RUV states.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_tombstones().is_ok());
    server_a_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.purge_tombstones().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // At this point, purge_tombstones now writes an anchor cid to the RUV, which means
    // both servers will detect the deception and error.

    // Now check incremental in both directions. Should show *no* changes
    // needed (rather than an error/lagging).
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    trace!(?a_ruv_range);

    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    trace!(?changes);

    assert!(matches!(changes, ReplIncrementalContext::UnwillingToSupply));

    let result = server_a_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    assert!(matches!(result, ConsumerState::Ok));

    drop(server_a_txn);
    drop(server_b_txn);

    // Reverse it!
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    let b_ruv_range = server_b_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    trace!(?b_ruv_range);

    let changes = server_a_txn
        .supplier_provide_changes(b_ruv_range)
        .expect("Unable to generate supplier changes");

    trace!(?changes);

    assert!(matches!(changes, ReplIncrementalContext::UnwillingToSupply));

    let result = server_b_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    assert!(matches!(result, ConsumerState::Ok));

    drop(server_a_txn);
    drop(server_b_txn);
}

// Test two synchronised nodes where changes are not occurring - this situation would previously
// cause issues because when a change did occur, the ruv would "jump" ahead and cause desyncs.w
#[qs_pair_test]
async fn test_repl_increment_consumer_ruv_trim_idle_servers(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let changelog_quarter_life = Duration::from_secs(CHANGELOG_MAX_AGE / 4);
    let one_second = Duration::from_secs(1);

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Add an entry. We need at least one change on B, else it won't have anything
    // to ship in it's RUV to A.
    let ct = ct + one_second;
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // Now setup bidirectional replication. We only need to trigger B -> A
    // here because that's all that has changes.
    let ct = ct + one_second;
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Everything is consistent!
    let mut ct = ct;

    // We now loop periodically, and everything should stay in sync.
    for i in 0..8 {
        trace!("========================================");
        trace!("repl iteration {}", i);
        // Purge tombstones.
        let mut server_a_txn = server_a.write(ct).await.unwrap();
        assert!(server_a_txn.purge_tombstones().is_ok());
        server_a_txn.commit().expect("Failed to commit");

        ct += one_second;

        let mut server_b_txn = server_b.write(ct).await.unwrap();
        assert!(server_b_txn.purge_tombstones().is_ok());
        server_b_txn.commit().expect("Failed to commit");

        ct += one_second;

        // Now check incremental in both directions. Should show *no* changes
        // needed (rather than an error/lagging).
        let mut server_a_txn = server_a.write(ct).await.unwrap();
        let mut server_b_txn = server_b.read().await.unwrap();

        let a_ruv_range = server_a_txn
            .consumer_get_state()
            .expect("Unable to access RUV range");

        trace!(?a_ruv_range);

        let changes = server_b_txn
            .supplier_provide_changes(a_ruv_range)
            .expect("Unable to generate supplier changes");

        assert!(matches!(changes, ReplIncrementalContext::V1 { .. }));

        let result = server_a_txn
            .consumer_apply_changes(changes)
            .expect("Unable to apply changes to consumer.");

        assert!(matches!(result, ConsumerState::Ok));

        server_a_txn.commit().expect("Failed to commit");
        drop(server_b_txn);

        ct += one_second;

        // Reverse it!
        let mut server_a_txn = server_a.read().await.unwrap();
        let mut server_b_txn = server_b.write(ct).await.unwrap();

        let b_ruv_range = server_b_txn
            .consumer_get_state()
            .expect("Unable to access RUV range");

        trace!(?b_ruv_range);

        let changes = server_a_txn
            .supplier_provide_changes(b_ruv_range)
            .expect("Unable to generate supplier changes");

        assert!(matches!(changes, ReplIncrementalContext::V1 { .. }));

        let result = server_b_txn
            .consumer_apply_changes(changes)
            .expect("Unable to apply changes to consumer.");

        assert!(matches!(result, ConsumerState::Ok));

        drop(server_a_txn);
        server_b_txn.commit().expect("Failed to commit");

        ct += changelog_quarter_life;
    }

    // Done!
}

// Test change of a domain name over incremental.
#[qs_pair_test]
async fn test_repl_increment_domain_rename(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Rename the domain. We do this on server_a.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn
        .danger_domain_rename("new.example.com")
        .and_then(|_| server_a_txn.commit())
        .is_ok());

    // Add an entry to server_b. This should have it's spn regenerated after
    // the domain rename is replicated.
    // - satisfies:
    // Test domain rename where the receiver of the rename has added entries, and
    // they need spn regen to stabilise.

    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now replicate from a to b. This will be fun won't it.
    // This means A -> B - no change on B, it's the persisting tombstone.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(UUID_DOMAIN_INFO)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(UUID_DOMAIN_INFO)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();
    assert_eq!(e1_cs, e2_cs);

    // Check that an existing user was updated properly.
    let e1 = server_a_txn
        .internal_search_all_uuid(UUID_ADMIN)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(UUID_ADMIN)
        .expect("Unable to access entry.");

    let vx1 = e1.get_ava_single(Attribute::Spn).expect("spn not present");
    let ex1 = Value::new_spn_str("admin", "new.example.com");
    assert_eq!(vx1, ex1);

    trace!(?e1);
    trace!(?e2);
    assert_eq!(e1, e2);

    // Due to the domain rename, the spn regens on everything. This only occurs
    // once per-replica, and is not unlimited.
    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();

    trace!(?e1_cs);
    trace!(?e2_cs);
    assert!(e1_cs != e2_cs);

    // Check that the user on server_b had it's spn regenerated too.
    assert_eq!(
        server_a_txn.internal_search_uuid(t_uuid),
        Err(OperationError::NoMatchingEntries)
    );

    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    let vx2 = e2.get_ava_single(Attribute::Spn).expect("spn not present");
    let ex2 = Value::new_spn_str("testperson1", "new.example.com");
    assert_eq!(vx2, ex2);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Now we have to check a bunch of things are correct after the domain
    // rename has completed. Generally this is that the spn is now correct and
    // our other configs have reloaded.
    //
    // Possible to check the webauthn rp_id?

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    trace!("========================================");
    //               from               to
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    // Check the admin is now in sync
    let e1 = server_a_txn
        .internal_search_all_uuid(UUID_ADMIN)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(UUID_ADMIN)
        .expect("get_ava_single(spn).");

    let vx1 = e1.get_ava_single(Attribute::Spn).expect("spn not present");
    let ex1 = Value::new_spn_str("admin", "new.example.com");
    assert_eq!(vx1, ex1);
    assert_eq!(e1, e2);

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();
    assert_eq!(e1_cs, e2_cs);

    // Check the test person is back over and now in sync.
    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    let vx2 = e2.get_ava_single(Attribute::Spn).expect("spn not present");
    let ex2 = Value::new_spn_str("testperson1", "new.example.com");
    assert_eq!(vx2, ex2);
    assert_eq!(e1, e2);

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();
    assert_eq!(e1_cs, e2_cs);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

/*
// NOTE: This is commented out so that when we add custom attributes we can modify and re-use this test

// Test schema addition / change over incremental.
#[qs_pair_test]
async fn test_repl_increment_schema_dynamic(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    // Add a new schema entry/item.
    let s_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::ClassType.to_value()),
            (Attribute::ClassName, EntryClass::TestClass.to_value()),
            (Attribute::Uuid, Value::Uuid(s_uuid)),
            (Attribute::Description, Value::new_utf8s("Test Class")),
            (Attribute::May, Value::from(Attribute::Name))
        )])
        .is_ok());
    // Schema doesn't take effect til after a commit.
    server_a_txn.commit().expect("Failed to commit");

    // Now use the new schema in an entry.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::TestClass.to_value()),
            (Attribute::Uuid, Value::Uuid(t_uuid))
        )])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // Now replicate from A to B. B should not only get the new schema,
    // but should accept the entry that was created.

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(s_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(s_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}
*/

// Test memberof over replication boundaries.
#[qs_pair_test]
async fn test_repl_increment_memberof_basic(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Since memberof isn't replicated, we have to check that when a group with
    // a member is sent over, it's re-calced on the other side.

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    let g_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            (Attribute::Uuid, Value::Uuid(g_uuid)),
            (Attribute::Member, Value::ReferN(t_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // Now replicated A -> B

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);
    assert!(e1.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(g_uuid)));
    // We should also check dyngroups too here :)
    assert!(e1.attribute_equality(
        Attribute::MemberOf,
        &PartialValue::Refer(UUID_IDM_ALL_ACCOUNTS)
    ));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Test when a group has a member A, and then the group is conflicted, that when
// group is moved to conflict the memberShip of A is removed. The conflict must be
// a non group, or a group that doesn't have the member A.
#[qs_pair_test]
async fn test_repl_increment_memberof_conflict(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // First, we need to create a group on b that will conflict. This needs to be
    // at a time point earlier than A.
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let g_uuid = Uuid::new_v4();

    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_conflict")),
            (Attribute::Uuid, Value::Uuid(g_uuid))
        ),])
        .is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // Advance the clock so that A's operation is later than B
    let ct = ct + Duration::from_secs(1);
    // Now on a, use the same uuid, make the user and a group as it's member.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            // This UUID is what will conflict
            (Attribute::Uuid, Value::Uuid(g_uuid)),
            (Attribute::Member, Value::ReferN(t_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // Now do A -> B. B should show that the second group was a conflict and
    // the membership drops.
    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));
    assert!(e.attribute_equality(
        Attribute::Name,
        &PartialValue::new_iname("testgroup_conflict")
    ));

    let e = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(g_uuid)));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Now B -> A. A will now reflect the conflict as well, causing the local group on A
    // to become a conflict, and the group from B will take over. This causes the membership
    // on test user to be dropped.
    let ct = ct + Duration::from_secs(1);
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);
    assert!(!e1.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));
    assert!(e1.attribute_equality(
        Attribute::Name,
        &PartialValue::new_iname("testgroup_conflict")
    ));

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);
    assert!(!e1.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(g_uuid)));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Ref int deletes references when tombstone is replicated over. May need consumer
// to have some extra groups that need cleanup
#[qs_pair_test]
async fn test_repl_increment_refint_tombstone(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Create a person / group on a. Don't add membership yet.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    let g_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            (Attribute::Uuid, Value::Uuid(g_uuid)) // Don't add the membership yet!
                                                   // (Attribute::Member, Value::Refer(t_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // A -> B repl.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // On B, delete the person.
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // On A, add person to group.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn
        .internal_modify_uuid(
            g_uuid,
            &ModifyList::new_purge_and_set(Attribute::Member, Value::ReferN(t_uuid))
        )
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // A -> B - B should remove the reference.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    // Assert on B that Member is now gone.
    let e = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // B -> A - A should remove the reference, everything is consistent again.
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();

    assert_eq!(e1_cs, e2_cs);

    assert_eq!(e1, e2);
    assert!(!e1.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

#[qs_pair_test]
async fn test_repl_increment_refint_conflict(server_a: &QueryServer, server_b: &QueryServer) {
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // On B, create a conflicting person.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson_conflict")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Create a person / group on a. Add person to group.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    let g_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            (Attribute::Uuid, Value::Uuid(g_uuid)),
            (Attribute::Member, Value::ReferN(t_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // A -> B - B should remove the reference.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    // Note that in the case an entry conflicts we remove references to the entry that
    // had the collision. This is because we don't know if our references are reflecting
    // the true intent of the situation now.
    //
    // In this example, the users created on server A was intended to be a member of
    // the group, but the user on server B *was not* intended to be a member. Therefore
    // it's wrong that we retain the user from Server B *while* also the membership
    // that was intended for the user on A.
    let e = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // B -> A - A should remove the reference.
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();
    assert_eq!(e1_cs, e2_cs);

    assert_eq!(e1, e2);
    assert!(!e1.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

// Ref int when we transmit a delete over the boundary. This is the opposite order to
// a previous test, where the delete is sent to the member holder first.
#[qs_pair_test]
async fn test_repl_increment_refint_delete_to_member_holder(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Create a person / group on a. Don't add membership yet.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    let g_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            (Attribute::Uuid, Value::Uuid(g_uuid)) // Don't add the membership yet!
                                                   // (Attribute::Member, Value::Refer(t_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // A -> B repl.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // On A, add person to group.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn
        .internal_modify_uuid(
            g_uuid,
            &ModifyList::new_purge_and_set(Attribute::Member, Value::ReferN(t_uuid))
        )
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // On B, delete the person.
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.internal_delete_uuid(t_uuid).is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // B -> A - A should remove the reference, everything is consistent again.
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e = server_a_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // A -> B - Should just reflect what happened on A.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access entry.");

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();

    assert_eq!(e1_cs, e2_cs);
    assert_eq!(e1, e2);
    assert!(!e1.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Test attrunique conflicts
// Test ref-int when attrunique makes a conflict
// Test memberof when attrunique makes a conflict
#[qs_pair_test]
async fn test_repl_increment_attrunique_conflict_basic(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    // To test memberof, we add a user who is MO A/B
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    let g_a_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_a")),
            (Attribute::Uuid, Value::Uuid(g_a_uuid)),
            (Attribute::Member, Value::ReferN(t_uuid))
        ),])
        .is_ok());

    let g_b_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_b")),
            (Attribute::Uuid, Value::Uuid(g_b_uuid)),
            (Attribute::Member, Value::ReferN(t_uuid))
        ),])
        .is_ok());

    // To test ref-int, we make a third group that has both a and b as members.
    let g_c_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_c")),
            (Attribute::Uuid, Value::Uuid(g_c_uuid)),
            (Attribute::Member, Value::ReferN(g_a_uuid)),
            (Attribute::Member, Value::ReferN(g_b_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // Now replicated A -> B

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_a_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_a_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);

    let e1 = server_a_txn
        .internal_search_all_uuid(g_b_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(g_b_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1, e2);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // At this point both sides now have the groups. Now on each node we will rename them
    // so that they conflict.

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    assert!(server_a_txn
        .internal_modify_uuid(
            g_a_uuid,
            &ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname("name_conflict"))
        )
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    assert!(server_b_txn
        .internal_modify_uuid(
            g_b_uuid,
            &ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname("name_conflict"))
        )
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Now each node has an entry, separate uuids, but a name that will violate attr
    // unique on the next replicate.
    //
    // Order of replication doesn't matter here! Which ever one see's it first will
    // conflict the entries. In this case, A will detect the attr unique violation
    // and create the conflicts.
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    // The conflict should now have occurred.
    // Check both groups are conflicts.
    let cnf_a = server_a_txn
        .internal_search_conflict_uuid(g_a_uuid)
        .expect("Unable to search conflict entries.")
        .pop()
        .expect("No conflict entries present");
    assert_eq!(
        cnf_a.get_ava_single_iname(Attribute::Name),
        Some("name_conflict")
    );

    let cnf_b = server_a_txn
        .internal_search_conflict_uuid(g_b_uuid)
        .expect("Unable to search conflict entries.")
        .pop()
        .expect("No conflict entries present");
    assert_eq!(
        cnf_b.get_ava_single_iname(Attribute::Name),
        Some("name_conflict")
    );

    // Check the person has MO A/B removed.
    let e = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(g_a_uuid)));
    assert!(!e.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(g_b_uuid)));

    // Check the group has M A/B removed.
    let e = server_a_txn
        .internal_search_all_uuid(g_c_uuid)
        .expect("Unable to access entry.");
    assert!(!e.attribute_equality(Attribute::Member, &PartialValue::Refer(g_a_uuid)));
    assert!(!e.attribute_equality(Attribute::Member, &PartialValue::Refer(g_b_uuid)));

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Reverse it - The conflicts will now be sent back A -> B, meaning that
    // everything is consistent once more.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let cnf_a = server_b_txn
        .internal_search_conflict_uuid(g_a_uuid)
        .expect("Unable to search conflict entries.")
        .pop()
        .expect("No conflict entries present");
    assert_eq!(
        cnf_a.get_ava_single_iname(Attribute::Name),
        Some("name_conflict")
    );

    let cnf_b = server_b_txn
        .internal_search_conflict_uuid(g_b_uuid)
        .expect("Unable to search conflict entries.")
        .pop()
        .expect("No conflict entries present");
    assert_eq!(
        cnf_b.get_ava_single_iname(Attribute::Name),
        Some("name_conflict")
    );

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Test a complex attr unique situation when the attrunique conflict would occur normally but is
// skipped because the entry it is going to conflict against is actually a uuid conflict.

#[qs_pair_test]
async fn test_repl_increment_attrunique_conflict_complex(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    // Create two entries on A - The entry that will be an attrunique conflict
    // and the entry that will UUID conflict to the second entry. The second entry
    // should not attrunique conflict within server_a

    let g_a_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("name_conflict")),
            (Attribute::Uuid, Value::Uuid(g_a_uuid))
        ),])
        .is_ok());

    let g_b_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("uuid_conflict")),
            (Attribute::Uuid, Value::Uuid(g_b_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    // Create an entry on B that is a uuid conflict to the second entry on A. This entry
    // should *also* have an attr conflict to name on the first entry from A.
    assert!(server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            // Conflicting name
            (Attribute::Name, Value::new_iname("name_conflict")),
            // Conflicting uuid
            (Attribute::Uuid, Value::Uuid(g_b_uuid))
        ),])
        .is_ok());

    server_b_txn.commit().expect("Failed to commit");

    // We have to replicate B -> A first. This is so that A will not load the conflict
    // entry, and the entries g_a_uuid and g_b_uuid stay present.
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    // Check these entries are still present and were NOT conflicted due to attrunique
    let e = server_a_txn
        .internal_search_all_uuid(g_a_uuid)
        .expect("Unable to access entry.");
    assert!(e.attribute_equality(Attribute::Name, &PartialValue::new_iname("name_conflict")));

    let e = server_a_txn
        .internal_search_all_uuid(g_b_uuid)
        .expect("Unable to access entry.");
    assert!(e.attribute_equality(Attribute::Name, &PartialValue::new_iname("uuid_conflict")));

    // The other entry will not be conflicted here, since A is not the origin node.

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Replicate A -> B now. This will cause the entry to be persisted as a conflict
    // as this is the origin node. We should end up with the two entries from
    // server A remaining.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    // Check these entries are still present and were NOT conflicted due to attrunique
    let e = server_b_txn
        .internal_search_all_uuid(g_a_uuid)
        .expect("Unable to access entry.");
    assert!(e.attribute_equality(Attribute::Name, &PartialValue::new_iname("name_conflict")));

    let e = server_b_txn
        .internal_search_all_uuid(g_b_uuid)
        .expect("Unable to access entry.");
    assert!(e.attribute_equality(Attribute::Name, &PartialValue::new_iname("uuid_conflict")));

    // Check the conflict was also now created.
    let cnf_a = server_b_txn
        .internal_search_conflict_uuid(g_b_uuid)
        .expect("Unable to search conflict entries.")
        .pop()
        .expect("No conflict entries present");
    assert_eq!(
        cnf_a.get_ava_single_iname(Attribute::Name),
        Some("name_conflict")
    );

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Test the behaviour of a "new server join". This will have the supplier and
// consumer mismatch on the domain_uuid, leading to the consumer with a
// refresh required message. This should then be refreshed and succeed

/// Kubidm: a name that one entry gave up and another one took, both since the last replication,
/// resolves to the new owner on the consumer. The entries arrive in one batch, so the consumer can
/// see the new owner before the old one. The external id of a synchronised entry is the same.
#[qs_pair_test]
async fn test_repl_increment_name_moves_between_entries(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Entries are supplied in the order in which they were created, so have one pair for each
    // order of the old and the new owner.
    let uuid_first = Uuid::new_v4();
    let uuid_second = Uuid::new_v4();
    let uuid_third = Uuid::new_v4();
    let uuid_fourth = Uuid::new_v4();
    // Name, from, to
    let moves = [
        ("moves_later", uuid_first, uuid_second),
        ("moves_earlier", uuid_fourth, uuid_third),
    ];

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    for (uuid, name) in [
        (uuid_first, "moves_later"),
        (uuid_second, "moves_later_new"),
        (uuid_third, "moves_earlier_new"),
        (uuid_fourth, "moves_earlier"),
    ] {
        server_b_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Class, EntryClass::ExtensibleObject.to_value()),
                (Attribute::Name, Value::new_iname(name)),
                (Attribute::SyncExternalId, Value::new_iutf8(name)),
                (Attribute::Uuid, Value::Uuid(uuid))
            )])
            .expect("create");
    }
    server_b_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    repl_incremental(&mut server_b_txn, &mut server_a_txn);
    for (name, from, _) in moves {
        assert_eq!(server_a_txn.name_to_uuid(name), Ok(from));
    }
    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Two writes on the supplier: a value has to be free before another entry takes it.
    let ct = ct + Duration::from_secs(1);
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let rename = |txn: &mut QueryServerWriteTransaction<'_>, uuid: Uuid, name: &str| {
        txn.internal_modify_uuid(
            uuid,
            &ModifyList::new_list(vec![
                Modify::Purged(Attribute::Name),
                Modify::Present(Attribute::Name, Value::new_iname(name)),
                Modify::Purged(Attribute::SyncExternalId),
                Modify::Present(Attribute::SyncExternalId, Value::new_iutf8(name)),
            ]),
        )
        .expect("rename")
    };
    for (name, from, to) in moves {
        rename(&mut server_b_txn, from, &format!("{name}_old"));
        rename(&mut server_b_txn, to, name);
    }
    server_b_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    repl_incremental(&mut server_b_txn, &mut server_a_txn);
    // Look before the commit too. Plugins resolve names in this transaction, for example those in
    // the rules of dynamic groups.
    for (name, from, to) in moves {
        let old = format!("{name}_old");
        assert_eq!(server_a_txn.name_to_uuid(name), Ok(to));
        assert_eq!(server_a_txn.sync_external_id_to_uuid(name), Ok(Some(to)));
        assert_eq!(server_a_txn.name_to_uuid(&old), Ok(from));
        assert_eq!(server_a_txn.sync_external_id_to_uuid(&old), Ok(Some(from)));
    }
    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    for server in [server_a, server_b] {
        let mut txn = server.read().await.unwrap();
        for (name, from, to) in moves {
            let old = format!("{name}_old");
            let new = format!("{name}_new");
            assert_eq!(txn.name_to_uuid(name), Ok(to));
            assert_eq!(txn.name_to_uuid(&format!("{name}@example.com")), Ok(to));
            assert_eq!(txn.sync_external_id_to_uuid(name), Ok(Some(to)));
            assert_eq!(txn.name_to_uuid(&old), Ok(from));
            assert_eq!(txn.sync_external_id_to_uuid(&old), Ok(Some(from)));
            assert!(txn.name_to_uuid(&new).is_err());
            assert_eq!(txn.sync_external_id_to_uuid(&new), Ok(None));
        }
    }
}

#[qs_pair_test]
async fn test_repl_initial_consumer_join(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    assert!(matches!(changes, ReplIncrementalContext::DomainMismatch));

    let result = server_a_txn
        .consumer_apply_changes(changes)
        .expect("Unable to apply changes to consumer.");

    assert!(matches!(result, ConsumerState::RefreshRequired));

    drop(server_a_txn);
    drop(server_b_txn);

    // Then a refresh resolves.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);
}

// Test handling of sessions over replication

#[qs_pair_test]
async fn test_repl_increment_session_new(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();

    // First create a user.

    let mut server_b_txn = server_b.write(ct).await.unwrap();

    let t_uuid = Uuid::new_v4();

    let p = CryptoPolicy::minimum();
    let cred = Credential::new_password_only(&p, "test_password", OffsetDateTime::UNIX_EPOCH + ct)
        .unwrap();
    let cred_id = cred.uuid;

    let e1 = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Name, Value::new_iname("testperson1")),
        (Attribute::Uuid, Value::Uuid(t_uuid)),
        (Attribute::Description, Value::new_utf8s("testperson1")),
        (Attribute::DisplayName, Value::new_utf8s("testperson1")),
        (
            Attribute::PrimaryCredential,
            Value::Cred("primary".to_string(), cred.clone())
        )
    );

    let ce = CreateEvent::new_internal(vec![e1]);
    assert!(server_b_txn.create(&ce).is_ok());

    server_b_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // Update a session on A.

    let mut server_a_txn = server_a.write(ct).await.unwrap();

    let curtime_odt = OffsetDateTime::UNIX_EPOCH + ct;
    let exp_curtime = ct + Duration::from_secs(60);
    let exp_curtime_odt = OffsetDateTime::UNIX_EPOCH + exp_curtime;

    // Create a fake session.
    let session_id_a = Uuid::new_v4();
    let state = SessionState::ExpiresAt(exp_curtime_odt);
    let issued_at = curtime_odt;
    let issued_by = IdentityId::User(t_uuid);
    let scope = SessionScope::ReadOnly;
    let type_ = AuthType::Passkey;

    let session = Value::Session(
        session_id_a,
        Session {
            label: "label".to_string(),
            state,
            issued_at,
            issued_by,
            cred_id,
            scope,
            type_,
            ext_metadata: Default::default(),
        },
    );

    let modlist = ModifyList::new_append(Attribute::UserAuthTokenSession, session);

    server_a_txn
        .internal_modify(
            &filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(t_uuid))),
            &modlist,
        )
        .expect("Failed to modify user");

    server_a_txn.commit().expect("Failed to commit");

    // And a session on B.

    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    let curtime_odt = OffsetDateTime::UNIX_EPOCH + ct;
    let exp_curtime = ct + Duration::from_secs(60);
    let exp_curtime_odt = OffsetDateTime::UNIX_EPOCH + exp_curtime;

    // Create a fake session.
    let session_id_b = Uuid::new_v4();
    let state = SessionState::ExpiresAt(exp_curtime_odt);
    let issued_at = curtime_odt;
    let issued_by = IdentityId::User(t_uuid);
    let scope = SessionScope::ReadOnly;
    let type_ = AuthType::Passkey;

    let session = Value::Session(
        session_id_b,
        Session {
            label: "label".to_string(),
            state,
            issued_at,
            issued_by,
            cred_id,
            scope,
            type_,
            ext_metadata: Default::default(),
        },
    );

    let modlist = ModifyList::new_append(Attribute::UserAuthTokenSession, session);

    server_b_txn
        .internal_modify(
            &filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(t_uuid))),
            &modlist,
        )
        .expect("Failed to modify user");

    server_b_txn.commit().expect("Failed to commit");

    // Now incremental in both directions.

    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // Here, A's session should have merged with B.
    let sessions_a = e1
        .get_ava_as_session_map(Attribute::UserAuthTokenSession)
        .unwrap();

    assert_eq!(sessions_a.len(), 1);
    assert!(sessions_a.get(&session_id_a).is_some());
    assert!(sessions_a.get(&session_id_b).is_none());

    let sessions_b = e2
        .get_ava_as_session_map(Attribute::UserAuthTokenSession)
        .unwrap();

    assert_eq!(sessions_b.len(), 2);
    assert!(sessions_b.get(&session_id_a).is_some());
    assert!(sessions_b.get(&session_id_b).is_some());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(ct).await.unwrap();

    trace!("========================================");
    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    let e1_cs = e1.get_changestate();
    let e2_cs = e2.get_changestate();

    assert_eq!(e1_cs, e2_cs);
    trace!(?e1);
    trace!(?e2);
    assert_eq!(e1, e2);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

/// Kubidm: the update of a security key counter keeps the id of the credential, and credentials
/// with the same id and keys compare as equal. The new counter must still replicate.
#[qs_pair_test]
async fn test_repl_increment_security_key_counter(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let t_uuid = Uuid::new_v4();
    let key = webauthn_credential(&[1; 16], 4);
    let result = auth_result(&key.cred_id, 5);
    let cred = Credential::new_password_only(
        &CryptoPolicy::minimum(),
        "test_password",
        OffsetDateTime::UNIX_EPOCH + ct,
    )
    .and_then(|cred| cred.append_securitykey("key".to_string(), key.into()))
    .expect("Failed to create the credential");
    let updated = cred
        .update_webauthn_properties(&result)
        .expect("Failed to update the credential")
        .expect("No update");
    assert_eq!(cred, updated);

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    server_b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::DisplayName, Value::new_utf8s("testperson1")),
            (
                Attribute::PrimaryCredential,
                Value::new_credential("primary", cred.clone())
            )
        )])
        .expect("Failed to create the account");
    server_b_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    repl_initialise(&mut server_b_txn, &mut server_a_txn).expect("Failed to initialise");
    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    let ct = ct + Duration::from_secs(1);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    server_a_txn
        .internal_modify_uuid(
            t_uuid,
            &ModifyList::new_purge_and_set(
                Attribute::PrimaryCredential,
                Value::new_credential("primary", updated.clone()),
            ),
        )
        .expect("Failed to store the counter");
    server_a_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    for server in [server_a, server_b] {
        let entry = server
            .read()
            .await
            .unwrap()
            .internal_search_uuid(t_uuid)
            .expect("Unable to access entry.");
        let stored = entry
            .get_ava_single_credential(Attribute::PrimaryCredential)
            .expect("No credential");
        assert_eq!(stored.uuid, updated.uuid);
        let keys = stored.securitykey_ref().expect("No security keys");
        assert_eq!(WebauthnCredential::from(keys["key"].clone()).counter, 5);
    }
}

/// Test the process of refreshing a consumer once it has entered a lag state.
///
/// It was noticed in a production instance that it was possible for a consumer
/// to enter an unrecoverable state where replication could no longer proceed.
///
/// We have server A and B. We will focus on A and it's RUV state.
///
/// - A accepts a change setting it's RUV to A: 1
/// - A replicates to B, setting B ruv to A: 1
/// - Now A begins to lag and exceeds the changelog max age.
/// - At this point incremental replication will cease to function.
/// - The correct response (and automatically occurs) is that A would be
///   refreshed from B. This then sets A ruv to A:1 - which is significantly
///   behind the changelog max age.
/// - Then A does a RUV trim. This set's it's RUV to A: X where X is > 1 + CL max.
/// - On next replication to B, the replication stops as now "B" appears to be
///   lagging since there is no overlap of it's RUV window to A.
///
/// The resolution in this case is two-fold.
/// On a server refresh, the server-replication-id must be reset and regenerated. This
/// ensures that any RUV state to a server is now fresh and unique
///
/// Second, to prevent tainting the RUV with outdated information, we need to stop it
/// propagating when consumed. At the end of each consumption, the RUV should be trimmed
/// if and only if entries exist in it that exceed the CL max. It is only trimmed conditionally
/// to prevent infinite replication loops since a trim implies the creation of a new anchor.

#[qs_pair_test]
async fn test_repl_increment_consumer_lagging_refresh(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // - A accepts a change setting it's RUV to A: 1
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let t_uuid = Uuid::new_v4();
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    // Take a copy of the CID here for it's s_uuid - this allows us to
    // validate later that the s_uuid is rotated, and trimmed from the
    // RUV.
    let server_a_initial_uuid = server_a_txn.get_server_uuid();

    server_a_txn.commit().expect("Failed to commit");

    // - A replicates to B, setting B ruv to A: 1
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1.get_last_changed(), e2.get_last_changed());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // - B working properly, creates an update within the max win
    let ct_half = ct + Duration::from_secs(CHANGELOG_MAX_AGE / 2);

    let mut server_b_txn = server_b.write(ct_half).await.unwrap();
    assert!(server_b_txn.purge_tombstones().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // - Now A begins to lag and exceeds the changelog max age.
    let ct = ct + Duration::from_secs(CHANGELOG_MAX_AGE + 1);

    trace!("========================================");
    // Purge tombstones - this triggers a write anchor to be created
    // on both servers, and it will also trim the old values from the ruv.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_tombstones().is_ok());
    server_a_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn.purge_tombstones().is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // - At this point incremental replication will cease to function in either
    //   direction.
    let ct = ct + Duration::from_secs(1);

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    // The ruvs must be different
    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);
    assert!(a_ruv_range != b_ruv_range);

    let a_ruv_range = server_a_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");

    let changes = server_b_txn
        .supplier_provide_changes(a_ruv_range)
        .expect("Unable to generate supplier changes");

    trace!(?changes);
    assert!(matches!(changes, ReplIncrementalContext::UnwillingToSupply));

    drop(server_a_txn);
    drop(server_b_txn);

    // - The correct response (and automatically occurs) is that A would be
    //   refreshed from B. This then sets A ruv to A:1 - which is significantly
    //   behind the changelog max age.
    let ct = ct + Duration::from_secs(1);

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    // First, build the refresh context.
    let refresh_context = server_b_txn
        .supplier_provide_refresh()
        .expect("Unable to supply refresh");

    // Apply it to the server
    server_a_txn
        .consumer_apply_refresh(refresh_context)
        .expect("Unable to apply refresh");

    // Need same d_uuid
    assert_eq!(
        server_b_txn.get_domain_uuid(),
        server_a_txn.get_domain_uuid()
    );

    // Assert that the server's repl uuid was rotated as part of the refresh.
    let server_a_rotated_uuid = server_a_txn.get_server_uuid();
    assert_ne!(server_a_initial_uuid, server_a_rotated_uuid);

    // Ruvs are the same now
    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!(?a_ruv_range);
    trace!(?b_ruv_range);

    assert!(server_a_txn.commit().is_ok());
    drop(server_b_txn);

    // - Then A does a RUV trim. This set's it's RUV to A: X where X is > 1 + CL max.

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_tombstones().is_ok());

    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");
    trace!(?a_ruv_range);

    server_a_txn.commit().expect("Failed to commit");

    // ERROR CASE: On next replication to B, the replication stops as now "B"
    //             appears to be lagging since there is no overlap of it's RUV
    //             window to A.
    // EXPECTED: replication proceeds as usual as consumer was refreshed and should
    //           be in sync now!

    let ct = ct + Duration::from_secs(1);

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1.get_last_changed(), e2.get_last_changed());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    assert_eq!(e1.get_last_changed(), e2.get_last_changed());

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Now we run the incremental replication in a loop to trim out the initial server uuid.

    let mut ct = ct;
    let changelog_quarter_life = Duration::from_secs(CHANGELOG_MAX_AGE / 4);
    let one_second = Duration::from_secs(1);

    for i in 0..8 {
        trace!("========================================");
        trace!("repl iteration {}", i);
        // Purge tombstones.
        let mut server_a_txn = server_a.write(ct).await.unwrap();
        assert!(server_a_txn.purge_tombstones().is_ok());
        server_a_txn.commit().expect("Failed to commit");

        ct += one_second;

        let mut server_b_txn = server_b.write(ct).await.unwrap();
        assert!(server_b_txn.purge_tombstones().is_ok());
        server_b_txn.commit().expect("Failed to commit");

        ct += one_second;

        // Now check incremental in both directions. Should show *no* changes
        // needed (rather than an error/lagging).
        let mut server_a_txn = server_a.write(ct).await.unwrap();
        let mut server_b_txn = server_b.read().await.unwrap();

        let a_ruv_range = server_a_txn
            .consumer_get_state()
            .expect("Unable to access RUV range");

        trace!(?a_ruv_range);

        let changes = server_b_txn
            .supplier_provide_changes(a_ruv_range)
            .expect("Unable to generate supplier changes");

        assert!(matches!(changes, ReplIncrementalContext::V1 { .. }));

        let result = server_a_txn
            .consumer_apply_changes(changes)
            .expect("Unable to apply changes to consumer.");

        assert!(matches!(result, ConsumerState::Ok));

        server_a_txn.commit().expect("Failed to commit");
        drop(server_b_txn);

        ct += one_second;

        // Reverse it!
        let mut server_a_txn = server_a.read().await.unwrap();
        let mut server_b_txn = server_b.write(ct).await.unwrap();

        let b_ruv_range = server_b_txn
            .consumer_get_state()
            .expect("Unable to access RUV range");

        trace!(?b_ruv_range);

        let changes = server_a_txn
            .supplier_provide_changes(b_ruv_range)
            .expect("Unable to generate supplier changes");

        assert!(matches!(changes, ReplIncrementalContext::V1 { .. }));

        let result = server_b_txn
            .consumer_apply_changes(changes)
            .expect("Unable to apply changes to consumer.");

        assert!(matches!(result, ConsumerState::Ok));

        drop(server_a_txn);
        server_b_txn.commit().expect("Failed to commit");

        ct += changelog_quarter_life;
    }

    // Finally, verify that the former server RUV has been trimmed out.
    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.read().await.unwrap();

    assert_ne!(server_a_initial_uuid, server_a_rotated_uuid);

    // Ruvs are the same now
    let a_ruv_range = server_a_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range A");

    let b_ruv_range = server_b_txn
        .get_be_txn()
        .get_ruv()
        .current_ruv_range()
        .expect("Failed to get RUV range B");

    trace!("TRACE MARKER");
    trace!(?server_a_initial_uuid, ?server_a_rotated_uuid);
    trace!(?a_ruv_range);
    trace!(?b_ruv_range);

    assert!(!a_ruv_range.contains_key(&server_a_initial_uuid));
    assert!(!b_ruv_range.contains_key(&server_a_initial_uuid));
}

// A challenge of reference entries is that we can't easily tell who they
// related to in a uuid conflict case. Thankfully, uuid conflicts are RARE
// but if they happen we need to go scortched earth and just delete anything
// that referenced a uuid in a conflict state.
#[qs_pair_test]
async fn test_repl_increment_reference_conflicts(server_a: &QueryServer, server_b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    let cert_data = Box::new(
        Certificate::from_pem(TEST_X509_CERT_DATA).expect("Unable to parse test X509 cert data"),
    );

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // Now create the same entry on both servers.
    let t_uuid = Uuid::new_v4();
    let e_init = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Name, Value::new_iname("testperson1")),
        (Attribute::Uuid, Value::Uuid(t_uuid)),
        (Attribute::Description, Value::new_utf8s("testperson1")),
        (Attribute::DisplayName, Value::new_utf8s("testperson1"))
    );

    // Create a reference on both servers to show the difference in handling.
    let ref_uuid_a = Uuid::new_v4();
    let ref_entry_a = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::ClientCertificate.to_value()),
        (Attribute::Uuid, Value::Uuid(ref_uuid_a)),
        (Attribute::Refers, Value::Refer(t_uuid)),
        (
            Attribute::Certificate,
            Value::Certificate(cert_data.clone())
        )
    );

    let ref_uuid_b = Uuid::new_v4();
    let ref_entry_b = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::ClientCertificate.to_value()),
        (Attribute::Uuid, Value::Uuid(ref_uuid_b)),
        (Attribute::Refers, Value::Refer(t_uuid)),
        (
            Attribute::Certificate,
            Value::Certificate(cert_data.clone())
        )
    );

    // Create on B first
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    assert!(server_b_txn
        .internal_create(vec![e_init.clone(), ref_entry_b.clone()])
        .is_ok());
    server_b_txn.commit().expect("Failed to commit");

    // Get a new time.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn
        .internal_create(vec![e_init.clone(), ref_entry_a.clone()])
        .is_ok());
    server_a_txn.commit().expect("Failed to commit");

    trace!("========================================");
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    // Replicate A to B. B should ignore the incoming conflict entry, but it will
    // delete it's reference entry. It also needs to ignore the incoming reference.

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // A is newer than B, so this is a basic assertion.
    assert!(e1.get_last_changed() > e2.get_last_changed());

    // Should not have been brought in.
    let ref_a_on_b = server_b_txn
        .internal_search_all_uuid(ref_uuid_a)
        .expect("Unable to access new entry.");

    // Must now be a conflict
    let cnf_ref_b_on_b = server_b_txn
        .internal_search_conflict_uuid(ref_uuid_b)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    trace!(?ref_a_on_b);
    trace!(?cnf_ref_b_on_b);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    trace!("========================================");
    // Replicate B to A. A should replace with B, and create the
    // conflict entry as it's the origin of the conflict.
    //
    // Additionally, A should now also conflict it's reference entry too.

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    repl_incremental(&mut server_b_txn, &mut server_a_txn);

    let e1 = server_a_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access new entry.");
    let e2 = server_b_txn
        .internal_search_all_uuid(t_uuid)
        .expect("Unable to access entry.");

    // These are now the same entry.
    assert_eq!(e1.get_last_changed(), e2.get_last_changed());

    // A will now have created a conflict for the original entry.
    let cnf_user_on_a = server_a_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    // A should now have the conflict of it's reference.
    let cnf_ref_a_on_a = server_a_txn
        .internal_search_conflict_uuid(ref_uuid_a)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    // A will have replicated in the conflict reference from B.
    let cnf_ref_b_on_a = server_a_txn
        .internal_search_conflict_uuid(ref_uuid_b)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    trace!(?cnf_user_on_a);
    trace!(?cnf_ref_a_on_a);
    trace!(?cnf_ref_b_on_a);

    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    trace!("========================================");
    // Assert all the conflict entries get replicated around as expected.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();

    repl_incremental(&mut server_a_txn, &mut server_b_txn);

    // B will now have recieve A's conflict for the original entry.
    let cnf_user_on_b = server_b_txn
        .internal_search_conflict_uuid(t_uuid)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    // B should now have the conflict of A's reference.
    let cnf_ref_a_on_b = server_b_txn
        .internal_search_conflict_uuid(ref_uuid_a)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    // And we still have conflict from B
    let cnf_ref_b_on_b = server_b_txn
        .internal_search_conflict_uuid(ref_uuid_b)
        .expect("Unable to conflict entries.")
        .pop()
        .expect("No conflict entries present");

    trace!(?cnf_user_on_b);
    trace!(?cnf_ref_a_on_b);
    trace!(?cnf_ref_b_on_b);

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Test change of domain version over incremental.
//
// todo when I have domain version migrations working.

// Test that a refresh where the supplier has entries with MAY references to
// UUIDs that exist on the supplier works correctly. Normal `internal_create`
// rejects dangling authoritative references, so we test the valid path here.
// The self-healing of derived references during refresh is covered by
// `test_repl_refresh_self_heals_derived_references` below.
#[qs_pair_test]
async fn test_repl_refresh_preserves_valid_may_references(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let mut server_a_txn = server_a.write(ct).await.unwrap();

    let t_uuid = Uuid::new_v4();
    let g_uuid = Uuid::new_v4();

    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(t_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        ),])
        .is_ok());

    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup1")),
            (Attribute::Uuid, Value::Uuid(g_uuid)),
            (Attribute::Member, Value::ReferN(t_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    assert!(repl_initialise(&mut server_a_txn, &mut server_b_txn).is_ok());

    let g = server_b_txn
        .internal_search_all_uuid(g_uuid)
        .expect("Unable to access group entry.");

    assert!(g.attribute_equality(Attribute::Member, &PartialValue::Refer(t_uuid)));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Test that refresh self-heals dangling optional (MAY) authoritative references.
// We inject the invalid state through the backend to bypass normal refint checks.
#[qs_pair_test]
async fn test_repl_refresh_self_heals_optional_authoritative_references(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let mut server_a_txn = server_a.write(ct).await.unwrap();

    let g_uuid = Uuid::new_v4();
    let dangling_uuid = Uuid::new_v4();

    // Create group without dangling reference first
    assert!(server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_heal")),
            (Attribute::Uuid, Value::Uuid(g_uuid))
        ),])
        .is_ok());

    server_a_txn.commit().expect("Failed to commit");

    // Inject dangling reference through backend, bypassing refint
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();

    let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(g_uuid)));
    let mut work_set = server_a_txn.internal_search_writeable(&filt).unwrap();

    for (_, entry) in work_set.iter_mut() {
        entry.add_ava(Attribute::Member, Value::ReferN(dangling_uuid));
    }

    assert!(server_a_txn.internal_apply_writable(work_set).is_ok());
    server_a_txn.commit().expect("Failed to commit");

    // Replicate to server_b - refresh should self-heal the dangling reference
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    let refresh_context = server_a_txn.supplier_provide_refresh().unwrap();
    assert!(server_b_txn.consumer_apply_refresh(refresh_context).is_ok());
    assert_eq!(
        server_a_txn.get_domain_uuid(),
        server_b_txn.get_domain_uuid()
    );

    let group = server_b_txn
        .internal_search_uuid(g_uuid)
        .expect("Failed to access group on B");

    let members: std::collections::BTreeSet<Uuid> = group
        .get_ava_refer(Attribute::Member)
        .cloned()
        .unwrap_or_default();

    // Dangling reference should have been removed
    assert!(
        !members.contains(&dangling_uuid),
        "Refresh should have removed dangling optional reference"
    );

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();

    let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(g_uuid)));
    let mut work_set = server_a_txn.internal_search_writeable(&filt).unwrap();

    for (_, entry) in work_set.iter_mut() {
        entry.remove_ava(Attribute::Member, &PartialValue::Refer(dangling_uuid));
    }

    assert!(server_a_txn.internal_apply_writable(work_set).is_ok());
    server_a_txn.commit().expect("Failed to commit");
}

#[qs_pair_test]
async fn test_repl_refresh_self_heals_derived_references(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();

    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let mut server_a_txn = server_a.write(ct).await.unwrap();

    let tgroup_uuid = Uuid::new_v4();
    let dyn_uuid = Uuid::new_v4();
    let dangling_mb_uuid = Uuid::new_v4();
    let dangling_mo_uuid = Uuid::new_v4();

    let e_dyn = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Class, EntryClass::DynGroup.to_value()),
        (Attribute::Uuid, Value::Uuid(dyn_uuid)),
        (Attribute::Name, Value::new_iname("test_dyngroup")),
        (Attribute::DynMember, Value::ReferN(dangling_mb_uuid)),
        (
            Attribute::DynGroupFilter,
            Value::JsonFilt(kubidm_proto::internal::Filter::Eq(
                Attribute::Name.to_string(),
                "testgroup".to_string()
            ))
        )
    );

    let e_group = entry_init!(
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Class, EntryClass::MemberOf.to_value()),
        (Attribute::Name, Value::new_iname("testgroup")),
        (Attribute::Uuid, Value::Uuid(tgroup_uuid)),
        (Attribute::MemberOf, Value::ReferN(dangling_mo_uuid))
    );

    assert!(server_a_txn.internal_create(vec![e_dyn, e_group]).is_ok());

    server_a_txn.commit().expect("Failed to commit");

    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();

    assert!(repl_initialise(&mut server_a_txn, &mut server_b_txn).is_ok());

    let dyna = server_b_txn
        .internal_search_uuid(dyn_uuid)
        .expect("Failed to access dyn group on B");

    let dyn_members: std::collections::BTreeSet<Uuid> = dyna
        .get_ava_refer(Attribute::DynMember)
        .cloned()
        .unwrap_or_default();
    assert!(!dyn_members.contains(&dangling_mb_uuid));

    let group = server_b_txn
        .internal_search_uuid(tgroup_uuid)
        .expect("Failed to access group on B");

    let mo_members: std::collections::BTreeSet<Uuid> = group
        .get_ava_refer(Attribute::MemberOf)
        .cloned()
        .unwrap_or_default();
    assert!(!mo_members.contains(&dangling_mo_uuid));

    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

// Kubidm: a dangling reference that is the last value of a required (must) attribute must
// not block replication. It is kept, on every node alike: it resolves to nothing, so it
// grants nothing, and verify reports it until an administrator fixes the entry.

fn repl_approval_policy(uuid: Uuid, name: &str, approver: Uuid) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::ApprovalPolicy.to_value()),
        (Attribute::Uuid, Value::Uuid(uuid)),
        (Attribute::ApprovalPolicyName, Value::new_iname(name)),
        (
            Attribute::ApprovalOperationType,
            Value::new_iutf8n("delete")
        ),
        (Attribute::ApprovalPatternAttr, Value::new_iutf8("any_one")),
        (Attribute::ApprovalTimeout, Value::Uint32(3600)),
        (Attribute::Approver, Value::ReferN(approver))
    )
}

fn repl_group(uuid: Uuid, name: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::Uuid, Value::Uuid(uuid))
    )
}

/// Set `attr` of `uuid` to `target`, bypassing referential integrity, as a bug or an older
/// version could have stored it.
fn repl_inject_reference(
    txn: &mut QueryServerWriteTransaction<'_>,
    uuid: Uuid,
    attr: &Attribute,
    target: Uuid,
) {
    let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)));
    let mut work_set = txn
        .internal_search_writeable(&filt)
        .expect("Failed to search the entry");
    for (_, entry) in work_set.iter_mut() {
        entry.set_ava(attr, [Value::ReferN(target)]);
    }
    txn.internal_apply_writable(work_set)
        .expect("Failed to inject the reference");
}

fn repl_set_approver(txn: &mut QueryServerWriteTransaction<'_>, policy: Uuid, approver: Uuid) {
    txn.internal_modify_uuid(
        policy,
        &ModifyList::new_purge_and_set(Attribute::Approver, Value::ReferN(approver)),
    )
    .expect("Failed to set the approver");
}

/// The policy is live, unchanged and still holds the dangling approver.
fn assert_dangling_approver_kept(
    txn: &mut QueryServerWriteTransaction<'_>,
    policy: Uuid,
    target: Uuid,
) {
    let e = txn
        .internal_search_uuid(policy)
        .expect("the entry must stay live");
    assert!(!e.attribute_equality(Attribute::Class, &EntryClass::Conflict.into()));
    assert!(!e.attribute_equality(Attribute::Class, &EntryClass::Recycled.into()));
    assert_eq!(
        e.get_ava_refer(Attribute::Approver).cloned(),
        Some(std::collections::BTreeSet::from([target]))
    );
}

/// Verify reports exactly this dangling required reference, and nothing else.
async fn assert_verify_reports_dangling(
    server: &QueryServer,
    entry: Uuid,
    attr: &Attribute,
    target: Uuid,
) {
    let results = server.verify().await;
    assert_eq!(results.len(), 1, "{results:?}");
    assert!(
        matches!(
            &results[0],
            Err(ConsistencyError::RefintNotUpheld {
                entry_uuid: Some(e),
                attribute: Some(a),
                missing_target: Some(t),
                ..
            }) if *e == entry && *a == attr.to_string() && *t == target
        ),
        "{results:?}"
    );
}

#[qs_pair_test]
async fn test_repl_refresh_keeps_dangling_required_reference(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let approvers_uuid = Uuid::new_v4();
    let other_uuid = Uuid::new_v4();
    let policy_uuid = Uuid::new_v4();
    let missing_uuid = Uuid::new_v4();

    // On the supplier (A): a policy whose single, required approver dangles.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    server_a_txn
        .internal_create(vec![
            repl_group(approvers_uuid, "testgroup_approvers"),
            repl_group(other_uuid, "testgroup_other"),
            repl_approval_policy(policy_uuid, "test_policy", approvers_uuid),
        ])
        .expect("Failed to create the entries");
    repl_inject_reference(
        &mut server_a_txn,
        policy_uuid,
        &Attribute::Approver,
        missing_uuid,
    );
    server_a_txn.commit().expect("Failed to commit");

    // Refreshing B from A succeeds without a local change (the RUVs are equal): the
    // policy is live with its dangling approver, the rest is present.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_initialise(&mut server_a_txn, &mut server_b_txn)
        .expect("a dangling required reference must not block a refresh");
    assert_dangling_approver_kept(&mut server_b_txn, policy_uuid, missing_uuid);
    assert!(server_b_txn.internal_search_uuid(approvers_uuid).is_ok());
    assert!(server_b_txn.internal_search_uuid(other_uuid).is_ok());
    let policy_a = server_a_txn
        .internal_search_all_uuid(policy_uuid)
        .expect("Unable to access the policy on A");
    let policy_b = server_b_txn
        .internal_search_all_uuid(policy_uuid)
        .expect("Unable to access the policy on B");
    assert_eq!(policy_a, policy_b);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Both nodes report it.
    for server in [server_a, server_b] {
        assert_verify_reports_dangling(server, policy_uuid, &Attribute::Approver, missing_uuid)
            .await;
    }

    // An administrator fixes it on the consumer, and the fix replicates.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_set_approver(&mut server_b_txn, policy_uuid, approvers_uuid);
    server_b_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_b_txn, &mut server_a_txn);
    assert_dangling_approver_kept(&mut server_a_txn, policy_uuid, approvers_uuid);
    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

#[qs_pair_test]
async fn test_repl_increment_keeps_dangling_required_reference(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let mut server_a_txn = server_a.read().await.unwrap();
    assert!(repl_initialise(&mut server_a_txn, &mut server_b_txn)
        .and_then(|_| server_b_txn.commit())
        .is_ok());
    drop(server_a_txn);

    let approvers_uuid = Uuid::new_v4();
    let other_uuid = Uuid::new_v4();
    let policy_uuid = Uuid::new_v4();
    let missing_uuid = Uuid::new_v4();

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    server_a_txn
        .internal_create(vec![
            repl_group(approvers_uuid, "testgroup_approvers"),
            repl_group(other_uuid, "testgroup_other"),
            repl_approval_policy(policy_uuid, "test_policy", approvers_uuid),
        ])
        .expect("Failed to create the entries");
    repl_inject_reference(
        &mut server_a_txn,
        policy_uuid,
        &Attribute::Approver,
        missing_uuid,
    );
    server_a_txn.commit().expect("Failed to commit");

    // The incremental applies, and the policy arrives as it is on A.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    assert_dangling_approver_kept(&mut server_b_txn, policy_uuid, missing_uuid);
    assert!(server_b_txn.internal_search_uuid(approvers_uuid).is_ok());
    assert!(server_b_txn.internal_search_uuid(other_uuid).is_ok());
    let policy_a = server_a_txn
        .internal_search_all_uuid(policy_uuid)
        .expect("Unable to access the policy on A");
    let policy_b = server_b_txn
        .internal_search_all_uuid(policy_uuid)
        .expect("Unable to access the policy on B");
    assert_eq!(policy_a, policy_b);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    assert_verify_reports_dangling(server_b, policy_uuid, &Attribute::Approver, missing_uuid).await;

    // Fixing it on the supplier replicates.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    repl_set_approver(&mut server_a_txn, policy_uuid, approvers_uuid);
    server_a_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    assert_dangling_approver_kept(&mut server_b_txn, policy_uuid, approvers_uuid);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);
}

/// A sets the approver to G2 while B deletes G2. Neither change can be refused, and the
/// result must be the same on both nodes.
#[qs_pair_test]
async fn test_repl_concurrent_delete_of_required_reference_target(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let mut server_a_txn = server_a.read().await.unwrap();
    assert!(repl_initialise(&mut server_a_txn, &mut server_b_txn)
        .and_then(|_| server_b_txn.commit())
        .is_ok());
    drop(server_a_txn);

    let g1_uuid = Uuid::new_v4();
    let g2_uuid = Uuid::new_v4();
    let policy_uuid = Uuid::new_v4();

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    server_a_txn
        .internal_create(vec![
            repl_group(g1_uuid, "testgroup_g1"),
            repl_group(g2_uuid, "testgroup_g2"),
            repl_approval_policy(policy_uuid, "test_policy", g1_uuid),
        ])
        .expect("Failed to create the entries");
    server_a_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // The concurrent changes.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    repl_set_approver(&mut server_a_txn, policy_uuid, g2_uuid);
    server_a_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    server_b_txn
        .internal_delete_uuid(g2_uuid)
        .expect("Failed to delete G2");
    server_b_txn.commit().expect("Failed to commit");

    // A -> B, then B -> A.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    assert_dangling_approver_kept(&mut server_b_txn, policy_uuid, g2_uuid);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_b_txn, &mut server_a_txn);
    assert_dangling_approver_kept(&mut server_a_txn, policy_uuid, g2_uuid);
    assert!(server_a_txn.internal_search_uuid(g2_uuid).is_err());
    let policy_a = server_a_txn
        .internal_search_all_uuid(policy_uuid)
        .expect("Unable to access the policy on A");
    let policy_b = server_b_txn
        .internal_search_all_uuid(policy_uuid)
        .expect("Unable to access the policy on B");
    assert_eq!(policy_a, policy_b);
    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // The reference to the deleted G2 is reported on both nodes.
    for server in [server_a, server_b] {
        assert_verify_reports_dangling(server, policy_uuid, &Attribute::Approver, g2_uuid).await;
    }

    // An administrator fixes it on B, and the fix replicates to A.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_set_approver(&mut server_b_txn, policy_uuid, g1_uuid);
    server_b_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_b_txn, &mut server_a_txn);
    assert_dangling_approver_kept(&mut server_a_txn, policy_uuid, g1_uuid);
    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);
}

/// An access control profile whose receiver group no longer exists grants nothing, and
/// the dangling uuid can not be taken by a new entry to inherit the grant.
#[qs_pair_test]
async fn test_repl_dangling_acp_receiver_grants_nothing(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    let mut server_a_txn = server_a.read().await.unwrap();
    assert!(repl_initialise(&mut server_a_txn, &mut server_b_txn)
        .and_then(|_| server_b_txn.commit())
        .is_ok());
    drop(server_a_txn);

    let receivers_uuid = Uuid::new_v4();
    let person_uuid = Uuid::new_v4();
    let target_uuid = Uuid::new_v4();
    let acp_uuid = Uuid::new_v4();
    let missing_uuid = Uuid::new_v4();

    let mut acp = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (
            Attribute::Class,
            EntryClass::AccessControlProfile.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::AccessControlReceiverGroup.to_value()
        ),
        (
            Attribute::Class,
            EntryClass::AccessControlTargetScope.to_value()
        ),
        (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
        (Attribute::Name, Value::new_iname("test_dangling_acp")),
        (Attribute::Uuid, Value::Uuid(acp_uuid)),
        (Attribute::AcpReceiverGroup, Value::ReferN(receivers_uuid)),
        (
            Attribute::AcpTargetScope,
            Value::new_json_filter_s(
                "{\"eq\":[\"uuid\",\"TARGET\"]}"
                    .replace("TARGET", &target_uuid.to_string())
                    .as_str()
            )
            .expect("filter")
        )
    );
    for attr in [
        Attribute::Name,
        Attribute::Uuid,
        Attribute::Class,
        Attribute::Description,
    ] {
        acp.add_ava(Attribute::AcpSearchAttr, Value::new_iutf8n(attr.as_str()));
    }

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    server_a_txn
        .internal_create(vec![
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::Person.to_value()),
                (Attribute::Name, Value::new_iname("testperson_acp")),
                (Attribute::Uuid, Value::Uuid(person_uuid)),
                (Attribute::DisplayName, Value::new_utf8s("testperson_acp"))
            ),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("testgroup_receivers")),
                (Attribute::Uuid, Value::Uuid(receivers_uuid)),
                (Attribute::Member, Value::ReferN(person_uuid))
            ),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("testgroup_acp_target")),
                (Attribute::Uuid, Value::Uuid(target_uuid)),
                (Attribute::Description, Value::new_utf8s("acp_secret"))
            ),
            acp,
        ])
        .expect("Failed to create the entries");
    server_a_txn.commit().expect("Failed to commit");

    // The filter is on an attribute only this profile lets the person search.
    let target_filter = || {
        filter!(f_and!([
            f_eq(Attribute::Uuid, PartialValue::Uuid(target_uuid)),
            f_eq(
                Attribute::Description,
                PartialValue::new_utf8s("acp_secret")
            )
        ]))
    };
    let person_finds_target = |txn: &mut QueryServerWriteTransaction<'_>| {
        let person = txn
            .internal_search_uuid(person_uuid)
            .expect("Unable to access the person");
        let se = SearchEvent::new_impersonate_entry(person, target_filter());
        txn.search(&se).expect("search failed").len()
    };

    // Control: through the receiver group, the person finds the target.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    assert_eq!(person_finds_target(&mut server_a_txn), 1);
    // The receiver now dangles.
    repl_inject_reference(
        &mut server_a_txn,
        acp_uuid,
        &Attribute::AcpReceiverGroup,
        missing_uuid,
    );
    server_a_txn.commit().expect("Failed to commit");

    // B refreshes from A and keeps the profile with its dangling receiver.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_initialise(&mut server_a_txn, &mut server_b_txn).expect("Failed to refresh B");
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    for server in [server_a, server_b] {
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        let acp = txn
            .internal_search_uuid(acp_uuid)
            .expect("the profile stays live");
        assert!(acp.attribute_equality(
            Attribute::AcpReceiverGroup,
            &PartialValue::Refer(missing_uuid)
        ));
        assert_eq!(
            person_finds_target(&mut txn),
            0,
            "a dangling receiver grants nothing"
        );

        // An administrator may not create an entry with the dangling uuid, which would
        // receive the profile.
        let idm_admin = txn
            .internal_search_uuid(UUID_IDM_ADMIN)
            .expect("Unable to access idm_admin");
        let ce = CreateEvent::new_impersonate_identity(
            Identity::from_impersonate_entry_readwrite(idm_admin),
            vec![repl_group(missing_uuid, "testgroup_reused")],
        );
        assert!(matches!(
            txn.create(&ce),
            Err(OperationError::Plugin(PluginError::ReferentialIntegrity(_)))
        ));
        drop(txn);

        // Neither may an internal create, which is how a sync connector creates its entries.
        // A fresh transaction: the refused create above leaves its candidate in this one.
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        let r = txn.internal_create(vec![repl_group(missing_uuid, "testgroup_reused_internal")]);
        assert!(
            matches!(
                r,
                Err(OperationError::Plugin(PluginError::ReferentialIntegrity(_)))
            ),
            "{r:?}"
        );
        drop(txn);

        assert_verify_reports_dangling(
            server,
            acp_uuid,
            &Attribute::AcpReceiverGroup,
            missing_uuid,
        )
        .await;
    }

    // Fix it on A and replicate, so that both nodes verify at the end of the test.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    server_a_txn
        .internal_modify_uuid(
            acp_uuid,
            &ModifyList::new_purge_and_set(
                Attribute::AcpReceiverGroup,
                Value::ReferN(receivers_uuid),
            ),
        )
        .expect("Failed to fix the profile");
    server_a_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Access control profiles reload on commit: the fixed receiver grants again.
    for server in [server_a, server_b] {
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        assert_eq!(person_finds_target(&mut txn), 1);
    }
}

/// Set `attr` of `uuid` to all of `targets`, bypassing referential integrity.
fn repl_inject_references(
    txn: &mut QueryServerWriteTransaction<'_>,
    uuid: Uuid,
    attr: &Attribute,
    targets: &[Uuid],
) {
    let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)));
    let mut work_set = txn
        .internal_search_writeable(&filt)
        .expect("Failed to search the entry");
    for (_, entry) in work_set.iter_mut() {
        entry.set_ava(attr, targets.iter().map(|u| Value::ReferN(*u)));
    }
    txn.internal_apply_writable(work_set)
        .expect("Failed to inject the references");
}

/// Refresh B from A, and return the approvers and the backup approvers of the policy on B.
async fn repl_refresh_b_policy_refs(
    server_a: &QueryServer,
    server_b: &QueryServer,
    policy_uuid: Uuid,
) -> (
    Option<std::collections::BTreeSet<Uuid>>,
    Option<std::collections::BTreeSet<Uuid>>,
) {
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    // The refresh rewrites the entries that lose a reference, so the RUVs differ after it.
    let refresh_context = server_a_txn
        .supplier_provide_refresh()
        .expect("Failed to provide the refresh");
    server_b_txn
        .consumer_apply_refresh(refresh_context)
        .expect("Failed to refresh B");
    let policy = server_b_txn
        .internal_search_uuid(policy_uuid)
        .expect("the policy must stay live");
    let refs = (
        policy.get_ava_refer(Attribute::Approver).cloned(),
        policy.get_ava_refer(Attribute::BackupApprover).cloned(),
    );
    server_b_txn.commit().expect("Failed to commit");
    refs
}

/// Only the last value of a required reference is kept: with a live value next to the
/// dangling one, the dangling value is removed as before.
#[qs_pair_test]
async fn test_repl_refresh_removes_dangling_required_reference_with_live_value(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let approvers_uuid = Uuid::new_v4();
    let policy_uuid = Uuid::new_v4();
    let missing_uuid = Uuid::new_v4();

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    server_a_txn
        .internal_create(vec![
            repl_group(approvers_uuid, "testgroup_approvers"),
            repl_approval_policy(policy_uuid, "test_policy", approvers_uuid),
        ])
        .expect("Failed to create the entries");
    repl_inject_references(
        &mut server_a_txn,
        policy_uuid,
        &Attribute::Approver,
        &[approvers_uuid, missing_uuid],
    );
    server_a_txn.commit().expect("Failed to commit");

    let (approver, _) = repl_refresh_b_policy_refs(server_a, server_b, policy_uuid).await;
    assert_eq!(
        approver,
        Some(std::collections::BTreeSet::from([approvers_uuid])),
        "the dangling value goes, the live one stays"
    );

    // A still holds the dangling value, which verify reports. Fix it so that the nodes verify.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    repl_set_approver(&mut server_a_txn, policy_uuid, approvers_uuid);
    server_a_txn.commit().expect("Failed to commit");
}

/// A dangling optional reference is removed even when a required one on the same entry
/// is dangling and kept.
#[qs_pair_test]
async fn test_repl_refresh_drops_optional_dangling_keeps_required(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let approvers_uuid = Uuid::new_v4();
    let policy_uuid = Uuid::new_v4();
    let missing_uuid = Uuid::new_v4();
    let missing_backup_uuid = Uuid::new_v4();

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    server_a_txn
        .internal_create(vec![
            repl_group(approvers_uuid, "testgroup_approvers"),
            repl_approval_policy(policy_uuid, "test_policy", approvers_uuid),
        ])
        .expect("Failed to create the entries");
    repl_inject_reference(
        &mut server_a_txn,
        policy_uuid,
        &Attribute::Approver,
        missing_uuid,
    );
    repl_inject_reference(
        &mut server_a_txn,
        policy_uuid,
        &Attribute::BackupApprover,
        missing_backup_uuid,
    );
    server_a_txn.commit().expect("Failed to commit");

    let (approver, backup) = repl_refresh_b_policy_refs(server_a, server_b, policy_uuid).await;
    assert_eq!(
        approver,
        Some(std::collections::BTreeSet::from([missing_uuid])),
        "the required reference is kept"
    );
    assert_eq!(backup, None, "the optional reference is removed");

    // Fix the policy on A and replicate it, so that the nodes verify.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    repl_set_approver(&mut server_a_txn, policy_uuid, approvers_uuid);
    server_a_txn
        .internal_modify_uuid(
            policy_uuid,
            &ModifyList::new_purge(Attribute::BackupApprover),
        )
        .expect("Failed to purge the backup approvers");
    server_a_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    server_b_txn.commit().expect("Failed to commit");
}

/// Refreshing the original supplier back from its consumer keeps the entry as it is, and
/// it stays live: the recycle bin purge has nothing of it to tombstone. This is the case
/// where a local quarantine leaked and deleted the entry on every node.
#[qs_pair_test]
async fn test_repl_reverse_refresh_keeps_dangling_required_reference(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let approvers_uuid = Uuid::new_v4();
    let policy_uuid = Uuid::new_v4();
    let missing_uuid = Uuid::new_v4();

    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    server_a_txn
        .internal_create(vec![
            repl_group(approvers_uuid, "testgroup_approvers"),
            repl_approval_policy(policy_uuid, "test_policy", approvers_uuid),
        ])
        .expect("Failed to create the entries");
    repl_inject_reference(
        &mut server_a_txn,
        policy_uuid,
        &Attribute::Approver,
        missing_uuid,
    );
    server_a_txn.commit().expect("Failed to commit");

    // B refreshes from A.
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_initialise(&mut server_a_txn, &mut server_b_txn).expect("Failed to refresh B");
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // A fixes the holder locally (the target can not be created again: it is the target of
    // a dangling required reference), then refreshes from B, which replaces its content.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    repl_set_approver(&mut server_a_txn, policy_uuid, approvers_uuid);
    server_a_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.read().await.unwrap();
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    repl_initialise(&mut server_b_txn, &mut server_a_txn).expect("Failed to refresh A");
    assert_dangling_approver_kept(&mut server_a_txn, policy_uuid, missing_uuid);
    let policy_a = server_a_txn
        .internal_search_all_uuid(policy_uuid)
        .expect("Unable to access the policy on A");
    let policy_b = server_b_txn
        .internal_search_all_uuid(policy_uuid)
        .expect("Unable to access the policy on B");
    assert_eq!(policy_a, policy_b);
    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    // The purge of the recycle bin, past its age, leaves the policy live.
    let ct = duration_from_epoch_now() + Duration::from_secs(RECYCLEBIN_MAX_AGE + 60);
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    assert!(server_a_txn.purge_recycled().is_ok());
    assert_dangling_approver_kept(&mut server_a_txn, policy_uuid, missing_uuid);
    // Fix it so that both nodes verify at the end of the test.
    repl_set_approver(&mut server_a_txn, policy_uuid, approvers_uuid);
    server_a_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    assert_dangling_approver_kept(&mut server_b_txn, policy_uuid, approvers_uuid);
    server_b_txn.commit().expect("Failed to commit");
}

/// A replication refresh replaces the whole database and its server uuid. With WAL
/// archiving enabled on the consumer, the archive must follow it: the segment of the old
/// identity is closed under it, and the change waits on disk for the archive index, which
/// records it as a boundary recovery never replays across.
#[tokio::test]
async fn test_repl_refresh_with_wal_archive_changes_the_archive_identity() {
    use crate::be::{Backend, BackendConfig};
    use crate::repl::wal::{list_segments, read_pending_events, WalServerUuidChange};
    use crate::schema::Schema;
    use kubidm_proto::backup::WalArchiveConfig;

    sketching::test_init();
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let wal_dir = dir.path().join("wal");

    let new_backend = |name: &'static str, wal: Option<WalArchiveConfig>| {
        let schema = Schema::new().expect("Failed to init schema");
        let idxmeta = {
            let schema_txn = schema.write();
            schema_txn.reload_idxmeta()
        };
        let be = Backend::new(
            BackendConfig::new_test(name).with_wal_archive(wal),
            idxmeta,
            false,
        )
        .expect("Failed to init BE");
        (be, schema)
    };

    let (be_a, schema_a) = new_backend("db_a", None);
    let server_a = QueryServer::new(be_a, schema_a, "example.com".to_string(), Duration::ZERO)
        .expect("Failed to setup Query Server");
    let (be_b, schema_b) = new_backend(
        "db_b",
        Some(WalArchiveConfig {
            enabled: true,
            local_path: Some(wal_dir.clone()),
            ..WalArchiveConfig::default()
        }),
    );
    let archiver = be_b.wal_archiver().expect("WAL archiving must be enabled");
    let server_b = QueryServer::new(be_b, schema_b, "example.com".to_string(), Duration::ZERO)
        .expect("Failed to setup Query Server");
    for server in [&server_a, &server_b] {
        server
            .initialise_helper(duration_from_epoch_now(), DOMAIN_TGT_LEVEL)
            .await
            .expect("init failed!");
    }

    let old_uuid = archiver.lock().expect("lock").server_uuid();
    assert!(archiver.lock().expect("lock").has_pending_records());

    // B refreshes from A.
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let mut server_a_txn = server_a.read().await.unwrap();
    assert!(repl_initialise(&mut server_a_txn, &mut server_b_txn)
        .and_then(|_| server_b_txn.commit())
        .is_ok());
    drop(server_a_txn);

    let new_uuid = server_b
        .write(duration_from_epoch_now())
        .await
        .unwrap()
        .get_server_uuid();
    assert_ne!(new_uuid, old_uuid);

    let mut archiver = archiver.lock().expect("lock");
    assert_eq!(archiver.server_uuid(), new_uuid);
    let changes = read_pending_events(&wal_dir).server_uuid_changes;
    assert_eq!(changes.len(), 1);
    let WalServerUuidChange { from, to, .. } = changes[0];
    assert_eq!((from, to), (old_uuid, new_uuid));
    assert_eq!(archiver.pending_events().server_uuid_changes, changes);

    // What the server wrote before the refresh is in a segment of the old identity, the
    // refresh and what follows in segments of the new one.
    archiver.flush_current_segment().expect("flush");
    let owners: Vec<Uuid> = list_segments(&wal_dir)
        .expect("list")
        .iter()
        .map(|segment| segment.server_uuid)
        .collect();
    assert_eq!(owners, vec![old_uuid, new_uuid]);
}

// Kubidm: OAuth2 federation providers over replication.

fn repl_federation_entry(uuid: Uuid, name: &str, link_policy: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::OAuth2Federation.to_value()),
        (Attribute::Uuid, Value::Uuid(uuid)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::OAuth2ClientId, Value::new_utf8s("client_id")),
        (Attribute::OAuth2ClientSecret, Value::new_utf8s("secret")),
        (
            Attribute::OAuth2Issuer,
            Value::Url(Url::parse("https://idp.example.com").unwrap())
        ),
        (
            Attribute::OAuth2AuthorisationEndpoint,
            Value::Url(Url::parse("https://idp.example.com/authorise").unwrap())
        ),
        (
            Attribute::OAuth2TokenEndpoint,
            Value::Url(Url::parse("https://idp.example.com/token").unwrap())
        ),
        (
            Attribute::OAuth2TokenIntrospectEndpoint,
            Value::Url(Url::parse("https://idp.example.com/introspect").unwrap())
        ),
        // Only "manual" is valid, so any other value makes the provider invalid while
        // the entry stays schema valid.
        (Attribute::OAuth2LinkPolicy, Value::new_iutf8(link_policy))
    )
}

/// Write to `server` directly (no IDM layer reload), as an older version or another
/// node would have.
async fn repl_qs_write<F>(server: &QueryServer, ct: Duration, f: F)
where
    F: FnOnce(&mut QueryServerWriteTransaction<'_>),
{
    let mut txn = server.write(ct).await.unwrap();
    f(&mut txn);
    txn.commit().expect("failed to commit");
}

/// Apply the changes of `from` to the IDM server `to` and commit through the IDM
/// layer, so that the post commit reloads run as on a real consumer.
async fn repl_incremental_idm(from: &QueryServer, to: &IdmServer, ct: Duration) {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.proxy_write(ct).await.unwrap();
    repl_incremental(&mut from_txn, &mut to_txn.qs_write);
    to_txn
        .commit()
        .expect("failed to commit replicated changes");
}

/// Kubidm: incremental replication of an OAuth2 federation create, modify and delete
/// reloads the client providers on the consumer, without a restart.
#[qs_pair_test]
async fn test_repl_increment_oauth2_federation_reload(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let (idms_a, _idms_a_delayed, _idms_a_audit) = IdmServer::new(
        server_a.clone(),
        &Url::parse("https://idm.example.com").unwrap(),
        true,
        ct,
    )
    .await
    .expect("failed to start the consumer idm server");

    let fed_uuid = Uuid::new_v4();
    repl_qs_write(server_b, ct, |txn| {
        txn.internal_create(vec![repl_federation_entry(
            fed_uuid,
            "repl_federation",
            "manual",
        )])
        .expect("failed to create federation");
    })
    .await;

    repl_incremental_idm(server_b, &idms_a, ct).await;
    {
        let idms_prox_read = idms_a.proxy_write(ct).await.unwrap();
        let provider = idms_prox_read
            .oauth2_client_providers
            .get(&fed_uuid)
            .expect("replicated federation not loaded on the consumer");
        assert_eq!(provider.client_basic_secret, "secret");
    }

    // Rotate the secret.
    repl_qs_write(server_b, ct, |txn| {
        txn.internal_modify_uuid(
            fed_uuid,
            &ModifyList::new_purge_and_set(
                Attribute::OAuth2ClientSecret,
                Value::new_utf8s("rotated"),
            ),
        )
        .expect("failed to rotate the federation secret");
    })
    .await;

    repl_incremental_idm(server_b, &idms_a, ct).await;
    {
        let idms_prox_read = idms_a.proxy_write(ct).await.unwrap();
        assert_eq!(
            idms_prox_read
                .oauth2_client_providers
                .get(&fed_uuid)
                .map(|p| p.client_basic_secret.as_str()),
            Some("rotated")
        );
    }

    // Delete it.
    repl_qs_write(server_b, ct, |txn| {
        txn.internal_delete_uuid(fed_uuid)
            .expect("failed to delete the federation");
    })
    .await;

    repl_incremental_idm(server_b, &idms_a, ct).await;
    {
        let idms_prox_read = idms_a.proxy_write(ct).await.unwrap();
        assert!(idms_prox_read
            .oauth2_client_providers
            .get(&fed_uuid)
            .is_none());
    }
}

/// Kubidm: an invalid OAuth2 provider stored on the supplier does not block a refresh
/// or incremental replication. The consumer skips it and loads the valid ones.
#[qs_pair_test]
async fn test_repl_oauth2_federation_invalid_does_not_block(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let good_uuid = Uuid::new_v4();
    let bad_uuid = Uuid::new_v4();

    repl_qs_write(server_b, ct, |txn| {
        txn.internal_create(vec![
            repl_federation_entry(good_uuid, "good_federation", "manual"),
            repl_federation_entry(bad_uuid, "bad_federation", "auto"),
        ])
        .expect("the entries are schema valid");
    })
    .await;

    let (idms_a, _idms_a_delayed, _idms_a_audit) = IdmServer::new(
        server_a.clone(),
        &Url::parse("https://idm.example.com").unwrap(),
        true,
        ct,
    )
    .await
    .expect("failed to start the consumer idm server");

    // A refresh marks every entry as changed, including the invalid provider.
    {
        let mut server_b_txn = server_b.read().await.unwrap();
        let mut idms_prox_write = idms_a.proxy_write(ct).await.unwrap();
        repl_initialise(&mut server_b_txn, &mut idms_prox_write.qs_write)
            .expect("failed to apply the refresh");
        idms_prox_write
            .commit()
            .expect("an invalid replicated provider must not block a refresh");
    }

    {
        let idms_prox_read = idms_a.proxy_write(ct).await.unwrap();
        assert!(idms_prox_read
            .oauth2_client_providers
            .get(&good_uuid)
            .is_some());
        assert!(idms_prox_read
            .oauth2_client_providers
            .get(&bad_uuid)
            .is_none());
    }

    // Incremental replication of a newly invalid provider is skipped as well.
    repl_qs_write(server_b, ct, |txn| {
        txn.internal_modify_uuid(
            good_uuid,
            &ModifyList::new_purge_and_set(
                Attribute::OAuth2LinkPolicy,
                Value::new_iutf8("admin_approval"),
            ),
        )
        .expect("the entry is schema valid");
    })
    .await;

    repl_incremental_idm(server_b, &idms_a, ct).await;
    {
        let idms_prox_read = idms_a.proxy_write(ct).await.unwrap();
        assert!(idms_prox_read
            .oauth2_client_providers
            .get(&good_uuid)
            .is_none());
    }
}

/// Kubidm: released versions accepted a `max_grant_duration` of 0. A group that holds it
/// must replicate (incrementally and through a refresh) like any other, and stay modifiable
/// on the consumer: only writing 0 anew is rejected.
#[qs_pair_test]
async fn test_repl_max_grant_duration_zero_replicates(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // On B, a group with a cap of 0 as a released version stored it.
    let g_uuid = Uuid::new_v4();
    let m_uuid = Uuid::new_v4();
    let mut server_b_txn = server_b.write(ct).await.unwrap();
    server_b_txn
        .internal_create(vec![
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
                (Attribute::Name, Value::new_iname("testgroup_zero_cap")),
                (Attribute::Uuid, Value::Uuid(g_uuid))
            ),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (
                    Attribute::Name,
                    Value::new_iname("testgroup_zero_cap_member")
                ),
                (Attribute::Uuid, Value::Uuid(m_uuid))
            ),
        ])
        .expect("create");
    let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(g_uuid)));
    let mut work_set = server_b_txn.internal_search_writeable(&filt).unwrap();
    for (_, entry) in work_set.iter_mut() {
        entry.set_ava(&Attribute::MaxGrantDuration, [Value::Uint32(0)]);
    }
    server_b_txn
        .internal_apply_writable(work_set)
        .expect("plant 0");
    server_b_txn.commit().expect("commit");

    // Incremental B -> A: the group arrives as is, not as a conflict.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    repl_incremental(&mut server_b_txn, &mut server_a_txn);
    let group = server_a_txn
        .internal_search_uuid(g_uuid)
        .expect("group on A");
    assert!(!group.attribute_equality(Attribute::Class, &EntryClass::Conflict.into()));
    assert_eq!(
        group.get_ava_single_uint32(Attribute::MaxGrantDuration),
        Some(0)
    );

    // It can be modified on A.
    server_a_txn
        .internal_modify_uuid(
            g_uuid,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(m_uuid)),
        )
        .expect("add a member on A");
    server_a_txn.commit().expect("commit");
    drop(server_b_txn);

    // A refresh of A from B carries it too.
    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn).is_ok());
    assert_eq!(
        server_a_txn
            .internal_search_uuid(g_uuid)
            .expect("group on A")
            .get_ava_single_uint32(Attribute::MaxGrantDuration),
        Some(0)
    );
    server_a_txn.commit().expect("commit");
}

/// Kubidm: delegations granted at the same time on two replicas. Different ones are both
/// kept, and the receivers of each are excluded from the targets of the other on both
/// replicas, although neither grant could see the other. The same one granted twice is a
/// name conflict: neither copy survives, so it grants nothing until it is granted again.
/// An unsafe change made while the other replica grants is applied, and reported as drift.
#[qs_pair_test]
async fn test_repl_increment_concurrent_delegation_grants(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    let person = |uuid: Uuid, name: &str| {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::DisplayName, Value::new_utf8s(name)),
            (Attribute::Uuid, Value::Uuid(uuid))
        )
    };
    let group = |uuid: Uuid, name: &str, members: &[Uuid]| {
        let mut entry = repl_group(uuid, name);
        for member in members {
            entry.add_ava(Attribute::Member, Value::ReferN(*member));
        }
        entry
    };
    async fn sync_both_ways(server_a: &QueryServer, server_b: &QueryServer) {
        for (from, to) in [(server_a, server_b), (server_b, server_a)] {
            let mut from_txn = from.read().await.unwrap();
            let mut to_txn = to.write(duration_from_epoch_now()).await.unwrap();
            repl_incremental(&mut from_txn, &mut to_txn);
            to_txn.commit().expect("Failed to commit");
        }
    }
    // Can `helper` set the display name of `target`, as user_admin may?
    async fn can_administer(server: &QueryServer, helper: Uuid, target: Uuid) -> bool {
        let mut txn = server.write(duration_from_epoch_now()).await.unwrap();
        let helper =
            Identity::from_impersonate_entry_readwrite(txn.internal_search_uuid(helper).unwrap());
        let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(target)));
        let modlist =
            ModifyList::new_purge_and_set(Attribute::DisplayName, Value::new_utf8s("delegated"));
        txn.impersonate_modify(&filter, &filter, &modlist, &helper)
            .is_ok()
    }

    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    let [helper_a, helper_b, target, receivers_a, receivers_b, scope] =
        std::array::from_fn(|_| Uuid::new_v4());
    let internal = Identity::from_internal();
    repl_qs_write(server_a, duration_from_epoch_now(), |txn| {
        txn.internal_create(vec![
            person(helper_a, "helper_a"),
            person(helper_b, "helper_b"),
            person(target, "target"),
            group(receivers_a, "receivers_a", &[helper_a]),
            group(receivers_b, "receivers_b", &[helper_b]),
            // The scope of both delegations holds the receivers of both.
            group(scope, "scope", &[target, helper_a, helper_b]),
        ])
        .expect("Failed to create entries");
    })
    .await;
    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    // Concurrent, different grants.
    for (server, receivers) in [(server_a, "receivers_a"), (server_b, "receivers_b")] {
        repl_qs_write(server, duration_from_epoch_now(), |txn| {
            txn.delegation_grant(&internal, "user_admin", receivers, "scope", None)
                .expect("Failed to grant");
        })
        .await;
    }
    // Before replication, each replica only knows the receivers of its own grant.
    assert!(can_administer(server_a, helper_a, helper_b).await);
    assert!(can_administer(server_b, helper_b, helper_a).await);

    sync_both_ways(server_a, server_b).await;

    for server in [server_a, server_b] {
        let mut txn = server.read().await.unwrap();
        let grants = txn.delegation_list(&internal).expect("Failed to list");
        assert_eq!(grants.len(), 2);
        assert!(grants.iter().all(|grant| grant.drift.is_empty()));
        drop(txn);
        for (helper, other) in [(helper_a, helper_b), (helper_b, helper_a)] {
            assert!(can_administer(server, helper, target).await);
            assert!(!can_administer(server, helper, other).await);
        }
    }

    // Concurrent grants of the same delegation.
    for server in [server_a, server_b] {
        repl_qs_write(server, duration_from_epoch_now(), |txn| {
            txn.delegation_grant(&internal, "helpdesk", "receivers_a", "scope", None)
                .expect("Failed to grant");
        })
        .await;
    }
    sync_both_ways(server_a, server_b).await;
    for server in [server_a, server_b] {
        let mut txn = server.read().await.unwrap();
        let grants = txn.delegation_list(&internal).expect("Failed to list");
        assert_eq!(grants.len(), 2, "{grants:?}");
        assert!(grants
            .iter()
            .all(|grant| grant.template.as_deref() == Some("user_admin")));
    }
    // It can be granted again. Meanwhile, the other replica gives the scope an entry
    // manager that would refuse the grant.
    repl_qs_write(server_a, duration_from_epoch_now(), |txn| {
        for grant in txn.delegation_list(&internal).expect("Failed to list") {
            txn.delegation_revoke(&internal, &grant.name)
                .expect("Failed to revoke");
        }
    })
    .await;
    sync_both_ways(server_a, server_b).await;
    repl_qs_write(server_a, duration_from_epoch_now(), |txn| {
        txn.delegation_grant(&internal, "helpdesk", "receivers_a", "scope", None)
            .expect("Failed to grant again");
    })
    .await;
    repl_qs_write(server_b, duration_from_epoch_now(), |txn| {
        // As a user, so that the check for later changes runs: there is no delegation here.
        let admin = Identity::from_impersonate_entry_readwrite(
            txn.internal_search_uuid(UUID_ADMIN).unwrap(),
        );
        let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(scope)));
        let modlist =
            ModifyList::new_purge_and_set(Attribute::EntryManagedBy, Value::Refer(target));
        txn.impersonate_modify(&filter, &filter, &modlist, &admin)
            .expect("Failed to set the entry manager");
    })
    .await;
    sync_both_ways(server_a, server_b).await;
    for server in [server_a, server_b] {
        let mut txn = server.read().await.unwrap();
        let grants = txn.delegation_list(&internal).expect("Failed to list");
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].drift.len(), 1, "{:?}", grants[0].drift);
        assert!(grants[0].drift[0].contains("entry manager"));
    }
}

/// Kubidm: two approvers decide on the same approval request on different replicas within
/// one replication interval. Both decisions reach both replicas (whichever direction
/// replicates first), and the state recomputed from them is the same on both replicas,
/// although neither replica stored it.
#[qs_pair_test]
async fn test_repl_increment_approval_decisions_union(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    use kubidm_proto::v1::{
        ApprovalDecisionAction, ApprovalDecisionRequest, ApprovalOperationType, ApprovalPattern,
        ApprovalPolicyCreateRequest, ApprovalRequestState,
    };

    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    assert!(repl_initialise(&mut server_b_txn, &mut server_a_txn)
        .and_then(|_| server_a_txn.commit())
        .is_ok());
    drop(server_b_txn);

    // A policy needing both of two persons, and a request from anonymous.
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let idm_admin = Identity::from_impersonate_entry_readwrite(
        server_a_txn.internal_search_uuid(UUID_IDM_ADMIN).unwrap(),
    );
    let approver_one = Uuid::new_v4();
    let approver_two = Uuid::new_v4();
    for (uuid, name) in [
        (approver_one, "approver_one"),
        (approver_two, "approver_two"),
    ] {
        server_a_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::Person.to_value()),
                (Attribute::Name, Value::new_iname(name)),
                (Attribute::DisplayName, Value::new_utf8s(name)),
                (Attribute::Uuid, Value::Uuid(uuid))
            )])
            .expect("failed to create approver");
    }
    // Approvers must be high privilege.
    server_a_txn
        .internal_modify_uuid(
            UUID_IDM_HIGH_PRIVILEGE,
            &ModifyList::new_list(vec![
                Modify::Present(Attribute::Member, Value::ReferN(approver_one)),
                Modify::Present(Attribute::Member, Value::ReferN(approver_two)),
            ]),
        )
        .expect("make the approvers high privilege");
    let anon = Identity::from_impersonate_entry_readwrite(
        server_a_txn.internal_search_uuid(UUID_ANONYMOUS).unwrap(),
    );
    server_a_txn
        .approval_policy_create(
            &idm_admin,
            &ApprovalPolicyCreateRequest {
                name: "repl_policy".to_string(),
                description: None,
                operation_types: vec![ApprovalOperationType::SchemaModify],
                approvers: vec![approver_one, approver_two],
                backup_approvers: vec![],
                pattern: ApprovalPattern::All,
                timeout_seconds: 3600,
                escalation_timeout_seconds: None,
                target_groups: vec![],
            },
        )
        .expect("failed to create approval policy");
    let request_uuid = server_a_txn
        .approval_request_create(
            &anon,
            "repl_policy",
            &ApprovalOperationType::SchemaModify,
            UUID_IDM_ADMINS,
            &BTreeMap::new(),
            ct,
        )
        .expect("failed to create approval request");
    server_a_txn.commit().expect("Failed to commit");

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    let approve = || ApprovalDecisionRequest {
        action: ApprovalDecisionAction::Approve,
        comment: None,
    };

    // One approves on A, the other on B, before either replicates.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let one = Identity::from_impersonate_entry_readwrite(
        server_a_txn.internal_search_uuid(approver_one).unwrap(),
    );
    server_a_txn
        .approval_request_decision(&one, request_uuid, approve(), ct)
        .expect("failed to approve on A");
    server_a_txn.commit().expect("Failed to commit");

    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    let two = Identity::from_impersonate_entry_readwrite(
        server_b_txn.internal_search_uuid(approver_two).unwrap(),
    );
    server_b_txn
        .approval_request_decision(&two, request_uuid, approve(), ct)
        .expect("failed to approve on B");
    server_b_txn.commit().expect("Failed to commit");

    // B -> A, then A -> B.
    let mut server_a_txn = server_a.write(duration_from_epoch_now()).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    repl_incremental(&mut server_b_txn, &mut server_a_txn);
    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    let mut server_a_txn = server_a.read().await.unwrap();
    let mut server_b_txn = server_b.write(duration_from_epoch_now()).await.unwrap();
    repl_incremental(&mut server_a_txn, &mut server_b_txn);
    server_b_txn.commit().expect("Failed to commit");
    drop(server_a_txn);

    for (name, server) in [("A", server_a), ("B", server_b)] {
        let mut txn = server.read().await.unwrap();
        let records = txn
            .internal_search(filter!(f_and!([
                f_eq(Attribute::Class, EntryClass::ApprovalDecisionRecord.into()),
                f_eq(
                    Attribute::ApprovalRecordRequest,
                    PartialValue::Refer(request_uuid)
                )
            ])))
            .expect("failed to search decision records");
        assert_eq!(
            records.len(),
            2,
            "a concurrent decision was lost in replication on {name}"
        );
        let entry = txn.internal_search_uuid(request_uuid).unwrap();
        // Neither replica saw both decisions when deciding, so neither stored "approved".
        assert_eq!(
            entry.get_ava_single_iutf8(Attribute::ApprovalState),
            Some("pending")
        );
        let request = txn
            .approval_request_get(&Identity::from_internal(), request_uuid)
            .expect("failed to read approval request");
        assert_eq!(request.state, ApprovalRequestState::Approved);
        assert_eq!(request.decisions.len(), 2);
    }
}

// Kubidm: regression tests for #708. Sessions, keys and audit messages are merged when they
// changed on two replicas, and the result can be a value that no other replica has.
//
// The invariant: a merge that adds content is a new change by the server that merged. It must
// never keep a change id that another replica has already seen.
//
// If a test_repl_merge_* test fails, do not adapt the test: replicas can silently and permanently
// disagree again, and a revoked session or key stays valid on one of them. An upstream sync that
// resolved a conflict in entry.rs, consumer.rs or valueset/session.rs is a likely cause. See
// "Merged Attributes and Change Identifiers" in
// book/src/developers/designs/replication_design_and_notes.md.

/// Which replica pulls first after both were changed.
#[derive(Debug, Clone, Copy)]
enum FirstPull {
    /// B pulls from A, then A from B.
    BFromA,
    /// A pulls from B, then B from A.
    AFromB,
}

/// `to` pulls once from `from`, like the replication task does, and commits. Returns false if
/// there was nothing to pull.
async fn repl_pull(from: &QueryServer, to: &QueryServer, ct: Duration) -> bool {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();

    let state = to_txn
        .consumer_get_state()
        .expect("Unable to access RUV range");
    let changes = from_txn
        .supplier_provide_changes(state)
        .expect("Unable to generate supplier changes");

    let changed = match &changes {
        ReplIncrementalContext::NoChangesAvailable => false,
        ReplIncrementalContext::V1 { .. } => true,
        _ => panic!("incremental replication is not possible: {changes:?}"),
    };

    assert!(matches!(
        to_txn
            .consumer_apply_changes(changes)
            .expect("Unable to apply changes to consumer."),
        ConsumerState::Ok
    ));
    to_txn.commit().expect("Failed to commit");
    changed
}

/// Every replica pulls from every other one until there is nothing left to pull. Panics if the
/// replicas keep exchanging changes.
async fn repl_settle(servers: &[&QueryServer], ct: Duration) {
    // Each round has every pair of replicas pull in both directions.
    let max_rounds = servers.len() + 2;
    for _ in 0..max_rounds {
        let mut changed = false;
        for (i, to) in servers.iter().enumerate() {
            for (j, from) in servers.iter().enumerate() {
                if i != j {
                    changed |= repl_pull(from, to, ct).await;
                }
            }
        }
        if !changed {
            return;
        }
    }
    panic!("replication did not reach a fixed point in {max_rounds} rounds");
}

/// Replicate A and B in the given order, until there is nothing left to pull.
async fn repl_settle_pair(a: &QueryServer, b: &QueryServer, first: FirstPull, ct: Duration) {
    match first {
        FirstPull::BFromA => assert!(repl_pull(a, b, ct).await),
        FirstPull::AFromB => assert!(repl_pull(b, a, ct).await),
    }
    match first {
        FirstPull::BFromA => repl_settle(&[a, b], ct).await,
        FirstPull::AFromB => repl_settle(&[b, a], ct).await,
    }
}

async fn repl_entry(server: &QueryServer, uuid: Uuid) -> std::sync::Arc<EntrySealedCommitted> {
    server
        .read()
        .await
        .unwrap()
        .internal_search_all_uuid(uuid)
        .expect("Unable to access entry.")
}

async fn repl_modify(server: &QueryServer, ct: Duration, uuid: Uuid, modify: Vec<Modify>) {
    let mut txn = server.write(ct).await.unwrap();
    txn.internal_modify_uuid(uuid, &ModifyList::new_list(modify))
        .expect("Failed to modify entry");
    txn.commit().expect("Failed to commit");
}

/// The entry and its change state are the same on every replica.
async fn assert_repl_entry_equal(servers: &[&QueryServer], uuid: Uuid) {
    let first = repl_entry(servers[0], uuid).await;
    for server in &servers[1..] {
        let other = repl_entry(server, uuid).await;
        assert_eq!(first, other);
        assert_eq!(first.get_changestate(), other.get_changestate());
    }
}

fn repl_session(account: Uuid, cred_id: Uuid, ct: Duration) -> (Uuid, Modify) {
    let session_id = Uuid::new_v4();
    let modify = Modify::Present(
        Attribute::UserAuthTokenSession,
        Value::Session(
            session_id,
            Session {
                label: "label".to_string(),
                state: SessionState::NeverExpires,
                issued_at: OffsetDateTime::UNIX_EPOCH + ct,
                issued_by: IdentityId::User(account),
                cred_id,
                scope: SessionScope::ReadOnly,
                type_: AuthType::Passkey,
                ext_metadata: Default::default(),
            },
        ),
    );
    (session_id, modify)
}

fn repl_revoke_session(session_id: Uuid) -> Vec<Modify> {
    vec![Modify::Removed(
        Attribute::UserAuthTokenSession,
        PartialValue::Refer(session_id),
    )]
}

/// Some(true) if the session is present and not revoked, Some(false) if it is revoked.
async fn repl_session_live(server: &QueryServer, account: Uuid, session_id: Uuid) -> Option<bool> {
    repl_entry(server, account)
        .await
        .get_ava_as_session_map(Attribute::UserAuthTokenSession)
        .and_then(|sessions| sessions.get(&session_id))
        .map(|session| !matches!(session.state, SessionState::RevokedAt(_)))
}

/// An account with one session and an OAuth2 client, present on every given server.
struct ReplSessionSetup {
    account: Uuid,
    client: Uuid,
    cred_id: Uuid,
    session: Uuid,
}

async fn repl_session_setup(servers: &[&QueryServer], ct: Duration) -> ReplSessionSetup {
    let account = Uuid::new_v4();
    let client = Uuid::new_v4();
    let cred = Credential::new_password_only(
        &CryptoPolicy::minimum(),
        "test_password",
        OffsetDateTime::UNIX_EPOCH + ct,
    )
    .unwrap();
    let cred_id = cred.uuid;
    let mut txn = servers[0].write(ct).await.unwrap();
    txn.internal_create(vec![
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(account)),
            (Attribute::DisplayName, Value::new_utf8s("testperson1")),
            (
                Attribute::PrimaryCredential,
                Value::Cred("primary".to_string(), cred.clone())
            )
        ),
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServer.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServerBasic.to_value()
            ),
            (Attribute::Uuid, Value::Uuid(client)),
            (Attribute::Name, Value::new_iname("test_resource_server")),
            (
                Attribute::DisplayName,
                Value::new_utf8s("test_resource_server")
            ),
            (
                Attribute::OAuth2RsOriginLanding,
                Value::new_url_s("https://demo.example.com").unwrap()
            )
        ),
    ])
    .expect("Failed to create entries");
    txn.commit().expect("Failed to commit");

    let (session, modify) = repl_session(account, cred_id, ct);
    repl_modify(servers[0], ct, account, vec![modify]).await;

    for server in &servers[1..] {
        let mut from_txn = servers[0].read().await.unwrap();
        let mut to_txn = server.write(ct).await.unwrap();
        repl_initialise(&mut from_txn, &mut to_txn).expect("Failed to refresh");
        to_txn.commit().expect("Failed to commit");
    }
    repl_settle(servers, ct).await;

    ReplSessionSetup {
        account,
        client,
        cred_id,
        session,
    }
}

/// Login on B, then the OAuth2 token exchange on A, before A pulled the login.
///
/// #708: if this fails, A never learns of the login and rejects its tokens after the grace
/// window.
async fn repl_login_then_token_exchange(a: &QueryServer, b: &QueryServer, first: FirstPull) {
    let ct = duration_from_epoch_now();
    let setup = repl_session_setup(&[b, a], ct).await;

    let ct_login = ct + Duration::from_secs(10);
    let (login, modify) = repl_session(setup.account, setup.cred_id, ct_login);
    repl_modify(b, ct_login, setup.account, vec![modify]).await;

    let ct_exchange = ct + Duration::from_secs(20);
    let oauth2_session = Uuid::new_v4();
    let modify = Modify::Present(
        Attribute::OAuth2Session,
        Value::OAuth2Session(
            oauth2_session,
            OAuth2Session {
                parent: Some(login),
                state: SessionState::NeverExpires,
                issued_at: OffsetDateTime::UNIX_EPOCH + ct_exchange,
                rs_uuid: setup.client,
            },
        ),
    );
    repl_modify(a, ct_exchange, setup.account, vec![modify]).await;

    repl_settle_pair(a, b, first, ct + Duration::from_secs(30)).await;

    for (name, server) in [("A", a), ("B", b)] {
        assert_eq!(
            repl_session_live(server, setup.account, login).await,
            Some(true),
            "the login session is missing on {name}"
        );
    }
    assert_repl_entry_equal(&[a, b], setup.account).await;

    // After the grace window a change of the account removes orphaned OAuth2 sessions. This one
    // is not orphaned.
    let ct_grace = ct_exchange + AUTH_TOKEN_GRACE_WINDOW + Duration::from_secs(1);
    repl_modify(
        a,
        ct_grace,
        setup.account,
        vec![Modify::Purged(Attribute::Description)],
    )
    .await;
    let entry = repl_entry(a, setup.account).await;
    let session = entry
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .and_then(|sessions| sessions.get(&oauth2_session))
        .expect("the OAuth2 session is missing");
    assert_eq!(session.state, SessionState::NeverExpires);
}

#[qs_pair_test]
async fn test_repl_merge_login_token_exchange_b_first(a: &QueryServer, b: &QueryServer) {
    repl_login_then_token_exchange(a, b, FirstPull::BFromA).await
}

#[qs_pair_test]
async fn test_repl_merge_login_token_exchange_a_first(a: &QueryServer, b: &QueryServer) {
    repl_login_then_token_exchange(a, b, FirstPull::AFromB).await
}

/// A login on each replica.
async fn repl_concurrent_logins(a: &QueryServer, b: &QueryServer, first: FirstPull) {
    let ct = duration_from_epoch_now();
    let setup = repl_session_setup(&[b, a], ct).await;

    let ct_b = ct + Duration::from_secs(10);
    let (login_b, modify) = repl_session(setup.account, setup.cred_id, ct_b);
    repl_modify(b, ct_b, setup.account, vec![modify]).await;
    let ct_a = ct + Duration::from_secs(20);
    let (login_a, modify) = repl_session(setup.account, setup.cred_id, ct_a);
    repl_modify(a, ct_a, setup.account, vec![modify]).await;

    repl_settle_pair(a, b, first, ct + Duration::from_secs(30)).await;

    for (name, server) in [("A", a), ("B", b)] {
        for session in [setup.session, login_a, login_b] {
            assert_eq!(
                repl_session_live(server, setup.account, session).await,
                Some(true),
                "a session is missing on {name}"
            );
        }
    }
    assert_repl_entry_equal(&[a, b], setup.account).await;
}

#[qs_pair_test]
async fn test_repl_merge_concurrent_logins_b_first(a: &QueryServer, b: &QueryServer) {
    repl_concurrent_logins(a, b, FirstPull::BFromA).await
}

#[qs_pair_test]
async fn test_repl_merge_concurrent_logins_a_first(a: &QueryServer, b: &QueryServer) {
    repl_concurrent_logins(a, b, FirstPull::AFromB).await
}

/// A session is revoked on B, then the same account changes on A, before A pulled the
/// revocation. The change is a new login, or one that does not touch sessions.
///
/// #708: if this fails, a logout does not reach A and the session stays valid there.
async fn repl_session_revocation(a: &QueryServer, b: &QueryServer, first: FirstPull, login: bool) {
    let ct = duration_from_epoch_now();
    let setup = repl_session_setup(&[b, a], ct).await;

    repl_modify(
        b,
        ct + Duration::from_secs(10),
        setup.account,
        repl_revoke_session(setup.session),
    )
    .await;

    let ct_a = ct + Duration::from_secs(20);
    let modify = if login {
        repl_session(setup.account, setup.cred_id, ct_a).1
    } else {
        Modify::Present(Attribute::Description, Value::new_utf8s("changed on A"))
    };
    repl_modify(a, ct_a, setup.account, vec![modify]).await;

    repl_settle_pair(a, b, first, ct + Duration::from_secs(30)).await;

    for (name, server) in [("A", a), ("B", b)] {
        assert_eq!(
            repl_session_live(server, setup.account, setup.session).await,
            Some(false),
            "the session is not revoked on {name}"
        );
    }
    assert_repl_entry_equal(&[a, b], setup.account).await;
}

#[qs_pair_test]
async fn test_repl_merge_session_revoke_vs_edit_b_first(a: &QueryServer, b: &QueryServer) {
    repl_session_revocation(a, b, FirstPull::BFromA, false).await
}

#[qs_pair_test]
async fn test_repl_merge_session_revoke_vs_edit_a_first(a: &QueryServer, b: &QueryServer) {
    repl_session_revocation(a, b, FirstPull::AFromB, false).await
}

#[qs_pair_test]
async fn test_repl_merge_session_revoke_vs_login_b_first(a: &QueryServer, b: &QueryServer) {
    repl_session_revocation(a, b, FirstPull::BFromA, true).await
}

#[qs_pair_test]
async fn test_repl_merge_session_revoke_vs_login_a_first(a: &QueryServer, b: &QueryServer) {
    repl_session_revocation(a, b, FirstPull::AFromB, true).await
}

/// An account expires on B, then someone logs in on A, before A pulled the expiry. The expiry
/// replicates in both pull orders, because it has its own change id and doesn't merge. Operators
/// are told to rely on this when a revocation may be missing on a replica (#708).
async fn repl_account_expiry(a: &QueryServer, b: &QueryServer, first: FirstPull) {
    let ct = duration_from_epoch_now();
    let setup = repl_session_setup(&[b, a], ct).await;

    let ct_expire = ct + Duration::from_secs(10);
    repl_modify(
        b,
        ct_expire,
        setup.account,
        vec![Modify::Present(
            Attribute::AccountExpire,
            Value::new_datetime_epoch(ct_expire),
        )],
    )
    .await;
    let ct_a = ct + Duration::from_secs(20);
    let (_, modify) = repl_session(setup.account, setup.cred_id, ct_a);
    repl_modify(a, ct_a, setup.account, vec![modify]).await;

    let ct = ct + Duration::from_secs(30);
    repl_settle_pair(a, b, first, ct).await;

    for (name, server) in [("A", a), ("B", b)] {
        let entry = repl_entry(server, setup.account).await;
        let expire = entry.get_ava_single_datetime(Attribute::AccountExpire);
        assert!(expire.is_some(), "the expiry is missing on {name}");
        assert!(
            !crate::idm::account::Account::check_within_valid_time(ct, None, expire.as_ref()),
            "the account is still valid on {name}"
        );
    }
}

#[qs_pair_test]
async fn test_repl_account_expiry_vs_login_b_first(a: &QueryServer, b: &QueryServer) {
    repl_account_expiry(a, b, FirstPull::BFromA).await
}

#[qs_pair_test]
async fn test_repl_account_expiry_vs_login_a_first(a: &QueryServer, b: &QueryServer) {
    repl_account_expiry(a, b, FirstPull::AFromB).await
}

/// A key is revoked on B, then the key object is rotated on A, before A pulled the revocation.
///
/// #708: if this fails, A keeps accepting signatures by a revoked key.
async fn repl_key_revocation(a: &QueryServer, b: &QueryServer, first: FirstPull) {
    let ct = duration_from_epoch_now();
    let key_object = Uuid::new_v4();

    let mut b_txn = b.write(ct).await.unwrap();
    b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::KeyObject.to_value()),
            (Attribute::Class, EntryClass::KeyObjectJwtEs256.to_value()),
            (Attribute::Uuid, Value::Uuid(key_object))
        )])
        .expect("Unable to create key object");
    b_txn.commit().expect("Failed to commit");

    let mut b_txn = b.read().await.unwrap();
    let mut a_txn = a.write(ct).await.unwrap();
    repl_initialise(&mut b_txn, &mut a_txn).expect("Failed to refresh");
    a_txn.commit().expect("Failed to commit");
    drop(b_txn);

    let kid = repl_entry(b, key_object)
        .await
        .get_ava_set(Attribute::KeyInternalData)
        .and_then(|vs| vs.as_key_internal_map())
        .and_then(|keys| keys.keys().next().cloned())
        .expect("No key present");

    // A signature by the key, as it would be on a token issued before the revocation.
    let jws = compact_jwt::jws::JwsBuilder::from(vec![0, 1, 2, 3]).build();
    let ct_sign = ct + Duration::from_secs(5);
    let b_txn = b.write(ct_sign).await.unwrap();
    let signed = b_txn
        .get_key_providers()
        .get_key_object(key_object)
        .expect("No key object")
        .jws_es256_sign(&jws, ct_sign)
        .expect("Unable to sign");
    drop(b_txn);

    repl_modify(
        b,
        ct + Duration::from_secs(10),
        key_object,
        vec![Modify::Present(
            Attribute::KeyActionRevoke,
            Value::HexString(kid.to_string()),
        )],
    )
    .await;

    let ct_a = ct + Duration::from_secs(20);
    repl_modify(
        a,
        ct_a,
        key_object,
        vec![Modify::Present(
            Attribute::KeyActionRotate,
            Value::new_datetime_epoch(ct_a),
        )],
    )
    .await;

    let ct_pull = ct + Duration::from_secs(30);
    repl_settle_pair(a, b, first, ct_pull).await;

    for (name, server) in [("A", a), ("B", b)] {
        let status = repl_entry(server, key_object)
            .await
            .get_ava_set(Attribute::KeyInternalData)
            .and_then(|vs| vs.as_key_internal_map())
            .and_then(|keys| keys.get(&kid))
            .map(|key| key.status);
        assert_eq!(
            status,
            Some(KeyStatus::Revoked),
            "the key is not revoked on {name}"
        );

        let txn = server.write(ct_pull).await.unwrap();
        assert!(
            txn.get_key_providers()
                .get_key_object(key_object)
                .expect("No key object")
                .jws_verify(&signed)
                .is_err(),
            "a signature by the revoked key is accepted on {name}"
        );
    }
    assert_repl_entry_equal(&[a, b], key_object).await;
}

#[qs_pair_test]
async fn test_repl_merge_key_revoke_vs_rotate_b_first(a: &QueryServer, b: &QueryServer) {
    repl_key_revocation(a, b, FirstPull::BFromA).await
}

#[qs_pair_test]
async fn test_repl_merge_key_revoke_vs_rotate_a_first(a: &QueryServer, b: &QueryServer) {
    repl_key_revocation(a, b, FirstPull::AFromB).await
}

async fn repl_server_uuid(server: &QueryServer, ct: Duration) -> Uuid {
    server.write(ct).await.unwrap().get_server_uuid()
}

/// The change id of the sessions of this account.
async fn repl_session_cid(server: &QueryServer, account: Uuid) -> crate::repl::cid::Cid {
    *repl_entry(server, account)
        .await
        .get_changestate()
        .get_attr_cid(&Attribute::UserAuthTokenSession)
        .expect("No change id present")
}

/// A merge that yields what the newer side already has must not create a change, otherwise the
/// replicas would send each other the same value forever.
#[qs_pair_test]
async fn test_repl_merge_without_new_content_is_not_a_change(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let setup = repl_session_setup(&[b, a], ct).await;

    let ct_b = ct + Duration::from_secs(10);
    let (login, modify) = repl_session(setup.account, setup.cred_id, ct_b);
    repl_modify(b, ct_b, setup.account, vec![modify]).await;
    let cid = repl_session_cid(b, setup.account).await;

    let ct = ct + Duration::from_secs(20);
    assert!(repl_pull(b, a, ct).await);
    assert_eq!(repl_session_cid(a, setup.account).await, cid);
    assert_eq!(repl_session_live(a, setup.account, login).await, Some(true));
    assert!(!repl_pull(a, b, ct).await);
    assert!(!repl_pull(b, a, ct).await);

    // Neither is a modify that does not touch the sessions.
    repl_modify(
        a,
        ct + Duration::from_secs(10),
        setup.account,
        vec![Modify::Present(
            Attribute::Description,
            Value::new_utf8s("changed on A"),
        )],
    )
    .await;
    assert_eq!(repl_session_cid(a, setup.account).await, cid);
}

/// Open a server with its database in this directory, like a start of the daemon does.
async fn repl_open_server(dir: &std::path::Path, ct: Duration) -> QueryServer {
    let (be, schema) = repl_open_backend(dir);
    let server = QueryServer::new(be, schema, "example.com".to_string(), ct)
        .expect("Failed to setup Query Server");
    server
        .initialise_helper(ct, DOMAIN_TGT_LEVEL)
        .await
        .expect("init failed!");
    server
}

fn repl_open_backend(dir: &std::path::Path) -> (crate::be::Backend, crate::schema::Schema) {
    use crate::be::{Backend, BackendConfig};
    use crate::schema::Schema;
    use kubidm_proto::internal::FsType;

    let schema = Schema::new().expect("Failed to init schema");
    let idxmeta = {
        let schema_txn = schema.write();
        schema_txn.reload_idxmeta()
    };
    let config = BackendConfig::new(Some(&dir.join("test.db")), 1, FsType::Generic, Some(2048));
    let be = Backend::new(config, idxmeta, false).expect("Failed to init BE");
    (be, schema)
}

/// A merge with new content is a change of the replica that merged. A restart of that replica
/// before the others pull must not forget it. This uses a key object, because for accounts the
/// plugins that maintain memberships happen to record the change id too.
///
/// #708: if this fails, the change id of the merge is not persisted, and a restart loses the
/// revocation for the other replicas.
#[qs_pair_test]
async fn test_repl_merge_with_new_content_survives_restart(a: &QueryServer, _b: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let ct = duration_from_epoch_now();
    let b = repl_open_server(dir.path(), ct).await;
    let key_object = Uuid::new_v4();

    let mut b_txn = b.write(ct).await.unwrap();
    b_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::KeyObject.to_value()),
            (Attribute::Class, EntryClass::KeyObjectJwtEs256.to_value()),
            (Attribute::Uuid, Value::Uuid(key_object))
        )])
        .expect("Unable to create key object");
    b_txn.commit().expect("Failed to commit");

    let mut b_txn = b.read().await.unwrap();
    let mut a_txn = a.write(ct).await.unwrap();
    repl_initialise(&mut b_txn, &mut a_txn).expect("Failed to refresh");
    a_txn.commit().expect("Failed to commit");
    drop(b_txn);
    repl_settle(&[a, &b], ct).await;

    let kid = repl_entry(&b, key_object)
        .await
        .get_ava_set(Attribute::KeyInternalData)
        .and_then(|vs| vs.as_key_internal_map())
        .and_then(|keys| keys.keys().next().cloned())
        .expect("No key present");

    repl_modify(
        &b,
        ct + Duration::from_secs(10),
        key_object,
        vec![Modify::Present(
            Attribute::KeyActionRevoke,
            Value::HexString(kid.to_string()),
        )],
    )
    .await;
    let ct_a = ct + Duration::from_secs(20);
    repl_modify(
        a,
        ct_a,
        key_object,
        vec![Modify::Present(
            Attribute::KeyActionRotate,
            Value::new_datetime_epoch(ct_a),
        )],
    )
    .await;

    assert!(repl_pull(a, &b, ct + Duration::from_secs(30)).await);

    drop(b);
    let ct = ct + Duration::from_secs(40);
    let b = repl_open_server(dir.path(), ct).await;

    repl_settle(&[a, &b], ct).await;
    let status = repl_entry(a, key_object)
        .await
        .get_ava_set(Attribute::KeyInternalData)
        .and_then(|vs| vs.as_key_internal_map())
        .and_then(|keys| keys.get(&kid))
        .map(|key| key.status);
    assert_eq!(status, Some(KeyStatus::Revoked));
    assert_repl_entry_equal(&[a, &b], key_object).await;
}

/// The clocks differ, so B has already trimmed a revoked session while A has not. The revoked
/// session never becomes live again, and the exchange ends.
#[qs_pair_test]
async fn test_repl_merge_at_trim_boundary(a: &QueryServer, b: &QueryServer) {
    let start = duration_from_epoch_now();
    let setup = repl_session_setup(&[b, a], start).await;
    repl_modify(
        b,
        start + Duration::from_secs(10),
        setup.account,
        repl_revoke_session(setup.session),
    )
    .await;

    // A change on both within the window, so that neither is lagging later.
    let ct = start + Duration::from_secs(CHANGELOG_MAX_AGE / 2);
    for server in [a, b] {
        repl_modify(
            server,
            ct,
            setup.client,
            vec![Modify::Purged(Attribute::Description)],
        )
        .await;
        repl_settle(&[a, b], ct).await;
    }

    // The trim time of A is before the revocation, the one of B is after it.
    let ct_a = start + Duration::from_secs(CHANGELOG_MAX_AGE + 5);
    let ct_b = start + Duration::from_secs(CHANGELOG_MAX_AGE + 15);
    let (login, modify) = repl_session(setup.account, setup.cred_id, ct_b);
    repl_modify(b, ct_b, setup.account, vec![modify]).await;
    assert_eq!(
        repl_session_live(b, setup.account, setup.session).await,
        None
    );

    // A adds the revocation that B no longer has. For B that is nothing new.
    assert!(repl_pull(b, a, ct_a).await);
    assert_eq!(
        repl_session_live(a, setup.account, setup.session).await,
        Some(false)
    );
    assert!(repl_pull(a, b, ct_b).await);
    assert_eq!(
        repl_session_live(b, setup.account, setup.session).await,
        None
    );
    assert!(!repl_pull(b, a, ct_a).await);
    assert!(!repl_pull(a, b, ct_b).await);

    // Once A is past the trim time too, it drops the session without a new exchange.
    let ct = ct_b + Duration::from_secs(10);
    let (_, modify) = repl_session(setup.account, setup.cred_id, ct);
    repl_modify(b, ct, setup.account, vec![modify]).await;
    let cid = repl_session_cid(b, setup.account).await;
    assert!(repl_pull(b, a, ct).await);
    assert_eq!(repl_session_cid(a, setup.account).await, cid);
    assert!(!repl_pull(a, b, ct).await);
    for server in [a, b] {
        assert_eq!(
            repl_session_live(server, setup.account, setup.session).await,
            None
        );
        assert_eq!(
            repl_session_live(server, setup.account, login).await,
            Some(true)
        );
    }
    assert_repl_entry_equal(&[a, b], setup.account).await;
}

/// Together the replicas have more sessions than an account can keep. Both keep the same ones,
/// the newest, and the exchange ends.
#[qs_pair_test]
async fn test_repl_merge_at_session_limit(a: &QueryServer, b: &QueryServer) {
    const SESSION_LIMIT: usize = 48;

    let ct = duration_from_epoch_now();
    let setup = repl_session_setup(&[b, a], ct).await;

    let mut logins = Vec::new();
    for (server, first) in [(b, 0), (a, 1)] {
        let mut modifies = Vec::new();
        for i in 0..40 {
            // The logins of both replicas alternate in time.
            let ct_login = ct + Duration::from_secs(1 + first + i * 2);
            let (login, modify) = repl_session(setup.account, setup.cred_id, ct_login);
            logins.push((ct_login, login));
            modifies.push(modify);
        }
        repl_modify(
            server,
            ct + Duration::from_secs(100 + first),
            setup.account,
            modifies,
        )
        .await;
    }
    logins.sort_unstable();
    let expect: std::collections::BTreeSet<Uuid> = logins
        .iter()
        .rev()
        .take(SESSION_LIMIT)
        .map(|(_, login)| *login)
        .collect();

    repl_settle_pair(a, b, FirstPull::BFromA, ct + Duration::from_secs(110)).await;

    for server in [a, b] {
        let sessions: std::collections::BTreeSet<Uuid> = repl_entry(server, setup.account)
            .await
            .get_ava_as_session_map(Attribute::UserAuthTokenSession)
            .map(|sessions| sessions.keys().copied().collect())
            .unwrap_or_default();
        assert_eq!(sessions, expect);
    }
    assert_repl_entry_equal(&[a, b], setup.account).await;
}

/// The clock of A is behind: what it merges gets an older change id than the change it
/// received. The content must still converge.
#[qs_pair_test]
async fn test_repl_merge_with_clock_skew(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let setup = repl_session_setup(&[b, a], ct).await;
    // Less than the trim window, which is short in tests.
    let skew = Duration::from_secs(CHANGELOG_MAX_AGE / 4);

    repl_modify(
        a,
        ct + Duration::from_secs(10),
        setup.account,
        repl_revoke_session(setup.session),
    )
    .await;
    let ct_b = ct + skew;
    let (login, modify) = repl_session(setup.account, setup.cred_id, ct_b);
    repl_modify(b, ct_b, setup.account, vec![modify]).await;

    assert!(repl_pull(b, a, ct + Duration::from_secs(20)).await);
    let mut quiet = false;
    for i in 3..8 {
        let ct = ct + Duration::from_secs(i * 10);
        let b_changed = repl_pull(a, b, ct + skew).await;
        let a_changed = repl_pull(b, a, ct).await;
        quiet = !a_changed && !b_changed;
        if quiet {
            break;
        }
    }
    assert!(quiet, "replication did not reach a fixed point");

    for server in [a, b] {
        assert_eq!(
            repl_session_live(server, setup.account, setup.session).await,
            Some(false)
        );
        assert_eq!(
            repl_session_live(server, setup.account, login).await,
            Some(true)
        );
    }
    assert_repl_entry_equal(&[a, b], setup.account).await;
}

/// Three replicas change the same account at the same time, then pull from each other in many
/// different orders. Every change reaches every replica and the exchange ends.
///
/// #708: if this fails, replicas can lose merged content, or send each other changes forever.
#[qs_pair_test]
async fn test_repl_merge_three_replicas(a: &QueryServer, b: &QueryServer) {
    let c = &crate::testkit::setup_test(Default::default()).await;
    let servers = [a, b, c];
    let mut ct = duration_from_epoch_now();
    let setup = repl_session_setup(&servers, ct).await;

    let mut uuids = std::collections::BTreeSet::new();
    for server in servers {
        uuids.insert(repl_server_uuid(server, ct).await);
    }
    assert_eq!(uuids.len(), 3);

    let mut live = vec![setup.session];
    let mut revoked = vec![];
    // A fixed pseudo random sequence, so that a failure can be reproduced.
    let mut rng: u32 = 708;
    let mut next = |bound: usize| {
        rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        (rng >> 16) as usize % bound
    };

    for round in 0..12 {
        // One replica revokes a session, the other two log in, all in a random order.
        let revoke_on = next(3);
        let start = next(3);
        let to_revoke = live.remove(next(live.len()));
        for i in 0..3 {
            let on = (start + i) % 3;
            ct += Duration::from_secs(1);
            if on == revoke_on {
                repl_modify(
                    servers[on],
                    ct,
                    setup.account,
                    repl_revoke_session(to_revoke),
                )
                .await;
                revoked.push(to_revoke);
            } else {
                let (login, modify) = repl_session(setup.account, setup.cred_id, ct);
                repl_modify(servers[on], ct, setup.account, vec![modify]).await;
                live.push(login);
            }
        }

        for _ in 0..next(6) {
            let to = next(3);
            let from = (to + 1 + next(2)) % 3;
            ct += Duration::from_secs(1);
            repl_pull(servers[from], servers[to], ct).await;
        }

        ct += Duration::from_secs(1);
        repl_settle(&servers, ct).await;

        for (i, server) in servers.iter().enumerate() {
            for session in &live {
                assert_eq!(
                    repl_session_live(server, setup.account, *session).await,
                    Some(true),
                    "round {round}: a login is missing on replica {i}"
                );
            }
            for session in &revoked {
                assert_eq!(
                    repl_session_live(server, setup.account, *session).await,
                    Some(false),
                    "round {round}: a session is not revoked on replica {i}"
                );
            }
        }
        assert_repl_entry_equal(&servers, setup.account).await;
    }
}

/// Kubidm: the conflict entry that the origin of a losing entry creates is a change of that
/// server. A restart before the others pull must not forget it.
#[qs_pair_test]
async fn test_repl_uuid_conflict_entry_survives_restart(a: &QueryServer, _b: &QueryServer) {
    let dir = tempfile::tempdir().expect("Failed to create a temporary directory");
    let ct = duration_from_epoch_now();
    let b = repl_open_server(dir.path(), ct).await;
    let mut b_txn = b.read().await.unwrap();
    let mut a_txn = a.write(ct).await.unwrap();
    repl_initialise(&mut b_txn, &mut a_txn).expect("Failed to refresh");
    a_txn.commit().expect("Failed to commit");
    drop(b_txn);
    repl_settle(&[a, &b], ct).await;

    // The same uuid on both. The one of A is older and wins. A system uuid of an entry that has
    // no memberships: for others, plugins happen to record the change id too.
    let uuid = uuid!("00000000-0000-0000-0000-ffffff0fff00");
    assert!(uuid < DYNAMIC_RANGE_MINIMUM_UUID);
    for (server, secs) in [(a, 10), (&b, 20)] {
        let mut txn = server.write(ct + Duration::from_secs(secs)).await.unwrap();
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::ExtensibleObject.to_value()),
            (Attribute::Uuid, Value::Uuid(uuid))
        )])
        .expect("Failed to create entry");
        txn.commit().expect("Failed to commit");
    }

    let conflicts = async |server: &QueryServer| {
        server
            .read()
            .await
            .unwrap()
            .internal_search_conflict_uuid(uuid)
            .expect("Unable to search conflict entries.")
            .len()
    };

    assert!(repl_pull(a, &b, ct + Duration::from_secs(30)).await);
    assert_eq!(conflicts(&b).await, 1);

    drop(b);
    let ct = ct + Duration::from_secs(40);
    let b = repl_open_server(dir.path(), ct).await;
    assert_eq!(conflicts(&b).await, 1);

    repl_settle(&[a, &b], ct).await;
    assert_eq!(conflicts(a).await, 1);
}

/// Kubidm: replicate what `from` has to `to`, if anything.
async fn repl_push(from: &QueryServer, to: &QueryServer, ct: Duration) {
    let mut from_txn = from.read().await.unwrap();
    let mut to_txn = to.write(ct).await.unwrap();
    repl_incremental(&mut from_txn, &mut to_txn);
    to_txn.commit().expect("Failed to commit");
}

/// Kubidm: an access review of a group with two members, by two reviewers, on both servers.
struct AccessReviewPair {
    ct: Duration,
    group: Uuid,
    reviewers: [Uuid; 2],
    members: [Uuid; 2],
}

/// The review lasts one hour and starts at `start_in` from now.
async fn access_review_pair(
    server_a: &QueryServer,
    server_b: &QueryServer,
    start_in: Duration,
) -> AccessReviewPair {
    use kubidm_proto::v1::AccessReviewCreateRequest;

    let ct = duration_from_epoch_now();
    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let mut server_b_txn = server_b.read().await.unwrap();
    repl_initialise(&mut server_b_txn, &mut server_a_txn).expect("refresh");
    server_a_txn.commit().expect("Failed to commit");
    drop(server_b_txn);

    let mut server_a_txn = server_a.write(ct).await.unwrap();
    let [one, two, alice, bob, group] = [(); 5].map(|()| Uuid::new_v4());
    for (uuid, name) in [(one, "one"), (two, "two"), (alice, "alice"), (bob, "bob")] {
        server_a_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Account.to_value()),
                (Attribute::Class, EntryClass::Person.to_value()),
                (Attribute::Name, Value::new_iname(name)),
                (Attribute::DisplayName, Value::new_utf8s(name)),
                (Attribute::Uuid, Value::Uuid(uuid))
            )])
            .expect("failed to create person");
    }
    server_a_txn
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("reviewed")),
            (Attribute::Uuid, Value::Uuid(group)),
            (Attribute::Member, Value::ReferN(alice)),
            (Attribute::Member, Value::ReferN(bob))
        )])
        .expect("failed to create group");
    server_a_txn
        .access_review_create(
            &Identity::from_internal(),
            &AccessReviewCreateRequest {
                name: "repl_review".to_string(),
                description: None,
                group: group.to_string(),
                reviewers: vec![one.to_string(), two.to_string()],
                start: Some(time::OffsetDateTime::UNIX_EPOCH + ct + start_in),
                duration_secs: 3600,
                repeat_secs: None,
                undecided: Default::default(),
            },
        )
        .expect("failed to create review");
    server_a_txn.commit().expect("Failed to commit");
    repl_push(server_a, server_b, ct).await;
    AccessReviewPair {
        ct,
        group,
        reviewers: [one, two],
        members: [alice, bob],
    }
}

/// Kubidm: do the access review work due on `server` at `ct`.
async fn access_review_sweep(server: &QueryServer, ct: Duration) -> usize {
    let due = server.read().await.unwrap().access_review_due(ct).unwrap();
    let mut done = 0;
    for task in due {
        let mut txn = server.write(ct).await.unwrap();
        if txn.access_review_process(task).expect("process") {
            txn.commit().expect("Failed to commit");
            done += 1;
        }
    }
    done
}

/// Kubidm: the only access review run, read on `server`.
async fn access_review_run(
    server: &QueryServer,
    ct: Duration,
) -> kubidm_proto::v1::AccessReviewRun {
    let mut txn = server.read().await.unwrap();
    let system = Identity::from_internal();
    let runs = txn.access_review_run_list(&system, ct).expect("runs");
    assert_eq!(runs.len(), 1);
    txn.access_review_run_get(&system, runs[0].uuid, ct)
        .expect("run")
}

async fn access_review_decide(
    server: &QueryServer,
    ct: Duration,
    reviewer: Uuid,
    run: Uuid,
    member: Uuid,
) {
    use kubidm_proto::v1::{
        AccessReviewAction, AccessReviewDecisionRequest, AccessReviewMemberDecision,
    };
    let mut txn = server.write(ct).await.unwrap();
    let ident =
        Identity::from_impersonate_entry_readwrite(txn.internal_search_uuid(reviewer).unwrap());
    txn.access_review_decide(
        &ident,
        run,
        &AccessReviewDecisionRequest {
            decisions: vec![AccessReviewMemberDecision {
                member: member.to_string(),
                action: AccessReviewAction::Remove,
                reason: None,
            }],
        },
    )
    .expect("failed to decide");
    txn.commit().expect("Failed to commit");
}

/// Kubidm: replicate both ways from `at` until just before `until`, as the changelog is short
/// in tests.
async fn access_review_keep_replicating(
    server_a: &QueryServer,
    server_b: &QueryServer,
    pair: &AccessReviewPair,
    mut at: Duration,
    until: Duration,
) {
    while at + Duration::from_secs(500) < until {
        at += Duration::from_secs(500);
        for (from, to, person) in [
            (server_a, server_b, pair.reviewers[0]),
            (server_b, server_a, pair.reviewers[1]),
        ] {
            let mut txn = from.write(at).await.unwrap();
            txn.internal_modify_uuid(
                person,
                &ModifyList::new_purge_and_set(
                    Attribute::DisplayName,
                    Value::new_utf8s(&at.as_secs().to_string()),
                ),
            )
            .expect("failed to modify");
            txn.commit().expect("Failed to commit");
            repl_push(from, to, at).await;
        }
    }
}

async fn access_review_is_member(server: &QueryServer, group: Uuid, member: Uuid) -> bool {
    server
        .read()
        .await
        .unwrap()
        .internal_search_uuid(member)
        .unwrap()
        .attribute_equality(Attribute::MemberOf, &PartialValue::Refer(group))
}

/// Kubidm: two reviewers decide on different replicas at once. Neither decision is lost, and
/// only the server that leads the review applies them, once: a member added again afterwards
/// is not removed when the other server runs its scheduled task.
#[qs_pair_test]
async fn test_repl_access_review_decisions_and_close(
    server_a: &QueryServer,
    server_b: &QueryServer,
) {
    use crate::server::access_review::{SETTLE, TAKEOVER};
    use kubidm_proto::v1::{AccessReviewOutcome, AccessReviewRunState};

    let pair = access_review_pair(server_a, server_b, Duration::ZERO).await;
    let [alice, bob] = pair.members;
    let ct = pair.ct + Duration::from_secs(60);
    let run = access_review_run(server_b, ct).await.summary.uuid;
    access_review_decide(server_a, ct, pair.reviewers[0], run, alice).await;
    access_review_decide(server_b, ct, pair.reviewers[1], run, bob).await;
    repl_push(server_b, server_a, ct).await;
    repl_push(server_a, server_b, ct).await;
    assert_eq!(
        access_review_run(server_a, ct).await.summary.decided_count,
        2
    );
    assert_eq!(
        access_review_run(server_b, ct).await,
        access_review_run(server_a, ct).await
    );

    // Both servers run the task at the same time. A leads.
    let due = pair.ct + Duration::from_secs(3600) + SETTLE;
    assert_eq!(access_review_sweep(server_b, due).await, 0);
    assert_eq!(access_review_sweep(server_a, due).await, 1);
    repl_push(server_a, server_b, due).await;
    for server in [server_a, server_b] {
        let closed = access_review_run(server, due).await;
        assert_eq!(closed.summary.state, AccessReviewRunState::Closed);
        assert!(closed
            .members
            .iter()
            .all(|member| member.outcome == Some(AccessReviewOutcome::Removed)));
        assert!(!access_review_is_member(server, pair.group, alice).await);
        assert!(!access_review_is_member(server, pair.group, bob).await);
    }

    let mut server_b_txn = server_b.write(due).await.unwrap();
    server_b_txn
        .internal_modify_uuid(
            pair.group,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(alice)),
        )
        .expect("failed to add member");
    server_b_txn.commit().expect("Failed to commit");
    assert_eq!(access_review_sweep(server_b, due + TAKEOVER).await, 0);
    assert!(access_review_is_member(server_b, pair.group, alice).await);
}

/// Kubidm: a member who left and was added again on another server stays, and the change does
/// not get in the way of the other removal.
#[qs_pair_test]
async fn test_repl_access_review_added_again(server_a: &QueryServer, server_b: &QueryServer) {
    use crate::server::access_review::SETTLE;
    use kubidm_proto::v1::{AccessReviewBlocker, AccessReviewOutcome};

    let pair = access_review_pair(server_a, server_b, Duration::ZERO).await;
    let ([alice, bob], ct) = (pair.members, pair.ct);
    repl_push(server_a, server_b, ct).await;
    let run = access_review_run(server_a, ct).await.summary.uuid;
    for member in [alice, bob] {
        access_review_decide(server_a, ct, pair.reviewers[0], run, member).await;
    }

    let mut at = ct;
    for modlist in [
        ModifyList::new_remove(Attribute::Member, PartialValue::Refer(alice)),
        ModifyList::new_append(Attribute::Member, Value::ReferN(alice)),
    ] {
        at += Duration::from_secs(60);
        let mut txn = server_b.write(at).await.unwrap();
        txn.internal_modify_uuid(pair.group, &modlist)
            .expect("failed to modify");
        txn.commit().expect("Failed to commit");
    }
    repl_push(server_b, server_a, at).await;

    let due = ct + Duration::from_secs(3600) + SETTLE;
    access_review_keep_replicating(server_a, server_b, &pair, at, due).await;
    assert_eq!(access_review_sweep(server_a, due).await, 1);
    let closed = access_review_run(server_a, due).await;
    let member = |uuid| closed.members.iter().find(|m| m.uuid == uuid).unwrap();
    assert_eq!(member(alice).outcome, Some(AccessReviewOutcome::NotRemoved));
    assert_eq!(member(alice).blocker, Some(AccessReviewBlocker::Changed));
    assert_eq!(member(bob).outcome, Some(AccessReviewOutcome::Removed));
    assert!(access_review_is_member(server_a, pair.group, alice).await);
    assert!(!access_review_is_member(server_a, pair.group, bob).await);
}

/// Kubidm: what a server does that is not upgraded yet, and does not know access reviews. It
/// moves them to its recycle bin, and once it empties that, they are gone on every server.
/// `access_reviews.md` therefore asks to upgrade all servers first.
#[qs_pair_test]
async fn test_repl_access_review_not_upgraded(server_a: &QueryServer, server_b: &QueryServer) {
    use crate::server::access_review::CLASSES_UNKNOWN;

    let pair = access_review_pair(server_a, server_b, Duration::from_secs(60)).await;
    let ct = pair.ct + Duration::from_secs(60);
    assert_eq!(access_review_sweep(server_a, ct).await, 1);
    let run = access_review_run(server_a, ct).await.summary.uuid;
    access_review_decide(server_a, ct, pair.reviewers[0], run, pair.members[0]).await;
    let mut from_txn = server_a.read().await.unwrap();
    let mut to_txn = server_b.write(ct).await.unwrap();
    CLASSES_UNKNOWN.set(true);
    // That server has this schema since it started. A pull does not load it again.
    to_txn.reload_schema().expect("Failed to load the schema");
    repl_incremental(&mut from_txn, &mut to_txn);
    let committed = to_txn.commit();
    CLASSES_UNKNOWN.set(false);
    committed.expect("Failed to commit");
    drop(from_txn);

    let state = async |server: &QueryServer| {
        let mut txn = server.read().await.unwrap();
        let found = txn
            .internal_search(filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(run))))
            .unwrap();
        assert_eq!(found.len(), 1);
        [
            EntryClass::Conflict,
            EntryClass::Recycled,
            EntryClass::Tombstone,
        ]
        .map(|class| found[0].attribute_equality(Attribute::Class, &class.into()))
    };
    assert_eq!(state(server_b).await, [true, true, false]);
    // That server does not send its view back.
    repl_push(server_b, server_a, ct).await;
    assert_eq!(state(server_a).await, [false, false, false]);

    // But it does send the tombstone.
    let purge = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
    let mut txn = server_b.write(purge).await.unwrap();
    assert!(txn.purge_recycled().expect("purge") >= 2);
    txn.commit().expect("Failed to commit");
    repl_push(server_b, server_a, purge).await;
    assert_eq!(state(server_a).await, [false, false, true]);
}

/// Kubidm: a review deleted on a server that did not know its run yet still ends that run.
#[qs_pair_test]
async fn test_repl_access_review_deleted(server_a: &QueryServer, server_b: &QueryServer) {
    use crate::server::access_review::SETTLE;
    use kubidm_proto::v1::AccessReviewRunState;

    let pair = access_review_pair(server_a, server_b, Duration::from_secs(60)).await;
    let alice = pair.members[0];
    let ct = pair.ct + Duration::from_secs(60);
    assert_eq!(access_review_sweep(server_a, ct).await, 1);
    let run = access_review_run(server_a, ct).await.summary.uuid;
    access_review_decide(server_a, ct, pair.reviewers[0], run, alice).await;

    let at = ct + Duration::from_secs(60);
    let mut txn = server_b.write(at).await.unwrap();
    txn.access_review_delete(&Identity::from_internal(), "repl_review")
        .expect("failed to delete");
    txn.commit().expect("Failed to commit");
    repl_push(server_b, server_a, at).await;

    let due = ct + Duration::from_secs(3600) + SETTLE;
    access_review_keep_replicating(server_a, server_b, &pair, at, due).await;
    assert_eq!(access_review_sweep(server_a, due).await, 1);
    assert_eq!(
        access_review_run(server_a, due).await.summary.state,
        AccessReviewRunState::Cancelled
    );
    assert!(access_review_is_member(server_a, pair.group, alice).await);
}

/// Kubidm: servers that can not reach each other both start, and after the deadline both
/// close, the same run. They converge to one run with one result.
#[qs_pair_test]
async fn test_repl_access_review_partition(server_a: &QueryServer, server_b: &QueryServer) {
    use crate::server::access_review::{SETTLE, TAKEOVER};
    use kubidm_proto::v1::AccessReviewRunState;

    let pair = access_review_pair(server_a, server_b, Duration::from_secs(60)).await;
    let [alice, bob] = pair.members;
    let start = pair.ct + Duration::from_secs(60);
    assert_eq!(access_review_sweep(server_b, start).await, 0);
    assert_eq!(access_review_sweep(server_a, start).await, 1);
    // B hears nothing from A.
    let takeover = start + TAKEOVER;
    assert_eq!(access_review_sweep(server_b, takeover).await, 1);
    let run = access_review_run(server_a, start).await.summary.uuid;
    assert_eq!(
        access_review_run(server_b, takeover).await.summary.uuid,
        run
    );

    // A reviewer decides on each side.
    let decide_at = start + Duration::from_secs(60);
    access_review_decide(server_a, decide_at, pair.reviewers[0], run, alice).await;
    let decide_at = takeover + Duration::from_secs(60);
    access_review_decide(server_b, decide_at, pair.reviewers[1], run, bob).await;

    // The servers reconnect: the run that was started first stays, with both decisions.
    repl_push(server_b, server_a, decide_at).await;
    repl_push(server_a, server_b, decide_at).await;
    repl_push(server_b, server_a, decide_at).await;
    let on_a = access_review_run(server_a, decide_at).await;
    let on_b = access_review_run(server_b, decide_at).await;
    assert_eq!(on_a, on_b);
    assert_eq!(on_a.summary.uuid, run);
    assert_eq!(
        on_a.summary.start,
        time::OffsetDateTime::UNIX_EPOCH + Duration::from_secs(start.as_secs())
    );

    let due = start + Duration::from_secs(3600) + SETTLE + TAKEOVER;
    access_review_keep_replicating(server_a, server_b, &pair, decide_at, due).await;

    // Then both close it.
    assert_eq!(access_review_sweep(server_a, due).await, 1);
    assert_eq!(access_review_sweep(server_b, due).await, 1);
    repl_push(server_b, server_a, due).await;
    repl_push(server_a, server_b, due).await;
    let on_a = access_review_run(server_a, due).await;
    assert_eq!(on_a, access_review_run(server_b, due).await);
    assert_eq!(on_a.summary.state, AccessReviewRunState::Closed);
    for server in [server_a, server_b] {
        for member in [alice, bob] {
            assert!(!access_review_is_member(server, pair.group, member).await);
        }
        assert_eq!(access_review_sweep(server, due + TAKEOVER).await, 0);
    }
}
