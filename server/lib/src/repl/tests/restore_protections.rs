//! Kubidm: groups that protect others are restored from the recycle bin on replicas. See
//! `server::builtin_missing`.

use super::{
    assert_repl_entry_equal, repl_entry, repl_initialise, repl_modify, repl_pull, repl_settle,
};
use crate::entry::merge_repair::OLDER_VERSION;
use crate::prelude::*;
use crate::server::builtin_missing::tests::{delete, restore, Deleted};

const GROUP: Uuid = UUID_IDM_HIGH_PRIVILEGE;
const SECOND: Duration = Duration::from_secs(1);

async fn initialise(a: &QueryServer, b: &QueryServer) -> Duration {
    let ct = duration_from_epoch_now();
    let mut a_txn = a.write(ct).await.unwrap();
    let mut b_txn = b.read().await.unwrap();
    repl_initialise(&mut b_txn, &mut a_txn)
        .and_then(|_| a_txn.commit())
        .expect("initialise");
    ct + SECOND
}

fn set(attr: Attribute, value: Value) -> Vec<Modify> {
    vec![Modify::Purged(attr.clone()), Modify::Present(attr, value)]
}

fn posix(gid: u32) -> Vec<Modify> {
    let mut modify = set(Attribute::GidNumber, Value::new_uint32(gid));
    modify.push(Modify::Present(
        Attribute::Class,
        EntryClass::PosixGroup.into(),
    ));
    modify
}

/// The group is live and the same on both, its members count as privileged, and it protects
/// itself.
async fn assert_restored(servers: &[&QueryServer]) {
    assert_repl_entry_equal(servers, GROUP).await;
    for server in servers {
        for uuid in [GROUP, UUID_IDM_ADMINS] {
            let entry = repl_entry(server, uuid).await;
            assert!(entry.mask_recycled_ts().is_some(), "{uuid}");
            assert!(
                entry.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(GROUP)),
                "{uuid}"
            );
        }
        let mut txn = server.read().await.unwrap();
        assert_eq!(txn.kubidm_missing_protections(), Ok(Vec::new()));
    }
}

async fn assert_recycled(servers: &[&QueryServer], uuid: Uuid) {
    for server in servers {
        let entry = repl_entry(server, uuid).await;
        assert!(entry.mask_recycled().is_none(), "{uuid}");
    }
}

/// Only one server restores the group. The other one gets it by replication, as one with an
/// older version does.
#[qs_pair_test]
async fn test_repl_restore_protection_on_one(a: &QueryServer, b: &QueryServer) {
    let ct = initialise(a, b).await;
    let ct = delete(a, ct, &[GROUP], Deleted::Recycled).await;
    repl_settle(&[a, b], ct).await;
    assert_recycled(&[a, b], GROUP).await;

    assert_eq!(restore(b, ct + SECOND, GROUP).await, Ok(true));
    repl_settle(&[a, b], ct + SECOND * 2).await;
    assert_restored(&[a, b]).await;
}

/// Both servers restore the group before they replicate.
#[qs_pair_test]
async fn test_repl_restore_protection_on_both(a: &QueryServer, b: &QueryServer) {
    let ct = initialise(a, b).await;
    let ct = delete(a, ct, &[GROUP], Deleted::Recycled).await;
    repl_settle(&[a, b], ct).await;

    assert_eq!(restore(a, ct + SECOND, GROUP).await, Ok(true));
    assert_eq!(restore(b, ct + SECOND * 2, GROUP).await, Ok(true));
    repl_settle(&[a, b], ct + SECOND * 3).await;
    assert_restored(&[a, b]).await;
}

/// B was off with the group in its recycle bin, while A restored it and got a new member. If B
/// replicates first, there is nothing left to restore. The other way round, the old member list
/// of B is the newest one and wins on both, so a server must not do that: see
/// `ProtectionRestore::NotReplicated`.
#[qs_pair_test]
async fn test_repl_restore_protection_after_pull(a: &QueryServer, b: &QueryServer) {
    let ct = initialise(a, b).await;
    let ct = delete(a, ct, &[GROUP], Deleted::Recycled).await;
    repl_settle(&[a, b], ct).await;

    // The tests keep changes for five minutes only.
    assert_eq!(restore(a, ct + SECOND, GROUP).await, Ok(true));
    let add = Modify::Present(
        Attribute::Member,
        Value::ReferN(UUID_IDM_PEOPLE_SELF_NAME_WRITE),
    );
    repl_modify(a, ct + SECOND * 60, GROUP, vec![add]).await;

    let ct = ct + SECOND * 120;
    repl_pull(a, b, ct).await;
    assert_eq!(restore(b, ct + SECOND, GROUP).await, Ok(false));
    repl_settle(&[a, b], ct + SECOND * 2).await;
    assert_restored(&[a, b]).await;
    for server in [a, b] {
        let member = repl_entry(server, UUID_IDM_PEOPLE_SELF_NAME_WRITE).await;
        assert!(member.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(GROUP)));
    }
}

/// One server makes the group a tombstone while the other one restores it: the tombstone
/// wins on both, and nothing brings the group back.
#[qs_pair_test]
async fn test_repl_restore_protection_loses_to_tombstone(a: &QueryServer, b: &QueryServer) {
    let ct = initialise(a, b).await;
    let ct = delete(a, ct, &[GROUP], Deleted::Recycled).await;
    repl_settle(&[a, b], ct).await;

    let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
    let mut txn = a.write(ct).await.unwrap();
    txn.purge_recycled().expect("purge");
    txn.commit().expect("commit");
    assert_eq!(restore(b, ct + SECOND, GROUP).await, Ok(true));
    repl_settle(&[a, b], ct + SECOND * 2).await;

    assert_repl_entry_equal(&[a, b], GROUP).await;
    for server in [a, b] {
        assert!(repl_entry(server, GROUP).await.mask_tombstone().is_none());
        assert_eq!(restore(server, ct + SECOND * 3, GROUP).await, Ok(false));
        let admins = repl_entry(server, UUID_IDM_ADMINS).await;
        assert!(!admins.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(GROUP)));
    }
}

/// One server makes the group a posix group, the other one gives it an account policy. The
/// merge has the classes of one of them and the attributes of both, so it is not valid. An older
/// version moves it to the recycle bin.
async fn check_invalid_merge(a: &QueryServer, b: &QueryServer, restore_on: &[&QueryServer]) {
    let ct = initialise(a, b).await;
    repl_modify(a, ct, GROUP, posix(70_000)).await;
    let mut policy = set(Attribute::AuthSessionExpiry, Value::new_uint32(600));
    policy.push(Modify::Present(
        Attribute::Class,
        EntryClass::AccountPolicy.into(),
    ));
    repl_modify(b, ct + SECOND, GROUP, policy).await;
    OLDER_VERSION.set(true);
    repl_settle(&[a, b], ct + SECOND * 2).await;
    OLDER_VERSION.set(false);
    assert_recycled(&[a, b], GROUP).await;

    // A plain revive removes what the classes don't allow. This is not committed.
    let mut txn = a.write(ct + SECOND * 3).await.unwrap();
    assert_eq!(txn.internal_revive_uuid(GROUP), Ok(()));
    let revived = txn.internal_search_uuid(GROUP).unwrap();
    assert!(!revived.attribute_pres(Attribute::GidNumber));
    drop(txn);

    let mut ct = ct + SECOND * 4;
    for server in restore_on {
        assert_eq!(restore(server, ct, GROUP).await, Ok(true));
        ct += SECOND;
    }
    repl_settle(&[a, b], ct).await;
    assert_restored(&[a, b]).await;

    let group = repl_entry(a, GROUP).await;
    for class in [EntryClass::PosixGroup, EntryClass::AccountPolicy] {
        assert!(group.attribute_equality(Attribute::Class, &class.into()));
    }
    assert_eq!(
        group.get_ava_single_uint32(Attribute::GidNumber),
        Some(70_000)
    );
    assert_eq!(
        group.get_ava_single_uint32(Attribute::AuthSessionExpiry),
        Some(600)
    );
}

#[qs_pair_test]
async fn test_repl_restore_protection_after_invalid_merge(a: &QueryServer, b: &QueryServer) {
    check_invalid_merge(a, b, &[a]).await;
}

#[qs_pair_test]
async fn test_repl_restore_protection_after_invalid_merge_on_both(
    a: &QueryServer,
    b: &QueryServer,
) {
    check_invalid_merge(a, b, &[a, b]).await;
}

/// The group and another one get the same gid number on two servers, so both are deleted. The
/// protecting group comes back, and the other one stays in the recycle bin.
#[qs_pair_test]
async fn test_repl_restore_protection_after_unique_conflict(a: &QueryServer, b: &QueryServer) {
    let ct = initialise(a, b).await;
    let other = Uuid::new_v4();
    let mut txn = b.write(ct).await.unwrap();
    txn.internal_create(vec![entry_init!(
        (Attribute::Class, EntryClass::Group.to_value()),
        (Attribute::Class, EntryClass::PosixGroup.to_value()),
        (Attribute::Name, Value::new_iname("other")),
        (Attribute::GidNumber, Value::new_uint32(70_000)),
        (Attribute::Uuid, Value::Uuid(other))
    )])
    .expect("create");
    txn.commit().expect("commit");
    repl_modify(a, ct + SECOND, GROUP, posix(70_000)).await;
    repl_settle(&[a, b], ct + SECOND * 2).await;
    assert_recycled(&[a, b], GROUP).await;
    assert_recycled(&[a, b], other).await;

    assert_eq!(restore(a, ct + SECOND * 3, GROUP).await, Ok(true));
    assert_eq!(restore(b, ct + SECOND * 4, GROUP).await, Ok(true));
    repl_settle(&[a, b], ct + SECOND * 5).await;
    assert_restored(&[a, b]).await;
    assert_recycled(&[a, b], other).await;
}

/// If the gid number is in use by now, the restore fails and changes nothing. It works once
/// the other group has let go of it.
#[qs_pair_test]
async fn test_repl_restore_protection_can_fail(a: &QueryServer, b: &QueryServer) {
    const OTHER: Uuid = UUID_IDM_PEOPLE_SELF_NAME_WRITE;
    let ct = initialise(a, b).await;
    repl_modify(a, ct, GROUP, posix(70_000)).await;
    let ct = delete(a, ct + SECOND, &[GROUP], Deleted::Recycled).await;
    repl_modify(a, ct, OTHER, posix(70_000)).await;
    let before = repl_entry(a, GROUP).await;

    assert!(restore(a, ct + SECOND, GROUP).await.is_err());
    let after = repl_entry(a, GROUP).await;
    assert_eq!(before, after);
    assert_eq!(before.get_changestate(), after.get_changestate());

    let gid = set(Attribute::GidNumber, Value::new_uint32(70_001));
    repl_modify(a, ct + SECOND * 2, OTHER, gid).await;
    assert_eq!(restore(a, ct + SECOND * 3, GROUP).await, Ok(true));
    repl_settle(&[a, b], ct + SECOND * 4).await;
    assert_restored(&[a, b]).await;
}
