//! Kubidm: a migration that runs on one replica must not undo what was changed on another one.
//! It writes the shipped definition of every built-in entry again, and only a value that it
//! really changes may get a new change id. See "Migrations and Change Identifiers" in
//! `replication_design_and_notes.md`.

use super::{
    assert_repl_entry_equal, repl_entry, repl_modify, repl_session_setup, repl_settle,
    repl_settle_pair, FirstPull,
};
use crate::prelude::*;
use crate::repl::cid::Cid;
use crate::repl::entry::State;
use crate::server::builtin_missing::tests::{remigrate, start_up};
use crate::server::migrations::write_builtin_acps_of_1_12;
use std::collections::BTreeMap;
use std::sync::Arc;

const SECOND: Duration = Duration::from_secs(1);

/// A group that ships with a member, and that the tests add to and remove from.
const GROUP: Uuid = UUID_IDM_HIGH_PRIVILEGE;

#[derive(Debug, Clone, Copy)]
enum Migration {
    /// A pre-release writes the built-in entries at every start.
    PreReleaseStart,
    /// `kubidmd domain remigrate`
    Remigrate,
}

impl Migration {
    async fn run(self, server: &QueryServer, ct: Duration) {
        match self {
            Migration::PreReleaseStart => {
                // As if a pre-release had run before, also when the tests are built as a
                // release.
                repl_modify(
                    server,
                    ct,
                    UUID_DOMAIN_INFO,
                    vec![
                        Modify::Purged(Attribute::DomainDevelopmentTaint),
                        Modify::Present(Attribute::DomainDevelopmentTaint, Value::Bool(true)),
                    ],
                )
                .await;
                start_up(server, ct + SECOND).await
            }
            Migration::Remigrate => remigrate(server, ct + SECOND).await,
        }
    }
}

fn add_member(member: Uuid) -> Vec<Modify> {
    vec![Modify::Present(Attribute::Member, Value::ReferN(member))]
}

fn remove_member(member: Uuid) -> Vec<Modify> {
    vec![Modify::Removed(
        Attribute::Member,
        PartialValue::Refer(member),
    )]
}

async fn has_member(server: &QueryServer, group: Uuid, member: Uuid) -> bool {
    let group_has = repl_entry(server, group)
        .await
        .attribute_equality(Attribute::Member, &PartialValue::Refer(member));
    // What access is decided by.
    let member_has = repl_entry(server, member)
        .await
        .attribute_equality(Attribute::DirectMemberOf, &PartialValue::Refer(group));
    assert_eq!(group_has, member_has);
    group_has
}

async fn attr_cid(server: &QueryServer, uuid: Uuid, attr: Attribute) -> Option<Cid> {
    repl_entry(server, uuid)
        .await
        .get_changestate()
        .get_attr_cid(&attr)
        .copied()
}

/// All live entries, with their change ids.
async fn all_entries(
    server: &QueryServer,
) -> BTreeMap<Uuid, (Arc<EntrySealedCommitted>, BTreeMap<Attribute, Cid>)> {
    let mut txn = server.read().await.unwrap();
    txn.internal_search(filter_all!(f_pres(Attribute::Class)))
        .expect("search")
        .into_iter()
        .filter_map(|entry| match entry.get_changestate().current() {
            State::Live { changes, .. } => {
                let changes = changes.clone();
                Some((entry.get_uuid(), (entry, changes)))
            }
            State::Tombstone { .. } => None,
        })
        .collect()
}

/// While B is down, or before it has pulled, a member is added to a built-in group on A,
/// another one is removed, and an OAuth2 client is renamed. Then B runs the migration, later
/// than the changes. All of them must survive on both servers.
async fn check_changes_survive(
    a: &QueryServer,
    b: &QueryServer,
    migration: Migration,
    first: FirstPull,
) {
    let ct = duration_from_epoch_now();
    let setup = repl_session_setup(&[a, b], ct).await;
    let (removed, added) = (setup.account, setup.client);
    let ct = ct + SECOND;
    repl_modify(a, ct, GROUP, add_member(removed)).await;
    repl_settle(&[a, b], ct + SECOND).await;
    assert!(has_member(b, GROUP, removed).await);

    let ct = ct + SECOND * 2;
    repl_modify(a, ct, GROUP, remove_member(removed)).await;
    repl_modify(a, ct + SECOND, GROUP, add_member(added)).await;
    repl_modify(
        a,
        ct + SECOND,
        setup.client,
        vec![
            Modify::Purged(Attribute::Name),
            Modify::Present(Attribute::Name, Value::new_iname("renamed_client")),
        ],
    )
    .await;
    let spn = repl_entry(a, setup.client)
        .await
        .get_ava_single(Attribute::Spn);

    let ct = ct + SECOND * 2;
    migration.run(b, ct).await;
    // Not received yet.
    assert!(has_member(b, GROUP, removed).await);
    assert!(!has_member(b, GROUP, added).await);

    repl_settle_pair(a, b, first, ct + SECOND * 2).await;

    for server in [a, b] {
        assert!(!has_member(server, GROUP, removed).await);
        assert!(has_member(server, GROUP, added).await);
        // A shipped one.
        assert!(has_member(server, GROUP, UUID_IDM_ADMINS).await);
        let client = repl_entry(server, setup.client).await;
        assert_eq!(client.get_ava_single(Attribute::Spn), spn);
    }
    for uuid in [GROUP, setup.client] {
        assert_repl_entry_equal(&[a, b], uuid).await;
    }
}

#[qs_pair_test]
async fn test_repl_member_changes_survive_pre_release_start_b_first(
    a: &QueryServer,
    b: &QueryServer,
) {
    check_changes_survive(a, b, Migration::PreReleaseStart, FirstPull::BFromA).await;
}

#[qs_pair_test]
async fn test_repl_member_changes_survive_pre_release_start_a_first(
    a: &QueryServer,
    b: &QueryServer,
) {
    check_changes_survive(a, b, Migration::PreReleaseStart, FirstPull::AFromB).await;
}

#[qs_pair_test]
async fn test_repl_member_changes_survive_remigrate_b_first(a: &QueryServer, b: &QueryServer) {
    check_changes_survive(a, b, Migration::Remigrate, FirstPull::BFromA).await;
}

#[qs_pair_test]
async fn test_repl_member_changes_survive_remigrate_a_first(a: &QueryServer, b: &QueryServer) {
    check_changes_survive(a, b, Migration::Remigrate, FirstPull::AFromB).await;
}

/// The classes of a built-in entry are written by a migration too. While B has not received it
/// yet, A makes a built-in group a POSIX group, deletes another one, and revives a third.
#[qs_pair_test]
async fn test_repl_class_changes_survive_pre_release_start(a: &QueryServer, b: &QueryServer) {
    const POSIX: Uuid = UUID_IDM_PEOPLE_ADMINS;
    const DELETED: Uuid = UUID_IDM_RADIUS_SERVERS;
    const REVIVED: Uuid = UUID_IDM_MAIL_SERVERS;
    let is_live = |entry: &EntrySealedCommitted| entry.mask_recycled_ts().is_some();

    let ct = duration_from_epoch_now();
    repl_session_setup(&[a, b], ct).await;
    // With its access control profile, which needs it.
    let delete = |uuid, profile| {
        filter!(f_or!([
            f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)),
            f_eq(Attribute::Uuid, PartialValue::Uuid(profile))
        ]))
    };
    let ct = ct + SECOND;
    let mut txn = a.write(ct).await.unwrap();
    txn.internal_delete(&delete(REVIVED, UUID_IDM_ACP_MAIL_SERVERS))
        .expect("delete");
    txn.commit().expect("commit");
    repl_settle(&[a, b], ct + SECOND).await;
    assert!(!is_live(repl_entry(b, REVIVED).await.as_ref()));

    let ct = ct + SECOND * 2;
    let mut txn = a.write(ct).await.unwrap();
    txn.internal_modify_uuid(
        POSIX,
        &ModifyList::new_list(vec![
            Modify::Present(Attribute::Class, EntryClass::PosixGroup.to_value()),
            Modify::Present(Attribute::GidNumber, Value::new_uint32(70_000)),
        ]),
    )
    .expect("modify");
    txn.internal_delete(&delete(DELETED, UUID_IDM_ACP_RADIUS_SERVERS_V1))
        .expect("delete");
    txn.internal_revive_uuid(REVIVED).expect("revive");
    txn.commit().expect("commit");

    let ct = ct + SECOND;
    Migration::PreReleaseStart.run(b, ct).await;
    repl_settle(&[a, b], ct + SECOND * 2).await;

    for server in [a, b] {
        let posix = repl_entry(server, POSIX).await;
        assert!(is_live(posix.as_ref()));
        assert!(posix.attribute_equality(Attribute::Class, &EntryClass::PosixGroup.into()));
        assert!(!is_live(repl_entry(server, DELETED).await.as_ref()));
        assert!(is_live(repl_entry(server, REVIVED).await.as_ref()));
    }
    for uuid in [POSIX, DELETED, REVIVED] {
        assert_repl_entry_equal(&[a, b], uuid).await;
    }
}

/// An upgrade to a new domain level leaves the member lists alone that it doesn't change, so
/// what is changed on a server that is already upgraded survives the upgrade of the next one.
/// With one server, as this version does not replicate at the previous level.
#[qs_test(domain_level = DOMAIN_LEVEL_1_12)]
async fn test_domain_upgrade_keeps_change_ids_of_members(server: &QueryServer) {
    let before = all_entries(server).await;

    start_up(server, duration_from_epoch_now() + SECOND).await;

    let after = all_entries(server).await;
    let mut unchanged = 0;
    for (uuid, (entry_before, changes_before)) in &before {
        let Some((entry, changes)) = after.get(uuid) else {
            continue;
        };
        let members = entry.get_ava_set(Attribute::Member);
        if members != entry_before.get_ava_set(Attribute::Member) {
            continue;
        }
        unchanged += usize::from(members.is_some());
        assert_eq!(
            changes.get(&Attribute::Member),
            changes_before.get(&Attribute::Member),
            "{uuid}"
        );
    }
    assert!(unchanged > 0);
}

/// Starting a pre-release again writes nothing that would replicate: not to a built-in entry,
/// nor to one that an administrator made.
#[qs_pair_test]
async fn test_repl_pre_release_start_is_not_a_change(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    // Has an OAuth2 client, which the migration modifies as well.
    repl_session_setup(&[a, b], ct).await;
    // Settles the flag that `run` writes.
    Migration::PreReleaseStart.run(b, ct + SECOND).await;

    let before = all_entries(b).await;
    start_up(b, ct + SECOND * 3).await;
    let after = all_entries(b).await;

    assert_eq!(before.len(), after.len());
    for (uuid, (entry, changes)) in &after {
        let (entry_before, changes_before) = &before[uuid];
        assert_eq!(entry, entry_before, "{uuid}");
        assert_eq!(changes, changes_before, "{uuid}");
        assert_eq!(
            entry.get_ava_set(Attribute::LastModifiedCid),
            entry_before.get_ava_set(Attribute::LastModifiedCid),
            "{uuid}"
        );
    }
}

/// What a migration really changes is a change, and replicates. The other attributes of the
/// entry keep their change ids.
#[qs_pair_test]
async fn test_repl_real_migration_change_replicates(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let setup = repl_session_setup(&[a, b], ct).await;
    let shipped = repl_entry(a, GROUP)
        .await
        .get_ava_single(Attribute::Description);
    let ct = ct + SECOND;
    repl_modify(a, ct, GROUP, add_member(setup.account)).await;
    repl_modify(
        a,
        ct,
        GROUP,
        vec![
            Modify::Purged(Attribute::Description),
            Modify::Present(Attribute::Description, Value::new_utf8s("changed")),
        ],
    )
    .await;
    repl_settle(&[a, b], ct + SECOND).await;
    let member_cid = attr_cid(b, GROUP, Attribute::Member).await;
    let description_cid = attr_cid(b, GROUP, Attribute::Description).await;
    assert!(member_cid.is_some());

    let ct = ct + SECOND * 2;
    Migration::Remigrate.run(b, ct).await;
    assert_eq!(attr_cid(b, GROUP, Attribute::Member).await, member_cid);
    assert!(attr_cid(b, GROUP, Attribute::Description).await > description_cid);

    repl_settle(&[a, b], ct + SECOND * 2).await;
    for server in [a, b] {
        let group = repl_entry(server, GROUP).await;
        assert_eq!(group.get_ava_single(Attribute::Description), shipped);
        assert!(has_member(server, GROUP, setup.account).await);
    }
    assert_repl_entry_equal(&[a, b], GROUP).await;
}

/// The known limit: replication keeps the newest list as a whole. If the migration has to add
/// a shipped member, its list replaces one that was changed elsewhere in the meantime. If
/// this fails because that got better, update the design document.
#[qs_pair_test]
async fn test_repl_migration_that_adds_a_member_replaces_the_list(
    a: &QueryServer,
    b: &QueryServer,
) {
    let ct = duration_from_epoch_now();
    let setup = repl_session_setup(&[a, b], ct).await;
    let ct = ct + SECOND;
    // Every migration adds it again.
    repl_modify(a, ct, GROUP, remove_member(UUID_IDM_ADMINS)).await;
    repl_settle(&[a, b], ct + SECOND).await;

    let ct = ct + SECOND * 2;
    repl_modify(a, ct, GROUP, add_member(setup.account)).await;
    Migration::Remigrate.run(b, ct + SECOND).await;
    repl_settle(&[a, b], ct + SECOND * 3).await;

    for server in [a, b] {
        assert!(has_member(server, GROUP, UUID_IDM_ADMINS).await);
        assert!(!has_member(server, GROUP, setup.account).await);
    }
    assert_repl_entry_equal(&[a, b], GROUP).await;
}

/// How an administrator changes a built-in access control profile.
#[derive(Debug, Clone, Copy)]
enum AcpChange {
    /// Take away the right to modify, which it ships with.
    RemoveModify,
    /// Let it create entries, which it doesn't by default.
    AddCreate,
}

impl AcpChange {
    fn modlist(self) -> Vec<Modify> {
        match self {
            AcpChange::RemoveModify => [
                Attribute::AcpModifyPresentAttr,
                Attribute::AcpModifyRemovedAttr,
                Attribute::AcpModifyClass,
                Attribute::AcpModifyPresentClass,
                Attribute::AcpModifyRemoveClass,
            ]
            .into_iter()
            .map(Modify::Purged)
            .chain([Modify::Removed(
                Attribute::Class,
                EntryClass::AccessControlModify.into(),
            )])
            .collect(),
            AcpChange::AddCreate => vec![
                Modify::Present(Attribute::Class, EntryClass::AccessControlCreate.to_value()),
                Modify::Present(
                    Attribute::AcpCreateAttr,
                    Value::new_iutf8n(Attribute::Name.as_str()),
                ),
                Modify::Present(Attribute::AcpCreateClass, EntryClass::Person.to_value()),
            ],
        }
    }

    /// The profile has the change, and not only a part of it.
    fn is_in(self, profile: &EntrySealedCommitted) -> bool {
        let (class, attrs) = match self {
            AcpChange::RemoveModify => (
                EntryClass::AccessControlModify,
                [
                    Attribute::AcpModifyPresentAttr,
                    Attribute::AcpModifyRemovedAttr,
                ],
            ),
            AcpChange::AddCreate => (
                EntryClass::AccessControlCreate,
                [Attribute::AcpCreateAttr, Attribute::AcpCreateClass],
            ),
        };
        let has_class = profile.attribute_equality(Attribute::Class, &class.into());
        for attr in attrs {
            assert_eq!(profile.attribute_pres(attr), has_class, "{self:?}");
        }
        has_class == matches!(self, AcpChange::AddCreate)
    }
}

/// A profile whose definition differs between 1.12 and 1.13, with the right to modify.
const CHANGED_ACP: Uuid = UUID_IDM_ACP_PEOPLE_MANAGE_V1;
/// One that only grants search in both.
const CHANGED_SEARCH_ACP: Uuid = UUID_IDM_ACP_PEOPLE_READ_V1;

/// The profile is live and the same on both servers, with all of the change or none of it.
async fn assert_acp_consistent(
    a: &QueryServer,
    b: &QueryServer,
    acp: Uuid,
    change: AcpChange,
    survives: bool,
) {
    for server in [a, b] {
        let profile = repl_entry(server, acp).await;
        assert!(profile.mask_recycled_ts().is_some(), "{change:?}");
        assert_eq!(change.is_in(&profile), survives, "{change:?}");
    }
    assert_repl_entry_equal(&[a, b], acp).await;
}

/// `domain remigrate` on B changes the profile there and back, while A has changed its classes.
/// The profile must not end up as a conflict. The change is lost, see
/// `kubidm_keep_acp_consistent`.
async fn check_acp_remigrate(a: &QueryServer, b: &QueryServer, acp: Uuid, change: AcpChange) {
    let ct = duration_from_epoch_now();
    repl_session_setup(&[a, b], ct).await;
    let ct = ct + SECOND;
    repl_modify(a, ct, acp, change.modlist()).await;
    Migration::Remigrate.run(b, ct).await;
    repl_settle(&[a, b], ct + SECOND * 2).await;
    assert_acp_consistent(a, b, acp, change, false).await;
}

#[qs_pair_test]
async fn test_repl_acp_class_removed_vs_remigrate(a: &QueryServer, b: &QueryServer) {
    check_acp_remigrate(a, b, CHANGED_ACP, AcpChange::RemoveModify).await;
}

#[qs_pair_test]
async fn test_repl_acp_class_added_vs_remigrate(a: &QueryServer, b: &QueryServer) {
    check_acp_remigrate(a, b, CHANGED_ACP, AcpChange::AddCreate).await;
}

/// Both servers have the profiles of 1.12. A is upgraded, the administrator changes a profile
/// on it, and B is upgraded. This version does not replicate at the level of 1.12, so only
/// the profiles are those of 1.12. The migration is the one of the upgrade.
async fn check_acp_upgrade(a: &QueryServer, b: &QueryServer, acp: Uuid, change: AcpChange) {
    async fn upgrade(server: &QueryServer, ct: Duration) {
        let mut txn = server.write(ct).await.unwrap();
        txn.domain_remigrate(DOMAIN_LEVEL_1_12).expect("migrate");
        txn.commit().expect("commit");
    }

    let ct = duration_from_epoch_now();
    repl_session_setup(&[a, b], ct).await;
    let ct = ct + SECOND;
    let shipped = repl_entry(a, acp).await;
    let mut txn = a.write(ct).await.unwrap();
    write_builtin_acps_of_1_12(&mut txn).expect("write");
    txn.commit().expect("commit");
    repl_settle(&[a, b], ct + SECOND).await;
    // Otherwise this tests nothing.
    assert_ne!(repl_entry(b, acp).await, shipped);

    let ct = ct + SECOND * 2;
    upgrade(a, ct).await;
    repl_modify(a, ct + SECOND, acp, change.modlist()).await;
    upgrade(b, ct + SECOND * 2).await;
    repl_settle(&[a, b], ct + SECOND * 3).await;
    assert_acp_consistent(a, b, acp, change, false).await;
}

#[qs_pair_test]
async fn test_repl_acp_class_removed_vs_upgrade(a: &QueryServer, b: &QueryServer) {
    check_acp_upgrade(a, b, CHANGED_ACP, AcpChange::RemoveModify).await;
}

#[qs_pair_test]
async fn test_repl_acp_class_added_vs_upgrade(a: &QueryServer, b: &QueryServer) {
    check_acp_upgrade(a, b, CHANGED_ACP, AcpChange::AddCreate).await;
}

#[qs_pair_test]
async fn test_repl_acp_class_added_to_search_vs_upgrade(a: &QueryServer, b: &QueryServer) {
    check_acp_upgrade(a, b, CHANGED_SEARCH_ACP, AcpChange::AddCreate).await;
}

/// A start of a pre-release does not change a profile, so the change survives.
#[qs_pair_test]
async fn test_repl_acp_class_removed_vs_pre_release_start(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    repl_session_setup(&[a, b], ct).await;
    let ct = ct + SECOND;
    let change = AcpChange::RemoveModify;
    repl_modify(a, ct, CHANGED_ACP, change.modlist()).await;
    Migration::PreReleaseStart.run(b, ct).await;
    repl_settle(&[a, b], ct + SECOND * 2).await;
    assert_acp_consistent(a, b, CHANGED_ACP, change, true).await;
}
