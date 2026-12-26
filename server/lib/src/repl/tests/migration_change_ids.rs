//! Kubidm: a migration that runs on one replica must not undo what was changed on another one.
//! It writes the shipped definition of every built-in entry again, and only a value that it
//! really changes may get a new change id. See "Migrations and Change Identifiers" in
//! `replication_design_and_notes.md`.

use super::{
    assert_repl_entry_equal, repl_entry, repl_initialise, repl_modify, repl_pull,
    repl_session_setup, repl_settle, repl_settle_pair, FirstPull, ReplSessionSetup,
};
use crate::constants::KUBIDM_EXTENSION_TGT_LEVEL;
use crate::prelude::*;
use crate::repl::cid::Cid;
use crate::repl::entry::State;
use crate::server::builtin_missing::tests::{delete, reap, remigrate, start_up, Deleted};
use crate::server::migrations::{kubidm_extension_access_control_profiles, START_AS_RELEASE};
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

/// Members of [GROUP] that upstream 1.12 did not ship.
const NEW_IN_1_13: [Uuid; 2] = [UUID_IDM_APPROVAL_ADMINS, UUID_IDM_DYNGROUP_ADMINS];

/// Make both servers look like they were never upgraded from 1.12, with the same member list
/// under the same change id. They replicate before that, as this version does not do so at the
/// level of 1.12.
async fn back_to_1_12(a: &QueryServer, b: &QueryServer, ct: Duration) {
    let remove = NEW_IN_1_13.into_iter().flat_map(remove_member).collect();
    repl_modify(a, ct, GROUP, remove).await;
    repl_settle(&[a, b], ct + SECOND).await;
    for server in [a, b] {
        repl_modify(
            server,
            ct + SECOND * 2,
            UUID_DOMAIN_INFO,
            vec![
                Modify::Purged(Attribute::Version),
                Modify::Present(Attribute::Version, Value::new_uint32(DOMAIN_LEVEL_1_12)),
            ],
        )
        .await;
        assert_eq!(
            server.read().await.unwrap().get_domain_version(),
            DOMAIN_LEVEL_1_12
        );
        assert!(!has_member(server, GROUP, NEW_IN_1_13[0]).await);
    }
}

/// A is upgraded from 1.12, and an administrator changes the members of a group on it that the
/// upgrade adds members to. Then B is upgraded. It must not undo the changes.
async fn check_changes_survive_upgrade(a: &QueryServer, b: &QueryServer, first: FirstPull) {
    let ct = duration_from_epoch_now();
    let setup = repl_session_setup(&[a, b], ct).await;
    let (removed, added) = (setup.account, setup.client);
    let ct = ct + SECOND;
    repl_modify(a, ct, GROUP, add_member(removed)).await;
    back_to_1_12(a, b, ct + SECOND).await;

    let ct = ct + SECOND * 10;
    start_up(a, ct).await;
    repl_modify(a, ct + SECOND, GROUP, remove_member(removed)).await;
    repl_modify(a, ct + SECOND, GROUP, remove_member(UUID_IDM_ADMINS)).await;
    repl_modify(a, ct + SECOND * 2, GROUP, add_member(added)).await;

    let ct = ct + SECOND * 3;
    start_up(b, ct).await;
    // Not received yet, but upgraded.
    assert!(!has_member(b, GROUP, added).await);
    assert!(has_member(b, GROUP, NEW_IN_1_13[0]).await);

    repl_settle_pair(a, b, first, ct + SECOND).await;
    for server in [a, b] {
        assert!(has_member(server, GROUP, added).await);
        assert!(!has_member(server, GROUP, removed).await);
        // Also a shipped one that was removed.
        assert!(!has_member(server, GROUP, UUID_IDM_ADMINS).await);
        for member in NEW_IN_1_13 {
            assert!(has_member(server, GROUP, member).await);
        }
    }
    assert_repl_entry_equal(&[a, b], GROUP).await;
}

#[qs_pair_test]
async fn test_repl_member_changes_survive_upgrade_b_first(a: &QueryServer, b: &QueryServer) {
    check_changes_survive_upgrade(a, b, FirstPull::BFromA).await;
}

#[qs_pair_test]
async fn test_repl_member_changes_survive_upgrade_a_first(a: &QueryServer, b: &QueryServer) {
    check_changes_survive_upgrade(a, b, FirstPull::AFromB).await;
}

/// A change on the server that is not upgraded yet survives as well, with the shipped members
/// that both upgrades add.
#[qs_pair_test]
async fn test_repl_member_added_before_the_last_upgrade_survives(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let setup = repl_session_setup(&[a, b], ct).await;
    back_to_1_12(a, b, ct + SECOND).await;

    let ct = ct + SECOND * 10;
    start_up(a, ct).await;
    repl_modify(b, ct + SECOND, GROUP, add_member(setup.account)).await;
    start_up(b, ct + SECOND * 2).await;
    repl_settle(&[a, b], ct + SECOND * 3).await;

    for server in [a, b] {
        assert!(has_member(server, GROUP, setup.account).await);
        assert!(has_member(server, GROUP, NEW_IN_1_13[0]).await);
    }
    assert_repl_entry_equal(&[a, b], GROUP).await;
}

/// Without a change by an administrator, both upgrades end with the same list and change id.
#[qs_pair_test]
async fn test_repl_upgrades_agree_on_members(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    repl_session_setup(&[a, b], ct).await;
    back_to_1_12(a, b, ct + SECOND).await;
    let member_cid = attr_cid(a, GROUP, Attribute::Member).await;

    let ct = ct + SECOND * 10;
    start_up(a, ct).await;
    start_up(b, ct + SECOND).await;
    // Before anything is replicated.
    let [on_a, on_b] = [repl_entry(a, GROUP).await, repl_entry(b, GROUP).await];
    assert!(on_a.attribute_equality(Attribute::Member, &PartialValue::Refer(NEW_IN_1_13[0])));
    assert_eq!(
        on_a.get_ava_set(Attribute::Member),
        on_b.get_ava_set(Attribute::Member)
    );
    for server in [a, b] {
        assert_eq!(attr_cid(server, GROUP, Attribute::Member).await, member_cid);
    }
    repl_settle(&[a, b], ct + SECOND * 2).await;
    assert_repl_entry_equal(&[a, b], GROUP).await;
}

/// Why the shipped members of a domain level must not change once it is released, see
/// `shipped_groups_guard`: builds that ship different members for the same level leave
/// different lists under one change id. Replication does not repair that, only the next change
/// of the group, or a migration on the server with the shorter list. In this test the list is
/// newer than the marker, as if Kubidm had been running before the upgrade.
#[qs_pair_test]
async fn test_repl_upgrades_with_different_builds_disagree(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    repl_session_setup(&[a, b], ct).await;
    back_to_1_12(a, b, ct + SECOND).await;

    let ct = ct + SECOND * 10;
    start_up(b, ct).await;
    start_up(a, ct).await;
    // As if the build of A shipped one member less.
    let missing = NEW_IN_1_13[0];
    let mut txn = a.write(ct + SECOND).await.unwrap();
    txn.kubidm_modify_as_upgrade(GROUP, remove_member(missing));
    txn.commit().expect("commit");

    repl_settle(&[a, b], ct + SECOND * 2).await;
    assert!(!has_member(a, GROUP, missing).await);
    assert!(has_member(b, GROUP, missing).await);
    assert_eq!(
        attr_cid(a, GROUP, Attribute::Member).await,
        attr_cid(b, GROUP, Attribute::Member).await
    );

    // The later build runs on A.
    Migration::Remigrate.run(a, ct + SECOND * 3).await;
    repl_settle(&[a, b], ct + SECOND * 5).await;
    for server in [a, b] {
        assert!(has_member(server, GROUP, missing).await);
    }
    assert_repl_entry_equal(&[a, b], GROUP).await;
}

/// Members of [GROUP] that upstream does not ship at any level.
const FORK_MEMBERS: [Uuid; 4] = [
    UUID_IDM_APPROVAL_ADMINS,
    UUID_IDM_SCIM_PROVISIONING_ADMINS,
    UUID_IDM_DYNGROUP_ADMINS,
    UUID_IDM_ACCESS_REVIEW_ADMINS,
];

/// Make both servers look like an upstream database at the target domain level: without the
/// marker of the extension level, the mark of a pre-release, and the members of the fork. Returns
/// a later time.
async fn setup_upstream_1_13(a: &QueryServer, b: &QueryServer) -> (ReplSessionSetup, Duration) {
    let marker = [UUID_KUBIDM_EXTENSION_INFO];
    let ct = delete(a, duration_from_epoch_now(), &marker, Deleted::Tombstone).await;
    let ct = reap(a, ct).await;
    let remove = FORK_MEMBERS.into_iter().flat_map(remove_member).collect();
    repl_modify(a, ct, GROUP, remove).await;
    set_pre_release_mark(a, ct, None).await;
    let setup = repl_session_setup(&[a, b], ct + SECOND).await;
    (setup, ct + SECOND * 2)
}

async fn assert_fork_members(server: &QueryServer) {
    for member in FORK_MEMBERS {
        assert!(has_member(server, GROUP, member).await);
    }
}

/// The first start of Kubidm on an upstream database that has the target domain level runs no
/// domain migration, but the extension levels add members. On B that must not undo what was
/// changed on A in the meantime.
#[qs_pair_test]
async fn test_repl_member_changes_survive_conversion(a: &QueryServer, b: &QueryServer) {
    let (setup, ct) = setup_upstream_1_13(a, b).await;

    start_up(a, ct).await;
    assert_fork_members(a).await;
    repl_modify(a, ct + SECOND, GROUP, add_member(setup.account)).await;
    repl_modify(a, ct + SECOND, GROUP, remove_member(UUID_IDM_ADMINS)).await;
    start_up(b, ct + SECOND * 2).await;
    assert_fork_members(b).await;
    assert!(!has_member(b, GROUP, setup.account).await);

    repl_settle(&[a, b], ct + SECOND * 3).await;
    for server in [a, b] {
        assert!(has_member(server, GROUP, setup.account).await);
        assert!(!has_member(server, GROUP, UUID_IDM_ADMINS).await);
        assert_fork_members(server).await;
    }
    assert_repl_entry_equal(&[a, b], GROUP).await;

    // The next start does not add the removed member again. Only that of a pre-release does, so
    // this is not the whole start.
    let mut txn = b.write(ct + SECOND * 5).await.unwrap();
    txn.kubidm_complete_member_lists().expect("complete");
    txn.commit().expect("commit");
    assert!(!has_member(b, GROUP, UUID_IDM_ADMINS).await);
}

/// The start of a release: no domain migration runs at the target level.
async fn start_up_as_release(server: &QueryServer, ct: Duration) {
    START_AS_RELEASE.set(true);
    start_up(server, ct).await;
    START_AS_RELEASE.set(false);
}

/// An administrator removed members that upstream ships while the database still ran upstream.
/// No start of Kubidm gives that access back.
#[qs_pair_test]
async fn test_repl_conversion_keeps_removed_members(a: &QueryServer, b: &QueryServer) {
    const REMOVED: [(Uuid, Uuid); 2] = [
        (UUID_IDM_PEOPLE_ADMINS, UUID_IDM_ADMINS),
        (GROUP, UUID_IDM_RADIUS_SERVERS),
    ];
    let (_, ct) = setup_upstream_1_13(a, b).await;
    for (group, member) in REMOVED {
        assert!(has_member(a, group, member).await);
        repl_modify(a, ct, group, remove_member(member)).await;
    }
    repl_settle(&[a, b], ct + SECOND).await;

    // The second round is a restart.
    for round in 0..2 {
        let ct = ct + SECOND * (10 + round * 10);
        start_up_as_release(a, ct).await;
        start_up_as_release(b, ct + SECOND * 2).await;
        repl_settle(&[a, b], ct + SECOND * 4).await;
        for server in [a, b] {
            for (group, member) in REMOVED {
                assert!(!has_member(server, group, member).await);
            }
            assert_fork_members(server).await;
        }
        assert_repl_entry_equal(&[a, b], GROUP).await;
        assert_repl_entry_equal(&[a, b], UUID_IDM_PEOPLE_ADMINS).await;
    }
}

/// The class keeps its change id only in an upgrade to a new domain level. The first start on an
/// upstream database does not need that, as it changes the class of no group: a limit for
/// temporary access that was set on A for any built-in group is still there after that of B.
#[qs_pair_test]
async fn test_repl_conversion_changes_no_class(a: &QueryServer, b: &QueryServer) {
    // Unlike in `setup_upstream_1_13`, the groups of the fork are gone too.
    let mut fork: Vec<Uuid> = kubidm_extension_access_control_profiles(KUBIDM_EXTENSION_TGT_LEVEL)
        .iter()
        .filter_map(|profile| profile.get_uuid())
        .collect();
    fork.extend(FORK_MEMBERS);
    let ct = delete(a, duration_from_epoch_now(), &fork, Deleted::Tombstone).await;
    let ct = reap(a, ct).await;
    let marker = [UUID_KUBIDM_EXTENSION_INFO];
    let ct = delete(a, ct, &marker, Deleted::Tombstone).await;
    let ct = reap(a, ct).await;
    set_pre_release_mark(a, ct, None).await;
    repl_session_setup(&[a, b], ct + SECOND).await;
    let ct = ct + SECOND * 5;
    let before = all_entries(b).await;
    assert!(!before.contains_key(&UUID_IDM_APPROVAL_ADMINS));

    start_up_as_release(a, ct).await;
    let mut limited = Vec::new();
    for (uuid, (entry, _)) in &before {
        if *uuid >= UUID_ANONYMOUS
            || !entry.attribute_equality(Attribute::Class, &EntryClass::Group.into())
        {
            continue;
        }
        let limit = ModifyList::new_list(vec![
            Modify::Present(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
            Modify::Present(Attribute::MaxGrantDuration, Value::new_uint32(3600)),
        ]);
        let mut txn = a.write(ct + SECOND).await.unwrap();
        // Not every group can have one, such as a dynamic group.
        if txn.internal_modify_uuid(*uuid, &limit).is_ok() {
            txn.commit().expect("commit");
            limited.push(*uuid);
        }
    }
    assert!(limited.contains(&GROUP));
    assert!(limited.contains(&UUID_IDM_PEOPLE_SELF_NAME_WRITE));

    start_up_as_release(b, ct + SECOND * 2).await;
    let after = all_entries(b).await;
    for (uuid, (entry, changes)) in &before {
        if !entry.attribute_equality(Attribute::Class, &EntryClass::Group.into()) {
            continue;
        }
        let (entry_after, changes_after) = &after[uuid];
        assert_eq!(
            entry.get_ava_set(Attribute::Class),
            entry_after.get_ava_set(Attribute::Class)
        );
        assert_eq!(
            changes.get(&Attribute::Class),
            changes_after.get(&Attribute::Class)
        );
    }

    repl_settle(&[a, b], ct + SECOND * 3).await;
    for uuid in limited {
        for server in [a, b] {
            let group = repl_entry(server, uuid).await;
            assert!(group.mask_recycled_ts().is_some());
            assert!(
                group.attribute_equality(Attribute::Class, &EntryClass::TimeBoundedGrant.into())
            );
            assert!(group.attribute_pres(Attribute::MaxGrantDuration));
        }
        assert_repl_entry_equal(&[a, b], uuid).await;
    }
}

/// Servers that run upstream must not replicate with Kubidm. A receives a change of the list that B
/// made while it still ran upstream, and B becomes Kubidm before it pulls from A. Then the lists
/// differ under one change id, and are newer than the marker of A. A restart does not repair that.
/// For the groups in `idm_high_privilege`, the next pull does, see `consumer_keep_protected`. Any
/// other list needs a refresh of the server that lacks members.
#[qs_pair_test]
async fn test_repl_conversion_after_a_pull_from_upstream(a: &QueryServer, b: &QueryServer) {
    let (setup, ct) = setup_upstream_1_13(a, b).await;
    start_up_as_release(a, ct).await;
    repl_modify(b, ct + SECOND * 2, GROUP, add_member(setup.account)).await;
    assert!(repl_pull(b, a, ct + SECOND * 3).await);
    start_up_as_release(b, ct + SECOND * 4).await;
    repl_settle(&[a, b], ct + SECOND * 6).await;

    start_up_as_release(a, ct + SECOND * 7).await;
    start_up_as_release(b, ct + SECOND * 9).await;
    repl_settle(&[a, b], ct + SECOND * 11).await;
    for server in [a, b] {
        assert_fork_members(server).await;
        assert!(has_member(server, GROUP, setup.account).await);
    }
    assert_repl_entry_equal(&[a, b], GROUP).await;

    let mut from = b.read().await.unwrap();
    let mut to = a.write(ct + SECOND * 12).await.unwrap();
    repl_initialise(&mut from, &mut to).expect("refresh");
    to.commit().expect("commit");
    drop(from);
    repl_settle(&[a, b], ct + SECOND * 13).await;
    for server in [a, b] {
        assert_fork_members(server).await;
        assert!(has_member(server, GROUP, setup.account).await);
    }
    assert_repl_entry_equal(&[a, b], GROUP).await;
}

/// B still ran upstream when A started, against the documentation. The marker of A
/// replicates to B, so that B does not run the migrations of the extension levels.
#[qs_pair_test]
async fn test_repl_conversion_while_the_other_server_runs(a: &QueryServer, b: &QueryServer) {
    let (_, ct) = setup_upstream_1_13(a, b).await;

    start_up(a, ct).await;
    repl_settle(&[a, b], ct + SECOND).await;
    assert!(!has_member(b, GROUP, UUID_IDM_APPROVAL_ADMINS).await);

    start_up(b, ct + SECOND * 2).await;
    repl_settle(&[a, b], ct + SECOND * 3).await;
    for server in [a, b] {
        assert_fork_members(server).await;
    }
    assert_repl_entry_equal(&[a, b], GROUP).await;
}

/// Servers that were converted with different versions hold different lists under one change
/// id. The first start of A with the version of B repairs that.
#[qs_pair_test]
async fn test_repl_conversion_with_different_builds(a: &QueryServer, b: &QueryServer) {
    let (_, ct) = setup_upstream_1_13(a, b).await;
    let missing = FORK_MEMBERS[3];

    start_up(a, ct).await;
    start_up(b, ct + SECOND).await;
    // As if the build of A shipped one member less.
    let mut txn = a.write(ct + SECOND * 2).await.unwrap();
    txn.kubidm_modify_as_upgrade(GROUP, remove_member(missing));
    txn.commit().expect("commit");
    repl_settle(&[a, b], ct + SECOND * 3).await;
    assert!(!has_member(a, GROUP, missing).await);

    start_up(a, ct + SECOND * 4).await;
    assert!(has_member(a, GROUP, missing).await);
    repl_settle(&[a, b], ct + SECOND * 5).await;
    assert_repl_entry_equal(&[a, b], GROUP).await;
}

/// The upgrade from 1.12 adds the `memberof` class to a group that was in no other group. That
/// must not undo the class of a limit for temporary access that was set on A in the meantime:
/// without the class, the group fails the schema check and is recycled on both servers.
#[qs_pair_test]
async fn test_repl_grant_limit_survives_upgrade(a: &QueryServer, b: &QueryServer) {
    const LIMITED: Uuid = UUID_IDM_PEOPLE_SELF_NAME_WRITE;
    let memberof_class = PartialValue::from(EntryClass::MemberOf);
    let ct = duration_from_epoch_now();
    repl_session_setup(&[a, b], ct).await;
    back_to_1_12(a, b, ct + SECOND).await;
    // As upstream 1.12 left it. On each server, as replication would add the class again.
    for server in [a, b] {
        let mut txn = server.write(ct + SECOND * 5).await.unwrap();
        let mut changes = txn
            .internal_search_writeable(&filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(LIMITED))))
            .expect("search");
        for (_, group) in &mut changes {
            group.purge_ava(Attribute::MemberOf);
            group.purge_ava(Attribute::DirectMemberOf);
            group.remove_ava(Attribute::Class, &memberof_class);
        }
        txn.kubidm_apply_as_upgrade(changes);
        txn.commit().expect("commit");
        assert!(!repl_entry(server, LIMITED)
            .await
            .attribute_equality(Attribute::Class, &memberof_class));
    }

    let ct = ct + SECOND * 10;
    start_up(a, ct).await;
    repl_modify(
        a,
        ct + SECOND,
        LIMITED,
        vec![
            Modify::Present(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
            Modify::Present(Attribute::MaxGrantDuration, Value::new_uint32(3600)),
        ],
    )
    .await;
    start_up(b, ct + SECOND * 2).await;
    assert!(repl_entry(b, LIMITED)
        .await
        .attribute_equality(Attribute::Class, &memberof_class));
    repl_settle(&[a, b], ct + SECOND * 3).await;

    for server in [a, b] {
        let group = repl_entry(server, LIMITED).await;
        assert!(group.mask_recycled_ts().is_some());
        assert!(group.attribute_equality(Attribute::Class, &EntryClass::TimeBoundedGrant.into()));
        assert!(group.attribute_pres(Attribute::MaxGrantDuration));
    }
    assert_repl_entry_equal(&[a, b], LIMITED).await;
}

/// Store whether the last version that used the database is a pre-release. `None` is what upstream
/// and Kubidm up to 1.13.0-rc.4 leave.
async fn set_pre_release_mark(server: &QueryServer, ct: Duration, mark: Option<bool>) {
    let mut mods = vec![Modify::Purged(Attribute::DomainDevelopmentTaint)];
    mods.extend(
        mark.map(|mark| Modify::Present(Attribute::DomainDevelopmentTaint, Value::Bool(mark))),
    );
    repl_modify(server, ct, UUID_DOMAIN_INFO, mods).await;
}

async fn pre_release_mark(server: &QueryServer) -> Option<bool> {
    repl_entry(server, UUID_DOMAIN_INFO)
        .await
        .get_ava_single_bool(Attribute::DomainDevelopmentTaint)
}

/// A group and its profile that a later pre-release added, and a profile that it changed.
const ADDED: [Uuid; 2] = [
    UUID_IDM_ACP_SELF_DISPLAY_NAME_WRITE,
    UUID_IDM_PEOPLE_SELF_DISPLAY_NAME_WRITE,
];
const CHANGED: Uuid = UUID_IDM_ACP_OAUTH2_MANAGE_V1;

/// Make the profile [CHANGED] what an earlier version shipped.
async fn older_profile(server: &QueryServer, ct: Duration) {
    let mods = vec![Modify::Removed(
        Attribute::AcpModifyPresentAttr,
        Attribute::Image.into(),
    )];
    repl_modify(server, ct, CHANGED, mods).await;
}

async fn has_older_profile(server: &QueryServer) -> bool {
    !repl_entry(server, CHANGED)
        .await
        .attribute_equality(Attribute::AcpModifyPresentAttr, &Attribute::Image.into())
}

/// Make both servers look like one that ran an earlier pre-release, with its extension level and
/// without what was added later.
async fn setup_pre_release(
    a: &QueryServer,
    b: &QueryServer,
    mark: Option<bool>,
) -> (ReplSessionSetup, Duration) {
    let ct = delete(a, duration_from_epoch_now(), &ADDED, Deleted::Tombstone).await;
    let ct = reap(a, ct).await;
    older_profile(a, ct).await;
    set_pre_release_mark(a, ct, None).await;
    // That of rc.1. Level 6 adds this member.
    let level = Attribute::KubidmExtensionLevel;
    let mods = vec![
        Modify::Purged(level.clone()),
        Modify::Present(level, Value::new_uint32(5)),
    ];
    repl_modify(a, ct, UUID_KUBIDM_EXTENSION_INFO, mods).await;
    repl_modify(a, ct, GROUP, remove_member(UUID_IDM_ACCESS_REVIEW_ADMINS)).await;
    let setup = repl_session_setup(&[a, b], ct + SECOND).await;
    for server in [a, b] {
        assert!(has_older_profile(server).await);
        // Only now: a server with the mark does not replicate with a release.
        if mark.is_some() {
            set_pre_release_mark(server, ct + SECOND * 2, mark).await;
        }
        assert_eq!(pre_release_mark(server).await, mark);
    }
    (setup, ct + SECOND * 3)
}

/// The first release repeats the migration on the database of a pre-release, so that what changed
/// since arrives. It does that once, and keeps every change of an administrator.
async fn check_release_repeats_migration(a: &QueryServer, b: &QueryServer, mark: Option<bool>) {
    const BAD_PASSWORD: &str = "100preteamare";
    let (setup, ct) = setup_pre_release(a, b, mark).await;
    repl_modify(
        a,
        ct,
        UUID_IDM_PEOPLE_ADMINS,
        remove_member(UUID_IDM_ADMINS),
    )
    .await;
    repl_modify(a, ct, GROUP, remove_member(UUID_IDM_RADIUS_SERVERS)).await;
    // One that Kubidm ships.
    repl_modify(a, ct, GROUP, remove_member(UUID_IDM_APPROVAL_ADMINS)).await;
    repl_modify(a, ct, GROUP, add_member(setup.account)).await;
    let bad_password = PartialValue::new_iutf8(BAD_PASSWORD);
    assert!(repl_entry(a, UUID_SYSTEM_CONFIG)
        .await
        .attribute_equality(Attribute::BadlistPassword, &bad_password));
    let mods = vec![Modify::Removed(
        Attribute::BadlistPassword,
        bad_password.clone(),
    )];
    repl_modify(a, ct, UUID_SYSTEM_CONFIG, mods).await;

    // The second round is a restart.
    for round in 0..2 {
        start_up_as_release(a, ct + SECOND * (1 + round)).await;
        assert_eq!(pre_release_mark(a).await, Some(false));
        assert!(!has_older_profile(a).await);
        for uuid in ADDED {
            assert!(repl_entry(a, uuid).await.mask_recycled_ts().is_some());
        }
        assert!(!has_member(a, UUID_IDM_PEOPLE_ADMINS, UUID_IDM_ADMINS).await);
        assert!(!has_member(a, GROUP, UUID_IDM_RADIUS_SERVERS).await);
        assert!(!has_member(a, GROUP, UUID_IDM_APPROVAL_ADMINS).await);
        assert!(has_member(a, GROUP, UUID_IDM_ACCESS_REVIEW_ADMINS).await);
        assert!(has_member(a, GROUP, setup.account).await);
        assert!(!repl_entry(a, UUID_SYSTEM_CONFIG)
            .await
            .attribute_equality(Attribute::BadlistPassword, &bad_password));
    }

    // Only once.
    older_profile(a, ct + SECOND * 5).await;
    start_up_as_release(a, ct + SECOND * 6).await;
    assert!(has_older_profile(a).await);
}

/// The database of 1.13.0-rc.1 to rc.4, which has no mark.
#[qs_pair_test]
async fn test_release_repeats_migration_without_mark(a: &QueryServer, b: &QueryServer) {
    check_release_repeats_migration(a, b, None).await;
}

#[qs_pair_test]
async fn test_release_repeats_migration_with_mark(a: &QueryServer, b: &QueryServer) {
    check_release_repeats_migration(a, b, Some(true)).await;
}

/// A database that no pre-release used, from upstream or from a release, is not migrated again.
#[qs_pair_test]
async fn test_release_does_not_repeat_migration(a: &QueryServer, b: &QueryServer) {
    let (_, ct) = setup_upstream_1_13(a, b).await;
    older_profile(a, ct).await;
    for round in 0..2 {
        start_up_as_release(a, ct + SECOND * (1 + round)).await;
        assert!(has_older_profile(a).await);
        assert_eq!(pre_release_mark(a).await, Some(false));
    }
}

/// The mark is what the build is, on a new database and after each start.
#[qs_pair_test]
async fn test_pre_release_mark_is_stored(a: &QueryServer, _b: &QueryServer) {
    let mark = Some(option_env!("KUBIDM_PRE_RELEASE").is_some());
    assert_eq!(pre_release_mark(a).await, mark);
    let ct = duration_from_epoch_now();
    set_pre_release_mark(a, ct, None).await;
    start_up(a, ct + SECOND).await;
    assert_eq!(pre_release_mark(a).await, mark);
    let mark_cid = attr_cid(a, UUID_DOMAIN_INFO, Attribute::DomainDevelopmentTaint).await;
    start_up(a, ct + SECOND * 2).await;
    assert_eq!(
        attr_cid(a, UUID_DOMAIN_INFO, Attribute::DomainDevelopmentTaint).await,
        mark_cid
    );
}

/// Two servers go from a pre-release to the first release, one after the other. What an
/// administrator changes on the first one in between survives the start of the second one.
async fn check_release_one_by_one(a: &QueryServer, b: &QueryServer, first: FirstPull) {
    let (setup, ct) = setup_pre_release(a, b, None).await;
    start_up_as_release(a, ct).await;
    repl_modify(a, ct + SECOND, GROUP, add_member(setup.account)).await;
    repl_modify(a, ct + SECOND, GROUP, remove_member(UUID_IDM_ADMINS)).await;
    repl_modify(
        a,
        ct + SECOND,
        GROUP,
        vec![
            Modify::Present(Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
            Modify::Present(Attribute::MaxGrantDuration, Value::new_uint32(3600)),
        ],
    )
    .await;
    start_up_as_release(b, ct + SECOND * 2).await;
    assert!(has_member(b, GROUP, UUID_IDM_ACCESS_REVIEW_ADMINS).await);
    assert!(!has_older_profile(b).await);

    repl_settle_pair(a, b, first, ct + SECOND * 3).await;
    for server in [a, b] {
        assert!(has_member(server, GROUP, setup.account).await);
        assert!(!has_member(server, GROUP, UUID_IDM_ADMINS).await);
        assert_fork_members(server).await;
        assert!(!has_older_profile(server).await);
        assert_eq!(pre_release_mark(server).await, Some(false));
        let group = repl_entry(server, GROUP).await;
        assert!(group.mask_recycled_ts().is_some());
        assert!(group.attribute_equality(Attribute::Class, &EntryClass::TimeBoundedGrant.into()));
        for uuid in ADDED {
            assert!(repl_entry(server, uuid).await.mask_recycled_ts().is_some());
        }
    }
    for uuid in [GROUP, CHANGED, UUID_DOMAIN_INFO].into_iter().chain(ADDED) {
        assert_repl_entry_equal(&[a, b], uuid).await;
    }
}

#[qs_pair_test]
async fn test_repl_release_one_by_one_b_first(a: &QueryServer, b: &QueryServer) {
    check_release_one_by_one(a, b, FirstPull::BFromA).await;
}

#[qs_pair_test]
async fn test_repl_release_one_by_one_a_first(a: &QueryServer, b: &QueryServer) {
    check_release_one_by_one(a, b, FirstPull::AFromB).await;
}
