//! Kubidm: migrations of a database in which a built-in entry was deleted.
//!
//! A migration writes the built-in entries again. That must not stop the server because one of
//! them, or an entry it refers to, is a tombstone, in the recycle bin or gone. The rules, and
//! what an operator can do, are described in
//! `book/src/developers/designs/missing_builtin_entries.md`.

use std::sync::Arc;

use super::valueset_reference_uuids;
use crate::prelude::*;

/// The built-in entries that no start up works without. A migration can't create them either,
/// as the server needs them before that: for its keys, for the password policy, and to know
/// which migrations to run.
const REQUIRED_BUILTINS: [(Uuid, &str); 3] = [
    (UUID_DOMAIN_INFO, "domain info"),
    (UUID_SYSTEM_CONFIG, "system config"),
    (UUID_KEY_PROVIDER_INTERNAL, "internal key provider"),
];

/// The built-in entries that restrict others: without one, people can do more than before.
/// With the name, and what that means until the entry is back.
const PROTECTING_BUILTINS: [(Uuid, &str, &str); 3] = [
    (
        UUID_IDM_HIGH_PRIVILEGE,
        "idm_high_privilege",
        "No account or group counts as privileged. Members of the lower administrator groups, such as idm_service_desk, idm_people_admins and idm_group_admins, can change the accounts and groups of full administrators, reset their credentials and take them over. The approval rules for privileged groups don't apply either. Until the group is back, only leave people in these groups whom you trust with the whole server.",
    ),
    (
        UUID_IDM_ALL_PERSONS,
        "idm_all_persons",
        "The account policy of this group does not apply, so persons can use a password without a second factor. Until the group is back, set that policy on another group that has all persons as members.",
    ),
    (
        UUID_IDM_ALL_ACCOUNTS,
        "idm_all_accounts",
        "The account policy of this group does not apply, so sessions have no time limit unless another group sets one. Until the group is back, set that policy on another group that has all accounts as members.",
    ),
];

/// How to get an entry back from the recycle bin.
const REVIVE: &str = "It is still in the recycle bin, for a week from its deletion, and only from there it can be restored with its content. As a member of idm_recycle_bin_admins, run `kubidm recycle-bin revive --name admin <uuid>`, and then `kubidmd domain remigrate` on this server.";

/// How to get an entry back that is a tombstone or gone.
const CREATE_AGAIN: &str = "It can be created again with `kubidmd domain remigrate` on one server, once its tombstone is gone from EVERY replica, about a week after it became one. Doing that earlier can damage the other replicas. See https://pando85.github.io/kubidm/master/developers/designs/missing_builtin_entries.html#get-the-entry-back";

/// Log that a migration updates built-in entries that are in the recycle bin, and leaves them
/// there.
pub(super) fn report_recycled_builtins(stored: &[Arc<EntrySealedCommitted>]) {
    for entry in stored
        .iter()
        .filter(|entry| entry.mask_recycled().is_none())
    {
        error!(
            uuid = %entry.get_uuid(),
            name = %entry.get_display_id(),
            "A built-in entry was deleted. The server runs without it. {REVIVE}"
        );
    }
}

impl QueryServerWriteTransaction<'_> {
    /// The stored entry with this uuid, also if it is recycled or a tombstone.
    pub(super) fn kubidm_stored_builtin(
        &mut self,
        uuid: Uuid,
    ) -> Result<Option<Arc<EntrySealedCommitted>>, OperationError> {
        match self.internal_search_all_uuid(uuid) {
            Ok(stored) => Ok(Some(stored)),
            Err(OperationError::NoMatchingEntries) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Refuse to start a database that lacks one of [REQUIRED_BUILTINS]. Without this, a
    /// deleted domain info would look like a new database, and the others would fail later
    /// with an error that does not name them. A database that has none of them is new.
    pub(super) fn kubidm_check_required_builtins(&mut self) -> Result<(), OperationError> {
        let mut is_new = true;
        let mut missing = Vec::new();
        for (uuid, name) in REQUIRED_BUILTINS {
            let stored = self.kubidm_stored_builtin(uuid)?;
            is_new &= stored.is_none();
            if stored.is_none_or(|stored| stored.mask_recycled_ts().is_none()) {
                missing.push((uuid, name));
            }
        }
        if is_new || missing.is_empty() {
            return Ok(());
        }
        for (uuid, name) in missing {
            error!(
                %uuid,
                %name,
                "UNABLE TO PROCEED. A built-in entry that the server can't work without was deleted. Restore a backup from before that. If a replica still has the entry, you can also move the database file of this server aside, start it with an empty database and refresh it from that replica. See https://pando85.github.io/kubidm/master/developers/designs/missing_builtin_entries.html#entries-the-server-cant-work-without"
            );
        }
        Err(OperationError::InvalidDbState)
    }

    /// Log an error for each of [PROTECTING_BUILTINS] that is not live, and return them. Every
    /// start up does this, as the server runs without them.
    pub(super) fn kubidm_report_missing_protections(
        &mut self,
    ) -> Result<Vec<Uuid>, OperationError> {
        let mut missing = Vec::new();
        for (uuid, name, consequence) in PROTECTING_BUILTINS {
            let stored = self.kubidm_stored_builtin(uuid)?;
            let restore = match &stored {
                Some(stored) if stored.mask_recycled_ts().is_some() => continue,
                Some(stored) if stored.mask_tombstone().is_some() => REVIVE,
                _ => CREATE_AGAIN,
            };
            error!(
                %uuid,
                %name,
                "SECURITY: a built-in group that protects others was deleted. {consequence} {restore}"
            );
            missing.push(uuid);
        }
        Ok(missing)
    }

    /// Log an error for each entry that is only in the recycle bin of this server, and return them,
    /// see [`EntrySealedCommitted::is_local_schema_conflict`]. After a week this server deletes them
    /// on all servers. Nothing here changes them: they can also have been deleted on purpose.
    pub(crate) fn kubidm_report_local_conflicts(&mut self) -> Result<Vec<Uuid>, OperationError> {
        let conflicts = self.internal_search(filter_all!(f_eq(
            Attribute::Class,
            EntryClass::Conflict.into()
        )))?;
        let mut local = Vec::new();
        for entry in conflicts
            .iter()
            .filter(|entry| entry.is_local_schema_conflict())
        {
            let uuid = entry.get_uuid();
            error!(
                entry = %entry.get_display_id(),
                %uuid,
                "An entry is in the recycle bin of this server, but it can be live on others. After a week without a change, this server deletes it for good on ALL servers. If you want to keep it, revive it on this server before that. See https://pando85.github.io/kubidm/master/runbooks/replication.html#changes-that-dont-fit-together"
            );
            local.push(uuid);
        }
        Ok(local)
    }

    /// Prepare the definition of a built-in entry, so that writing it can't fail because this
    /// entry, or one it refers to, was deleted. Returns false if it must not be written:
    ///
    /// - its stored entry is a tombstone. That never becomes a live entry again, and the uuid
    ///   is taken until the tombstone is purged;
    /// - it is an access control profile, and all its receiver groups are missing;
    /// - it only adds values to an entry that does not exist, or no values are left.
    ///
    /// References to entries that are not live are removed from the definition, as referential
    /// integrity would refuse them. Those the stored entry already has stay.
    pub(super) fn kubidm_prepare_builtin(
        &mut self,
        builtin: &mut EntryInitNew,
    ) -> Result<bool, OperationError> {
        let Some(uuid) = builtin.get_uuid() else {
            // The caller refuses it.
            return Ok(true);
        };
        let name = builtin.get_display_id();
        let stored = self.kubidm_stored_builtin(uuid)?;

        if stored
            .as_ref()
            .is_some_and(|stored| stored.mask_tombstone().is_none())
        {
            error!(
                %uuid,
                %name,
                "A built-in entry was deleted, and only its tombstone is left. The server runs without it. {CREATE_AGAIN}"
            );
            return Ok(false);
        }

        if stored.is_none() && !builtin.attribute_pres(Attribute::Class) {
            warn!(%uuid, "Not adding values to a built-in entry that does not exist");
            return Ok(false);
        }

        let references: Vec<(Attribute, Vec<Uuid>)> = builtin
            .get_ava_iter()
            // Only used to create the entry.
            .filter(|(attr, _)| stored.is_none() || **attr != Attribute::MemberCreateOnce)
            .filter_map(|(attr, values)| {
                valueset_reference_uuids(values).map(|targets| (attr.clone(), targets))
            })
            .collect();

        let mut missing = Vec::new();
        for (attr, targets) in references {
            let mut kept = false;
            for target in targets {
                let is_valid = match &stored {
                    Some(stored) => stored.attribute_equality(&attr, &PartialValue::Refer(target)),
                    // An entry may refer to itself.
                    None => target == uuid,
                };
                if is_valid || self.internal_exists_uuid(target)? {
                    kept = true;
                } else {
                    missing.push((attr.clone(), target));
                }
            }
            if attr == Attribute::AcpReceiverGroup && !kept {
                error!(
                    %uuid,
                    %name,
                    "Not writing a built-in access control profile, as its receiver group was deleted. Once the group is back, run `kubidmd domain remigrate`."
                );
                return Ok(false);
            }
        }
        if missing.is_empty() {
            return Ok(true);
        }

        let cid = *self.get_cid();
        for (attr, target) in missing {
            warn!(
                %uuid,
                %name,
                %attr,
                %target,
                "A built-in entry refers to one that was deleted, leaving the reference out. Once that entry is back, run `kubidmd domain remigrate`."
            );
            let is_empty = builtin
                .get_ava_mut(&attr)
                .is_some_and(|values| values.remove(&PartialValue::Refer(target), &cid));
            if is_empty {
                builtin.remove_ava(&attr);
            }
        }
        // An empty modification is an error.
        Ok(builtin
            .get_ava_iter()
            .any(|(attr, _)| *attr != Attribute::Uuid))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::migration_data::{dl14, dl_1_13};
    use crate::server::access::RELEASE_REMIGRATION_LEVEL;
    use crate::server::migrations::{
        kubidm_extension_access_control_profiles, kubidm_extension_entries,
    };

    #[derive(Debug, Clone, Copy)]
    pub(crate) enum Deleted {
        Recycled,
        Tombstone,
    }

    /// An access control profile, and two groups with the profile that needs each. Other
    /// built-in entries that a migration writes refer to both groups.
    pub(crate) const DELETED: [Uuid; 5] = [
        UUID_IDM_ACP_MAIL_SERVERS,
        UUID_IDM_ACP_RADIUS_SERVERS_V1,
        UUID_IDM_RADIUS_SERVERS,
        UUID_IDM_ACP_SELF_NAME_WRITE_V1,
        UUID_IDM_PEOPLE_SELF_NAME_WRITE,
    ];

    /// Delete the entries, and make them tombstones if asked to. Returns a later time.
    pub(crate) async fn delete(
        server: &QueryServer,
        ct: Duration,
        uuids: &[Uuid],
        deleted: Deleted,
    ) -> Duration {
        let mut txn = server.write(ct).await.unwrap();
        // In one operation, as a profile needs its receiver group while it is live.
        txn.internal_delete(&filter!(f_or(
            uuids
                .iter()
                .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(*uuid)))
                .collect()
        )))
        .expect("delete");
        txn.commit().expect("commit");
        match deleted {
            Deleted::Recycled => ct + Duration::from_secs(1),
            Deleted::Tombstone => {
                let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
                let mut txn = server.write(ct).await.unwrap();
                txn.purge_recycled().expect("purge");
                txn.commit().expect("commit");
                ct + Duration::from_secs(1)
            }
        }
    }

    /// Remove all tombstones. Returns a later time.
    async fn reap(server: &QueryServer, ct: Duration) -> Duration {
        let ct = ct + Duration::from_secs(CHANGELOG_MAX_AGE + 1);
        let mut txn = server.write(ct).await.unwrap();
        txn.purge_tombstones().expect("purge");
        txn.commit().expect("commit");
        ct + Duration::from_secs(1)
    }

    /// The entries as they are stored, in any state.
    pub(crate) async fn stored(
        server: &QueryServer,
        uuids: &[Uuid],
    ) -> Vec<Arc<EntrySealedCommitted>> {
        let mut txn = server.read().await.unwrap();
        uuids
            .iter()
            .map(|uuid| txn.internal_search_all_uuid(*uuid).expect("entry"))
            .collect()
    }

    async fn live(server: &QueryServer, uuid: Uuid) -> Option<Arc<EntrySealedCommitted>> {
        let mut txn = server.read().await.unwrap();
        txn.internal_search_uuid(uuid).ok()
    }

    fn has_member(group: &Arc<EntrySealedCommitted>, member: Uuid) -> bool {
        group.attribute_equality(Attribute::Member, &PartialValue::Refer(member))
    }

    /// Nothing came back, and nothing was written to a tombstone.
    pub(crate) async fn assert_still_deleted(
        server: &QueryServer,
        before: &[Arc<EntrySealedCommitted>],
        deleted: Deleted,
    ) {
        let uuids: Vec<Uuid> = before.iter().map(|entry| entry.get_uuid()).collect();
        for (before, after) in before.iter().zip(stored(server, &uuids).await) {
            let uuid = after.get_uuid();
            match deleted {
                Deleted::Recycled => assert!(after.mask_recycled().is_none(), "{uuid}"),
                Deleted::Tombstone => {
                    assert!(after.mask_tombstone().is_none(), "{uuid}");
                    assert_eq!(after.get_changestate(), before.get_changestate(), "{uuid}");
                }
            }
        }
    }

    /// Every live built-in entry that the server can start without.
    async fn deletable_builtins(server: &QueryServer) -> Vec<Uuid> {
        let mut txn = server.read().await.unwrap();
        txn.internal_search(filter!(f_pres(Attribute::Class)))
            .expect("search")
            .iter()
            .map(|entry| entry.get_uuid())
            .filter(|uuid| {
                *uuid < DYNAMIC_RANGE_MINIMUM_UUID
                    && !REQUIRED_BUILTINS
                        .iter()
                        .any(|(required, _)| required == uuid)
            })
            .collect()
    }

    /// What `kubidmd domain remigrate` does.
    pub(crate) async fn remigrate(server: &QueryServer, ct: Duration) {
        let mut txn = server.write(ct).await.unwrap();
        txn.domain_remigrate(RELEASE_REMIGRATION_LEVEL)
            .expect("remigrate");
        txn.commit().expect("commit the re-migration");
    }

    /// Start the server as a new process of this version would.
    pub(crate) async fn start_up(server: &QueryServer, ct: Duration) {
        let mut txn = server.write(ct).await.unwrap();
        txn.set_phase_bootstrap();
        txn.commit().expect("commit");
        server
            .initialise_helper(ct, DOMAIN_TGT_LEVEL)
            .await
            .expect("start up");
        let txn = server.read().await.unwrap();
        assert_eq!(txn.get_domain_version(), DOMAIN_TGT_LEVEL);
    }

    /// Some built-in entries are deleted: a re-migration leaves them so, and still repairs a
    /// profile that it writes after them.
    async fn check_remigrate(server: &QueryServer, deleted: Deleted) {
        const LATER: Uuid = UUID_IDM_ACP_HP_GROUP_MAX_GRANT_MANAGE;
        let ct = delete(server, duration_from_epoch_now(), &DELETED, deleted).await;
        let mut txn = server.write(ct).await.unwrap();
        txn.internal_modify_uuid(
            LATER,
            &ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("changed")),
        )
        .expect("modify");
        txn.commit().expect("commit");
        let before = stored(server, &DELETED).await;

        let ct = ct + Duration::from_secs(1);
        remigrate(server, ct).await;

        assert_still_deleted(server, &before, deleted).await;
        let later = live(server, LATER).await.expect("profile");
        assert_ne!(
            later.get_ava_single_utf8(Attribute::Description),
            Some("changed")
        );
        let high_privilege = live(server, UUID_IDM_HIGH_PRIVILEGE).await.expect("group");
        assert!(!has_member(&high_privilege, UUID_IDM_RADIUS_SERVERS));
        assert!(has_member(&high_privilege, UUID_IDM_ADMINS));
    }

    #[qs_test]
    async fn test_kubidm_remigrate_with_tombstoned_builtins(server: &QueryServer) {
        check_remigrate(server, Deleted::Tombstone).await;
    }

    #[qs_test]
    async fn test_kubidm_remigrate_with_recycled_builtins(server: &QueryServer) {
        check_remigrate(server, Deleted::Recycled).await;
    }

    /// Every built-in entry that can be deleted is, so whichever it is, and whichever other
    /// ones refer to it, a re-migration gets past it.
    async fn check_remigrate_all(server: &QueryServer, deleted: Deleted) {
        let uuids = deletable_builtins(server).await;
        assert!(uuids.contains(&UUID_KUBIDM_EXTENSION_INFO));
        let ct = delete(server, duration_from_epoch_now(), &uuids, deleted).await;
        let before = stored(server, &uuids).await;

        remigrate(server, ct).await;

        assert_still_deleted(server, &before, deleted).await;
        assert_eq!(deletable_builtins(server).await, Vec::<Uuid>::new());
    }

    #[qs_test]
    async fn test_kubidm_remigrate_with_all_builtins_tombstoned(server: &QueryServer) {
        check_remigrate_all(server, Deleted::Tombstone).await;
    }

    #[qs_test]
    async fn test_kubidm_remigrate_with_all_builtins_recycled(server: &QueryServer) {
        check_remigrate_all(server, Deleted::Recycled).await;
    }

    /// Start this version on a database of the previous domain level, in which `uuids` are
    /// deleted. What the new level adds is there, without references to a deleted entry.
    async fn check_upgrade(server: &QueryServer, uuids: &[Uuid], deleted: Deleted) {
        const NEW_GROUP: Uuid = UUID_IDM_PEOPLE_SELF_DISPLAY_NAME_WRITE;
        assert!(uuids.contains(&UUID_IDM_PEOPLE_SELF_NAME_WRITE));
        assert!(live(server, NEW_GROUP).await.is_none());
        let ct = delete(server, duration_from_epoch_now(), uuids, deleted).await;
        let before = stored(server, uuids).await;

        start_up(server, ct).await;

        assert_still_deleted(server, &before, deleted).await;
        let group = live(server, NEW_GROUP).await.expect("group");
        assert!(!group.attribute_pres(Attribute::Member));
        assert_eq!(
            group.get_ava_single_refer(Attribute::EntryManagedBy),
            (!uuids.contains(&UUID_IDM_ADMINS)).then_some(UUID_IDM_ADMINS)
        );
        assert!(live(server, UUID_IDM_ACP_SELF_DISPLAY_NAME_WRITE)
            .await
            .is_some());
        let mut txn = server.write(ct).await.unwrap();
        assert_eq!(txn.kubidm_extension_level(), Ok(KUBIDM_EXTENSION_TGT_LEVEL));
        drop(txn);

        // And it starts again.
        start_up(server, ct + Duration::from_secs(1)).await;
        assert_still_deleted(server, &before, deleted).await;
    }

    #[qs_test(domain_level=DOMAIN_PREVIOUS_TGT_LEVEL)]
    async fn test_kubidm_upgrade_with_tombstoned_builtins(server: &QueryServer) {
        check_upgrade(server, &DELETED, Deleted::Tombstone).await;
    }

    #[qs_test(domain_level=DOMAIN_PREVIOUS_TGT_LEVEL)]
    async fn test_kubidm_upgrade_with_recycled_builtins(server: &QueryServer) {
        check_upgrade(server, &DELETED, Deleted::Recycled).await;
    }

    #[qs_test(domain_level=DOMAIN_PREVIOUS_TGT_LEVEL)]
    async fn test_kubidm_upgrade_with_all_builtins_tombstoned(server: &QueryServer) {
        let uuids = deletable_builtins(server).await;
        check_upgrade(server, &uuids, Deleted::Tombstone).await;
    }

    #[qs_test(domain_level=DOMAIN_PREVIOUS_TGT_LEVEL)]
    async fn test_kubidm_upgrade_with_all_builtins_recycled(server: &QueryServer) {
        let uuids = deletable_builtins(server).await;
        check_upgrade(server, &uuids, Deleted::Recycled).await;
    }

    /// Once the tombstones are purged, a re-migration creates the entries again, and adds
    /// the references to them that it left out before. A profile that is already purged waits
    /// for its receiver group.
    #[qs_test]
    async fn test_kubidm_remigrate_restores_purged_builtins(server: &QueryServer) {
        const PROFILE: Uuid = UUID_IDM_ACP_RADIUS_SERVERS_V1;
        let ct = duration_from_epoch_now();
        let ct = delete(server, ct, &[PROFILE], Deleted::Tombstone).await;
        let ct = reap(server, ct).await;
        // The domain migrations write the first one, an extension level the others.
        let others = [
            UUID_IDM_RADIUS_SERVERS,
            UUID_IDM_DYNGROUP_ADMINS,
            UUID_IDM_ACP_DYNGROUP_MANAGE,
        ];
        let ct = delete(server, ct, &others, Deleted::Tombstone).await;
        let before = stored(server, &others).await;

        remigrate(server, ct).await;
        assert_still_deleted(server, &before, Deleted::Tombstone).await;
        assert!(live(server, PROFILE).await.is_none());

        let ct = reap(server, ct).await;
        remigrate(server, ct).await;
        for uuid in others {
            assert!(live(server, uuid).await.is_some(), "{uuid}");
        }
        let high_privilege = live(server, UUID_IDM_HIGH_PRIVILEGE).await.expect("group");
        assert!(has_member(&high_privilege, UUID_IDM_RADIUS_SERVERS));
        assert!(has_member(&high_privilege, UUID_IDM_DYNGROUP_ADMINS));
        let txn = server.write(ct + Duration::from_secs(1)).await.unwrap();
        for uuid in [PROFILE, UUID_IDM_ACP_DYNGROUP_MANAGE] {
            assert!(
                txn.get_accesscontrols()
                    .get_search()
                    .iter()
                    .any(|acp| acp.acp.uuid() == uuid),
                "{uuid}"
            );
        }
    }

    /// A start up that runs the domain migrations again, as the first one after a pre-release
    /// does, creates a purged `idm_high_privilege`. The privileged groups that the extension
    /// levels added are members of it again.
    #[qs_test]
    async fn test_kubidm_start_up_restores_high_privilege_members(server: &QueryServer) {
        const GROUP: Uuid = UUID_IDM_HIGH_PRIVILEGE;
        let ct = duration_from_epoch_now();
        let ct = delete(server, ct, &[GROUP], Deleted::Tombstone).await;
        let ct = reap(server, ct).await;
        let mut txn = server.write(ct).await.unwrap();
        txn.internal_modify_uuid(
            UUID_DOMAIN_INFO,
            &ModifyList::new_purge_and_set(Attribute::DomainDevelopmentTaint, Value::Bool(true)),
        )
        .expect("modify");
        txn.commit().expect("commit");
        assert!(live(server, GROUP).await.is_none());

        start_up(server, ct + Duration::from_secs(1)).await;

        let high_privilege = live(server, GROUP).await.expect("group");
        for member in [
            UUID_IDM_ADMINS,
            UUID_IDM_APPROVAL_ADMINS,
            UUID_IDM_SCIM_PROVISIONING_ADMINS,
            UUID_IDM_DYNGROUP_ADMINS,
            UUID_IDM_ACCESS_REVIEW_ADMINS,
        ] {
            assert!(has_member(&high_privilege, member), "{member}");
        }
    }

    /// A group that restricts others is reported for as long as it is missing: in the recycle
    /// bin, as a tombstone, and once that is gone.
    #[qs_test]
    async fn test_kubidm_missing_protections_are_reported(server: &QueryServer) {
        const GROUP: Uuid = UUID_IDM_HIGH_PRIVILEGE;
        async fn check(server: &QueryServer, ct: Duration, missing: Vec<Uuid>) {
            let mut txn = server.write(ct).await.unwrap();
            assert_eq!(txn.kubidm_report_missing_protections(), Ok(missing));
        }
        let ct = duration_from_epoch_now();
        check(server, ct, Vec::new()).await;

        let ct = delete(server, ct, &[GROUP], Deleted::Recycled).await;
        check(server, ct, vec![GROUP]).await;

        let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
        let mut txn = server.write(ct).await.unwrap();
        txn.purge_recycled().expect("purge");
        txn.commit().expect("commit");
        let ct = ct + Duration::from_secs(1);
        assert!(stored(server, &[GROUP]).await[0].mask_tombstone().is_none());
        check(server, ct, vec![GROUP]).await;

        let ct = reap(server, ct).await;
        check(server, ct, vec![GROUP]).await;
    }

    /// The running server has applied all extension levels, so a re-migration restores what
    /// they installed also while the marker is a tombstone.
    #[qs_test]
    async fn test_kubidm_remigrate_with_tombstoned_extension_marker(server: &QueryServer) {
        const PROFILE: Uuid = UUID_IDM_ACP_DYNGROUP_MANAGE;
        let ct = duration_from_epoch_now();
        let ct = delete(server, ct, &[PROFILE], Deleted::Tombstone).await;
        let ct = reap(server, ct).await;
        let marker = [UUID_KUBIDM_EXTENSION_INFO];
        let ct = delete(server, ct, &marker, Deleted::Tombstone).await;
        assert!(live(server, PROFILE).await.is_none());

        remigrate(server, ct).await;
        assert!(live(server, PROFILE).await.is_some());
    }

    /// Without a marker, start up runs all extension levels. It can record that again once
    /// the tombstone is purged.
    #[qs_test]
    async fn test_kubidm_start_up_with_tombstoned_extension_marker(server: &QueryServer) {
        const MARKER: Uuid = UUID_KUBIDM_EXTENSION_INFO;
        let ct = duration_from_epoch_now();
        let ct = delete(server, ct, &[MARKER], Deleted::Tombstone).await;
        let before = stored(server, &[MARKER]).await;
        start_up(server, ct).await;
        assert_still_deleted(server, &before, Deleted::Tombstone).await;

        let ct = reap(server, ct).await;
        start_up(server, ct).await;
        let marker = live(server, MARKER).await.expect("marker");
        assert_eq!(
            marker.get_ava_single_uint32(Attribute::KubidmExtensionLevel),
            Some(KUBIDM_EXTENSION_TGT_LEVEL)
        );
    }

    /// A marker in the recycle bin still has the level, and stays there.
    #[qs_test]
    async fn test_kubidm_start_up_with_recycled_extension_marker(server: &QueryServer) {
        const MARKER: Uuid = UUID_KUBIDM_EXTENSION_INFO;
        let level = |marker: &Arc<EntrySealedCommitted>| {
            marker.get_ava_single_uint32(Attribute::KubidmExtensionLevel)
        };
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.unwrap();
        txn.internal_modify_uuid(
            MARKER,
            &ModifyList::new_purge_and_set(
                Attribute::KubidmExtensionLevel,
                Value::new_uint32(KUBIDM_EXTENSION_TGT_LEVEL - 1),
            ),
        )
        .expect("modify");
        txn.commit().expect("commit");

        let ct = delete(server, ct, &[MARKER], Deleted::Recycled).await;
        let before = stored(server, &[MARKER]).await;
        assert_eq!(level(&before[0]), Some(KUBIDM_EXTENSION_TGT_LEVEL - 1));
        start_up(server, ct).await;
        assert_still_deleted(server, &before, Deleted::Recycled).await;
        let after = stored(server, &[MARKER]).await;
        assert_eq!(level(&after[0]), Some(KUBIDM_EXTENSION_TGT_LEVEL));
    }

    /// Move an entry to the recycle bin or back in the database only, as a running server
    /// could not reload without some of them.
    async fn set_recycled(server: &QueryServer, ct: Duration, uuid: Uuid, recycled: bool) {
        let mut txn = server.write(ct).await.unwrap();
        let cid = *txn.get_cid();
        let before = txn.internal_search_all_uuid(uuid).expect("entry");
        let after = (*before).clone().invalidate(cid, &txn.trim_cid);
        let after = if recycled {
            after.to_recycled()
        } else {
            after.to_revived()
        };
        let after = after
            .validate(&txn.schema)
            .expect("valid")
            .seal(&txn.schema);
        txn.be_txn
            .modify(&cid, &[before], &[after])
            .expect("modify");
        txn.commit().expect("commit");
    }

    /// The server refuses to start without the entries it can't work without, and starts
    /// once they are back.
    #[qs_test]
    async fn test_kubidm_start_up_without_required_builtins(server: &QueryServer) {
        let mut ct = duration_from_epoch_now();
        for (uuid, name) in REQUIRED_BUILTINS {
            ct += Duration::from_secs(1);
            set_recycled(server, ct, uuid, true).await;
            assert_eq!(
                server.initialise_helper(ct, DOMAIN_TGT_LEVEL).await,
                Err(OperationError::InvalidDbState),
                "{name}"
            );
            ct += Duration::from_secs(1);
            set_recycled(server, ct, uuid, false).await;
            ct += Duration::from_secs(1);
            start_up(server, ct).await;
        }
    }

    /// A migration leaves out references to missing entries, so a shipped definition with a
    /// wrong one, or in the wrong order, would no longer fail. On a new database, everything
    /// that the definitions refer to must be stored.
    #[qs_test]
    async fn test_kubidm_builtin_references_are_complete(server: &QueryServer) {
        // An upstream sync that raises the target must switch this to the new level's
        // migration data.
        const { assert!(DOMAIN_TGT_LEVEL == DOMAIN_LEVEL_1_13) };
        let mut definitions = dl_1_13::phase_5_builtin_admin_entries().expect("entries");
        definitions.extend(dl_1_13::phase_6_builtin_non_admin_entries().expect("entries"));
        definitions.extend(dl14::kubidm_builtin_entries().expect("entries"));
        definitions.extend(kubidm_extension_entries(KUBIDM_EXTENSION_TGT_LEVEL).expect("entries"));
        definitions.extend(dl_1_13::phase_7_builtin_access_control_profiles());
        definitions.extend(dl14::kubidm_builtin_access_control_profiles());
        definitions.extend(kubidm_extension_access_control_profiles(
            KUBIDM_EXTENSION_TGT_LEVEL,
        ));

        let mut txn = server.read().await.unwrap();
        for definition in definitions {
            let uuid = definition.get_uuid().expect("uuid");
            let stored = txn.internal_search_uuid(uuid).expect("entry");
            for (attr, values) in definition.get_ava_iter() {
                let attr = if *attr == Attribute::MemberCreateOnce {
                    Attribute::Member
                } else {
                    attr.clone()
                };
                for target in valueset_reference_uuids(values).into_iter().flatten() {
                    assert!(
                        stored.attribute_equality(&attr, &PartialValue::Refer(target)),
                        "{uuid} lacks {target} in {attr}"
                    );
                }
            }
        }
    }
}
