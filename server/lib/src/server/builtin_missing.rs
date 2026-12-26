//! Kubidm: migrations of a database in which a built-in entry was deleted.
//!
//! A migration writes the built-in entries again. That must not stop the server because one of
//! them, or an entry it refers to, is a tombstone, in the recycle bin or gone. The rules, and
//! what an operator can do, are described in
//! `book/src/developers/designs/missing_builtin_entries.md`.
//!
//! The groups that protect others are also restored from the recycle bin, by a running server.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, LazyLock};

use super::migrations::kubidm_extension_entries;
use super::valueset_reference_uuids;
use crate::event::ReviveRecycledEvent;
use crate::migration_data::{dl14, dl_1_13};
use crate::plugins::privilege_mark::removed_at;
use crate::prelude::*;
use crate::schema::SchemaTransaction;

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

/// The least time after a failed attempt to restore a group, and between two reports that it is
/// missing.
const PROTECTION_RETRY: Duration = Duration::from_secs(3600);

/// The least time after a restore that worked, if the group is deleted again.
const PROTECTION_RESTORED_RETRY: Duration = Duration::from_secs(300);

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

/// What is wrong with one of `PROTECTING_BUILTINS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingState {
    Recycled,
    /// It is a tombstone or gone, so it can't be restored.
    Gone,
    /// `idm_high_privilege` is live, but lacks itself or another group that Kubidm ships in it. An
    /// older server does that if it moves such a group to its recycle bin, and others get it.
    LacksGroups,
}

/// One of `PROTECTING_BUILTINS` that is not live, or doesn't protect itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingProtection {
    pub uuid: Uuid,
    name: &'static str,
    consequence: &'static str,
    pub state: MissingState,
}

fn is_builtin_group(entry: &EntrySealedCommitted) -> bool {
    entry.get_uuid() < DYNAMIC_RANGE_MINIMUM_UUID
        && entry.attribute_equality(Attribute::Class, &EntryClass::Group.into())
}

fn is_in_recycle_bin(stored: &EntrySealedCommitted) -> bool {
    stored.mask_recycled_ts().is_none() && stored.mask_tombstone().is_some()
}

/// The groups that Kubidm ships as members of `idm_high_privilege`.
static SHIPPED_PRIVILEGED: LazyLock<BTreeSet<Uuid>> = LazyLock::new(|| {
    // An upstream sync that raises the target must switch this to the new level's migration data.
    const { assert!(DOMAIN_TGT_LEVEL == DOMAIN_LEVEL_1_13) };
    [
        dl_1_13::phase_6_builtin_non_admin_entries(),
        dl_1_13::phase_5_builtin_admin_entries(),
        dl14::kubidm_builtin_entries(),
        kubidm_extension_entries(KUBIDM_EXTENSION_TGT_LEVEL),
    ]
    .into_iter()
    .flatten()
    .flatten()
    .filter(|entry| entry.get_uuid() == Some(UUID_IDM_HIGH_PRIVILEGE))
    .filter_map(|entry| {
        entry
            .get_ava_refer(Attribute::Member)
            .map(|members| members.iter().copied().collect::<Vec<_>>())
    })
    .flatten()
    .collect()
});

pub(crate) fn is_shipped_privileged(uuid: Uuid) -> bool {
    SHIPPED_PRIVILEGED.contains(&uuid)
}

/// The live groups that `idm_high_privilege` lacks: itself, and those that Kubidm ships, unless someone
/// took them out. An older server can take them out by itself. It also makes no mark if someone does it,
/// see `plugins::privilege_mark`, so such a group comes back once.
fn lost_privileged<'a, T: QueryServerTransaction<'a>>(
    txn: &mut T,
    stored: &EntrySealedCommitted,
) -> Result<Vec<Uuid>, OperationError> {
    let uuid = stored.get_uuid();
    if uuid != UUID_IDM_HIGH_PRIVILEGE || stored.mask_recycled_ts().is_none() {
        return Ok(Vec::with_capacity(0));
    }
    let is_member =
        |member: &Uuid| stored.attribute_equality(Attribute::Member, &PartialValue::Refer(*member));
    let mut lost = Vec::with_capacity(0);
    if !is_member(&uuid) {
        lost.push(uuid);
    }
    for member in SHIPPED_PRIVILEGED.iter() {
        if *member == uuid || is_member(member) {
            continue;
        }
        match txn.internal_search_all_uuid(*member) {
            Ok(entry) => {
                if entry.mask_recycled_ts().is_some() && removed_at(&entry).is_none() {
                    lost.push(*member);
                }
            }
            Err(OperationError::NoMatchingEntries) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(lost)
}

impl QueryServerReadTransaction<'_> {
    /// Those of `PROTECTING_BUILTINS` that are not live, or don't protect themselves.
    pub fn kubidm_missing_protections(&mut self) -> Result<Vec<MissingProtection>, OperationError> {
        let mut missing = Vec::new();
        for (uuid, name, consequence) in PROTECTING_BUILTINS {
            let state = match self.internal_search_all_uuid(uuid) {
                Ok(stored) if !lost_privileged(self, &stored)?.is_empty() => {
                    MissingState::LacksGroups
                }
                Ok(stored) if stored.mask_recycled_ts().is_some() => continue,
                Ok(stored) if is_in_recycle_bin(&stored) => MissingState::Recycled,
                Ok(_) | Err(OperationError::NoMatchingEntries) => MissingState::Gone,
                Err(err) => return Err(err),
            };
            missing.push(MissingProtection {
                uuid,
                name,
                consequence,
                state,
            });
        }
        Ok(missing)
    }

    /// How many built-in groups are in the recycle bin because of a conflict.
    pub fn kubidm_builtin_groups_in_conflict(&mut self) -> Result<usize, OperationError> {
        let conflicts = self.internal_search(filter_all!(f_eq(
            Attribute::Class,
            EntryClass::Conflict.into()
        )))?;
        Ok(conflicts
            .iter()
            .filter(|entry| is_builtin_group(entry))
            .count())
    }
}

/// Whether this server may restore `PROTECTING_BUILTINS` now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionRestore {
    Allowed,
    /// What a read-only replica writes stays there.
    ReadOnlyReplica,
    /// A restore gives the member list of this server a new change id, so it wins over that of
    /// all others. If another server restored the group already, and members were added there,
    /// they would silently lose their protection. So the changes of the others come first.
    NotReplicated,
}

/// When this server last tried to restore each of `PROTECTING_BUILTINS`, and last reported it.
/// This is only kept in memory: a start tries and reports again.
#[derive(Debug, Default)]
pub struct ProtectionWatch {
    /// The time of the last attempt, and how long to wait after it.
    attempts: BTreeMap<Uuid, (Duration, Duration)>,
    reports: BTreeMap<Uuid, (MissingProtection, Duration)>,
}

impl ProtectionWatch {
    fn is_due(last: Duration, wait: Duration, ct: Duration) -> bool {
        // If the clock was set back, don't wait until it is there again.
        ct < last || ct - last >= wait
    }

    /// The groups to restore now. After an attempt that failed, a group is not tried again
    /// before `PROTECTION_RETRY`, and after one that worked, before
    /// `PROTECTION_RESTORED_RETRY`.
    pub fn restores_due(&self, missing: &[MissingProtection], ct: Duration) -> Vec<Uuid> {
        missing
            .iter()
            .filter(|missing| missing.state != MissingState::Gone)
            .map(|missing| missing.uuid)
            .filter(|uuid| {
                self.attempts
                    .get(uuid)
                    .is_none_or(|(last, wait)| Self::is_due(*last, *wait, ct))
            })
            .collect()
    }

    /// Record an attempt to restore this group. It counts as failed until
    /// [`Self::record_restored`].
    pub fn record_attempt(&mut self, uuid: Uuid, ct: Duration) {
        self.attempts.insert(uuid, (ct, PROTECTION_RETRY));
    }

    pub fn record_restored(&mut self, uuid: Uuid, ct: Duration) {
        self.attempts.insert(uuid, (ct, PROTECTION_RESTORED_RETRY));
    }

    /// Log an error for each missing group: when that is new, when it left the recycle bin,
    /// and then every `PROTECTION_RETRY`. Returns the groups it logged.
    pub fn report(
        &mut self,
        missing: &[MissingProtection],
        restore: ProtectionRestore,
        ct: Duration,
    ) -> Vec<Uuid> {
        self.reports.retain(|uuid, (reported, _)| {
            let is_missing = missing.iter().any(|missing| missing.uuid == *uuid);
            if !is_missing {
                info!(%uuid, name = %reported.name, "A built-in group that protects others is back");
            }
            is_missing
        });
        let mut logged = Vec::new();
        for group in missing {
            if self
                .reports
                .get(&group.uuid)
                .is_some_and(|(reported, last)| {
                    reported == group && !Self::is_due(*last, PROTECTION_RETRY, ct)
                })
            {
                continue;
            }
            if group.state == MissingState::LacksGroups {
                error!(
                    uuid = %group.uuid,
                    name = %group.name,
                    "SECURITY: this built-in group lacks itself or other built-in groups, so it doesn't protect them: lower administrators, such as idm_group_admins, can change their members. A server that may write, and that has replicated from its suppliers, adds them again."
                );
                self.reports.insert(group.uuid, (*group, ct));
                logged.push(group.uuid);
                continue;
            }
            let is_recycled = group.state == MissingState::Recycled;
            let restore = match (is_recycled, restore) {
                (true, ProtectionRestore::Allowed) => format!(
                    "The server keeps trying to restore it, an hour after each failure, or once it is no longer in maintenance. The log has the reason of a failure. {REVIVE}"
                ),
                (true, ProtectionRestore::NotReplicated) => format!(
                    "The server restores it once it has replicated from its suppliers, as another server may have a newer member list. If that does not happen soon, check the replication. If no other server exists any more, remove them from the configuration. {REVIVE}"
                ),
                (true, ProtectionRestore::ReadOnlyReplica) => "It is in the recycle bin. A read-only replica does not restore it: check the server that it replicates from.".to_string(),
                (false, _) => CREATE_AGAIN.to_string(),
            };
            error!(
                uuid = %group.uuid,
                name = %group.name,
                "SECURITY: a built-in group that protects others was deleted. {} {restore}",
                group.consequence
            );
            self.reports.insert(group.uuid, (*group, ct));
            logged.push(group.uuid);
        }
        logged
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

    /// Restore one of `PROTECTING_BUILTINS` from the recycle bin, or add the
    /// groups to `idm_high_privilege` that it lost. Returns false, without a change, if there is nothing to do. After an error,
    /// this transaction must not be committed.
    pub fn kubidm_restore_protection(&mut self, uuid: Uuid) -> Result<bool, OperationError> {
        let Some((_, name, _)) = PROTECTING_BUILTINS
            .iter()
            .find(|(protecting, _, _)| *protecting == uuid)
        else {
            error!(%uuid, "Refusing to restore an entry that is not a protecting group");
            return Err(OperationError::InvalidRequestState);
        };
        let Some(stored) = self.kubidm_stored_builtin(uuid)? else {
            return Ok(false);
        };
        let lost = lost_privileged(self, &stored)?;
        if !lost.is_empty() {
            self.internal_modify_uuid(
                uuid,
                &ModifyList::new_list(
                    lost.iter()
                        .map(|group| Modify::Present(Attribute::Member, Value::ReferN(*group)))
                        .collect(),
                ),
            )?;
            warn!(
                %uuid,
                %name,
                ?lost,
                "SECURITY: this built-in group lacked itself or other built-in groups, so lower administrators could change their members. The server added them again. Check the members of these groups, and the changes since then. Your own privileged groups can have lost their protection too: add them if they are missing."
            );
            return Ok(true);
        }
        if !is_in_recycle_bin(&stored) {
            return Ok(false);
        }
        let is_conflict = stored.attribute_equality(Attribute::Class, &EntryClass::Conflict.into());

        self.kubidm_complete_group_classes(uuid)?;

        let filter = filter_rec!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)))
            .validate(self.get_schema())
            .map_err(OperationError::SchemaViolation)?;
        self.revive_recycled(&ReviveRecycledEvent::new_internal(filter))?;

        if !self.internal_exists_uuid(uuid)? {
            error!(%uuid, %name, "The group is still missing after it was restored");
            return Err(OperationError::InvalidEntryState);
        }

        let not_restored = if is_conflict {
            "Servers had changed it at the same time, and the result was not valid. Check its settings, and add it again to the groups that it was a member of."
        } else {
            "It is a member of the same groups as before."
        };
        warn!(
            %uuid,
            %name,
            "SECURITY: a built-in group that protects others was deleted. The server restored it with its members and settings. {not_restored} Other references to it, such as OAuth2 scope maps, are not restored: check them, and run `kubidmd domain remigrate` for those that Kubidm ships. While it was missing, people could do more than they should: check the changes since then."
        );
        Ok(true)
    }

    /// A merge takes the classes of one server, and can keep an attribute that needs a class
    /// which only the other one set, such as the gid number of a posix group. Add the classes
    /// of a group that such attributes need. Nothing is removed: if an attribute still has no
    /// class, the restore fails.
    fn kubidm_complete_group_classes(&mut self, uuid: Uuid) -> Result<(), OperationError> {
        let filter = filter_all!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)));
        let mut work_set = self.internal_search_writeable(&filter)?;
        let schema_classes = self.get_schema().get_classes();
        let allows = |class: &str, attr: &Attribute| {
            schema_classes.get(class).is_some_and(|class| {
                [&class.systemmust, &class.must, &class.systemmay, &class.may]
                    .iter()
                    .any(|attrs| attrs.contains(attr))
            })
        };
        // Sorted, so that all servers choose the same ones.
        let group_classes: BTreeSet<&str> = schema_classes
            .values()
            .filter(|class| {
                class
                    .systemsupplements
                    .iter()
                    .chain(class.supplements.iter())
                    .any(|name| name.as_str() == EntryClass::Group.as_ref())
            })
            .map(|class| class.name.as_str())
            .collect();

        work_set.retain_mut(|(pre, post)| {
            let mut classes: BTreeSet<&str> = pre
                .get_ava_as_iutf8(Attribute::Class)
                .into_iter()
                .flatten()
                .map(|class| class.as_str())
                .collect();
            let before = classes.len();
            for (attr, _) in pre.get_ava_iter() {
                if classes.iter().any(|class| allows(class, attr)) {
                    continue;
                }
                if let Some(class) = group_classes.iter().find(|class| allows(class, attr)) {
                    warn!(%uuid, %attr, %class, "Adding a class that a deleted built-in group lacks");
                    post.add_ava(Attribute::Class, Value::Iutf8N(class.to_string()));
                    classes.insert(class);
                }
            }
            classes.len() != before
        });
        self.internal_apply_writable(work_set)
    }

    /// Log an error for each entry that is only in the recycle bin of this server, and return them,
    /// see [`EntrySealedCommitted::is_local_schema_conflict`]. After a week this server deletes them
    /// on all servers. Nothing here changes them: they can also have been deleted on purpose. Also log
    /// the built-in groups that are in a conflict.
    pub(crate) fn kubidm_report_local_conflicts(&mut self) -> Result<Vec<Uuid>, OperationError> {
        let conflicts = self.internal_search(filter_all!(f_eq(
            Attribute::Class,
            EntryClass::Conflict.into()
        )))?;
        for entry in conflicts.iter().filter(|entry| is_builtin_group(entry)) {
            error!(
                entry = %entry.get_display_id(),
                uuid = %entry.get_uuid(),
                "A built-in group is in the recycle bin, because it was in a conflict between servers. The people in it lack its rights. Revive it within a week from the conflict. See https://pando85.github.io/kubidm/master/runbooks/replication.html#changes-that-dont-fit-together"
            );
        }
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
    pub(crate) async fn reap(server: &QueryServer, ct: Duration) -> Duration {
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

    fn missing(uuid: Uuid, is_recycled: bool) -> MissingProtection {
        let (_, name, consequence) = PROTECTING_BUILTINS
            .into_iter()
            .find(|(protecting, _, _)| *protecting == uuid)
            .unwrap();
        MissingProtection {
            uuid,
            name,
            consequence,
            state: if is_recycled {
                MissingState::Recycled
            } else {
                MissingState::Gone
            },
        }
    }

    pub(crate) async fn restore(
        server: &QueryServer,
        ct: Duration,
        uuid: Uuid,
    ) -> Result<bool, OperationError> {
        let mut txn = server.write(ct).await.unwrap();
        let restored = txn.kubidm_restore_protection(uuid)?;
        txn.commit()?;
        Ok(restored)
    }

    /// The missing groups are found for as long as they are: in the recycle bin, as a
    /// tombstone, and once that is gone. Only from the recycle bin they are restored.
    #[qs_test]
    async fn test_kubidm_missing_protections_are_found(server: &QueryServer) {
        const GROUP: Uuid = UUID_IDM_HIGH_PRIVILEGE;
        async fn check(server: &QueryServer, expected: &[MissingProtection]) {
            let mut txn = server.read().await.unwrap();
            assert_eq!(txn.kubidm_missing_protections().unwrap(), expected);
        }
        let ct = duration_from_epoch_now();
        check(server, &[]).await;
        // It is live.
        assert_eq!(restore(server, ct, GROUP).await, Ok(false));

        let ct = delete(server, ct, &[GROUP], Deleted::Recycled).await;
        check(server, &[missing(GROUP, true)]).await;

        let ct = ct + Duration::from_secs(RECYCLEBIN_MAX_AGE + 1);
        let mut txn = server.write(ct).await.unwrap();
        txn.purge_recycled().expect("purge");
        txn.commit().expect("commit");
        let ct = ct + Duration::from_secs(1);
        let before = stored(server, &[GROUP]).await;
        assert!(before[0].mask_tombstone().is_none());
        check(server, &[missing(GROUP, false)]).await;
        assert_eq!(restore(server, ct, GROUP).await, Ok(false));
        assert_still_deleted(server, &before, Deleted::Tombstone).await;

        let ct = reap(server, ct).await;
        check(server, &[missing(GROUP, false)]).await;
        assert_eq!(restore(server, ct, GROUP).await, Ok(false));
        assert!(live(server, GROUP).await.is_none());
    }

    /// Nothing else is restored by itself.
    #[qs_test]
    async fn test_kubidm_only_protections_are_restored(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let ct = delete(server, ct, &DELETED, Deleted::Recycled).await;
        assert_eq!(
            restore(server, ct, UUID_IDM_RADIUS_SERVERS).await,
            Err(OperationError::InvalidRequestState)
        );
    }

    /// `idm_high_privilege` comes back as it was: its members count as privileged again, it
    /// protects itself, and it is in the same groups.
    #[qs_test]
    async fn test_kubidm_restore_high_privilege(server: &QueryServer) {
        const GROUP: Uuid = UUID_IDM_HIGH_PRIVILEGE;
        let own = Uuid::new_v4();
        let outer = Uuid::new_v4();
        let ct = duration_from_epoch_now();
        let mut txn = server.write(ct).await.unwrap();
        txn.internal_create(vec![
            entry_init!(
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("own_privileged")),
                (Attribute::Uuid, Value::Uuid(own))
            ),
            entry_init!(
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("outer")),
                (Attribute::Uuid, Value::Uuid(outer)),
                (Attribute::Member, Value::ReferN(GROUP))
            ),
        ])
        .expect("create");
        txn.internal_modify_uuid(
            GROUP,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(own)),
        )
        .expect("modify");
        txn.commit().expect("commit");
        let before = live(server, GROUP).await.expect("group");
        assert!(has_member(&before, GROUP));

        let ct = delete(
            server,
            ct + Duration::from_secs(1),
            &[GROUP],
            Deleted::Recycled,
        )
        .await;
        let in_group = |entry: &Arc<EntrySealedCommitted>| {
            entry.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(GROUP))
        };
        assert!(!in_group(&live(server, own).await.expect("group")));

        assert_eq!(restore(server, ct, GROUP).await, Ok(true));

        let after = live(server, GROUP).await.expect("group");
        for attr in [
            Attribute::Class,
            Attribute::Name,
            Attribute::Spn,
            Attribute::Description,
            Attribute::Member,
            Attribute::MemberOf,
            Attribute::DirectMemberOf,
            Attribute::EntryManagedBy,
        ] {
            assert_eq!(
                before.get_ava_set(&attr),
                after.get_ava_set(&attr),
                "{attr}"
            );
        }
        for uuid in [GROUP, own, UUID_IDM_ADMINS] {
            assert!(
                in_group(&live(server, uuid).await.expect("group")),
                "{uuid}"
            );
        }
        assert!(has_member(
            &live(server, outer).await.expect("group"),
            GROUP
        ));
    }

    /// The dynamic groups have their policy again, and the members that match now.
    #[qs_test]
    async fn test_kubidm_restore_dynamic_protections(server: &QueryServer) {
        let groups = [UUID_IDM_ALL_PERSONS, UUID_IDM_ALL_ACCOUNTS];
        let person = Uuid::new_v4();
        let mut ct = duration_from_epoch_now();
        let mut before = Vec::new();
        for group in groups {
            before.push(live(server, group).await.expect("group"));
            // As replication does it: an access rule that needs the group stays.
            set_recycled(server, ct, group, true).await;
            ct += Duration::from_secs(1);
        }
        let mut txn = server.write(ct).await.unwrap();
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("newcomer")),
            (Attribute::DisplayName, Value::new_utf8s("newcomer")),
            (Attribute::Uuid, Value::Uuid(person))
        )])
        .expect("create");
        txn.commit().expect("commit");

        for (group, before) in groups.into_iter().zip(before) {
            ct += Duration::from_secs(1);
            assert_eq!(restore(server, ct, group).await, Ok(true));
            let after = live(server, group).await.expect("group");
            for attr in [
                Attribute::Class,
                Attribute::DynGroupFilter,
                Attribute::CredentialTypeMinimum,
            ] {
                assert_eq!(
                    before.get_ava_set(&attr),
                    after.get_ava_set(&attr),
                    "{attr}"
                );
            }
            assert!(after.attribute_equality(Attribute::DynMember, &PartialValue::Refer(person)));
            let person = live(server, person).await.expect("person");
            assert!(person.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(group)));
        }
    }

    /// Restores and reports are limited per group, and a change is reported at once.
    #[test]
    fn test_kubidm_protection_watch() {
        const GROUP: Uuid = UUID_IDM_HIGH_PRIVILEGE;
        const OTHER: Uuid = UUID_IDM_ALL_PERSONS;
        let recycled = [missing(GROUP, true)];
        let both = [missing(GROUP, true), missing(OTHER, true)];
        let gone = [missing(GROUP, false)];
        let ct = Duration::from_secs(1_000_000);
        let minute = Duration::from_secs(60);
        let mut watch = ProtectionWatch::default();

        assert_eq!(watch.restores_due(&recycled, ct), [GROUP]);
        watch.record_attempt(GROUP, ct);
        assert_eq!(watch.restores_due(&both, ct + minute), [OTHER]);
        assert_eq!(
            watch.restores_due(&recycled, ct + PROTECTION_RETRY),
            [GROUP]
        );
        assert_eq!(watch.restores_due(&recycled, ct - minute), [GROUP]);
        assert!(watch.restores_due(&gone, ct + PROTECTION_RETRY).is_empty());
        // Sooner, if it worked.
        watch.record_restored(GROUP, ct);
        assert!(watch.restores_due(&recycled, ct + minute).is_empty());
        let soon = ct + PROTECTION_RESTORED_RETRY;
        assert_eq!(watch.restores_due(&recycled, soon), [GROUP]);

        assert_eq!(
            watch.report(&recycled, ProtectionRestore::Allowed, ct),
            [GROUP]
        );
        assert_eq!(
            watch.report(&both, ProtectionRestore::Allowed, ct + minute),
            [OTHER]
        );
        assert_eq!(
            watch.report(&gone, ProtectionRestore::Allowed, ct + minute * 2),
            [GROUP]
        );
        assert!(watch
            .report(&gone, ProtectionRestore::Allowed, ct + minute * 3)
            .is_empty());
        let later = ct + minute * 2 + PROTECTION_RETRY;
        assert_eq!(
            watch.report(&gone, ProtectionRestore::Allowed, later),
            [GROUP]
        );
        // It was back in between.
        assert!(watch
            .report(&[], ProtectionRestore::Allowed, later + minute)
            .is_empty());
        assert_eq!(
            watch.report(&recycled, ProtectionRestore::Allowed, later + minute * 2),
            [GROUP]
        );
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
