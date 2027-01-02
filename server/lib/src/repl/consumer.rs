use super::proto::*;
use crate::{
    plugins::{
        privilege_mark::{self, ADMINS},
        Plugins,
    },
    prelude::*,
    server::{is_oauth2_client_provider, ChangeFlag, ServerPhase},
};
use idlset::v2::IDLBitRange;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// Kubidm: what must keep its protection, see `consumer_keep_protected`.
struct Protected {
    /// The entries as they were before the changes of the other server.
    entries: Vec<Arc<EntrySealedCommitted>>,
    /// The entries that the other server had moved to its own recycle bin, as only older ones do.
    marked: BTreeSet<Uuid>,
    offered: Offered,
}

/// Kubidm: the members of privileged groups that only the other server has, with their group and the
/// change id of its member list. If the list of this server is newer, they get lost.
type Offered = BTreeMap<Uuid, Vec<(Uuid, Cid)>>;

fn offered_members(incoming: &EntryIncrementalNew, stored: &EntrySealedCommitted) -> Offered {
    let mut offered = Offered::new();
    let group = stored.get_uuid();
    let changed_at = incoming.changed_at(&Attribute::Member);
    if let (Some(changed_at), Some(members)) =
        (changed_at, incoming.get_ava_refer(Attribute::Member))
    {
        if group == UUID_IDM_HIGH_PRIVILEGE || is_member_of(stored, UUID_IDM_HIGH_PRIVILEGE) {
            for member in members {
                if !stored.attribute_equality(Attribute::Member, &PartialValue::Refer(*member)) {
                    offered.insert(*member, vec![(group, *changed_at)]);
                }
            }
        }
    }
    offered
}

fn is_member_of(entry: &EntrySealedCommitted, group: Uuid) -> bool {
    entry.attribute_equality(Attribute::MemberOf, &PartialValue::Refer(group))
}

fn is_direct_member_of(entry: &EntrySealedCommitted, group: Uuid) -> bool {
    entry.attribute_equality(Attribute::DirectMemberOf, &PartialValue::Refer(group))
}

impl QueryServerWriteTransaction<'_> {
    // Apply the state changes if they are valid.

    /// Kubidm: what [`Self::consumer_keep_protected`] needs from before the changes.
    fn consumer_protected(
        &mut self,
        marked: BTreeSet<Uuid>,
        offered: Offered,
    ) -> Result<Protected, OperationError> {
        let mut entries = self.internal_search(filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::Group.into()),
            f_eq(
                Attribute::MemberOf,
                PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE)
            )
        ])))?;
        let others: BTreeSet<Uuid> = marked
            .iter()
            .copied()
            .chain(ADMINS.map(|(admin, _)| admin))
            .collect();
        for uuid in others {
            if entries.iter().any(|entry| entry.get_uuid() == uuid) {
                continue;
            }
            match self.internal_search_all_uuid(uuid) {
                Ok(entry) if entry.mask_recycled_ts().is_some() => entries.push(entry),
                Ok(_) | Err(OperationError::NoMatchingEntries) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(Protected {
            entries,
            marked,
            offered,
        })
    }

    /// Kubidm: a group that was privileged before a pull, and is live after it, is still privileged,
    /// unless somebody took it out of `idm_high_privilege`. `admin` and `idm_admin` stay in their
    /// groups in the same way.
    ///
    /// It can get lost in other ways. If a merge breaks the schema, an older server moves the entry to
    /// its own recycle bin and takes it out of all groups, and others get that. A conflict of a group in
    /// between does the same. And if two servers change the same member list, the later change wins.
    /// The group would then be live with all its rights, but lower administrators could change its
    /// members. If someone takes a group out, that leaves a mark on the group, see
    /// `plugins::privilege_mark`. Without a new mark, the protection stays. An older server doesn't
    /// make marks.
    ///
    /// Other memberships only give access, so they are logged and not restored.
    fn consumer_keep_protected(
        &mut self,
        before: &Protected,
        pre_cand: &[Arc<EntrySealedCommitted>],
    ) -> Result<(), OperationError> {
        #[cfg(test)]
        if crate::entry::merge_repair::OLDER_VERSION.get() {
            return Ok(());
        }
        let privileged: BTreeSet<Uuid> = before
            .entries
            .iter()
            .filter(|entry| is_member_of(entry, UUID_IDM_HIGH_PRIVILEGE))
            .map(|entry| entry.get_uuid())
            .chain([UUID_IDM_HIGH_PRIVILEGE])
            .collect();

        let mut only_offered = Vec::new();
        for uuid in before.offered.keys() {
            if !before.entries.iter().any(|pre| pre.get_uuid() == *uuid) {
                match self.internal_search_all_uuid(*uuid) {
                    Ok(entry) => only_offered.push(entry),
                    Err(OperationError::NoMatchingEntries) => {}
                    Err(err) => return Err(err),
                }
            }
        }
        // An entry that comes back from the recycle bin, for example because someone revived it on an
        // older server. This server still knows whether it was privileged. Only if this server had
        // moved it there before its own upgrade, nobody knows, and it counts as privileged.
        let was_in_bin = pre_cand
            .iter()
            .filter(|pre| {
                pre.mask_recycled_ts().is_none()
                    && (pre.conflict_protected_by().is_some()
                        || pre
                            .get_ava_refer(Attribute::RecycledDirectMemberOf)
                            .is_some_and(|groups| !groups.is_disjoint(&privileged)))
            })
            .map(|pre| (pre, true));
        for (pre, was_in_bin) in before
            .entries
            .iter()
            .chain(&only_offered)
            .map(|pre| (pre, false))
            .chain(was_in_bin)
        {
            let uuid = pre.get_uuid();
            let entry = match self.internal_search_all_uuid(uuid) {
                Ok(entry) if entry.mask_recycled_ts().is_some() => entry,
                Ok(_) | Err(OperationError::NoMatchingEntries) => continue,
                Err(err) => return Err(err),
            };
            let before_in: BTreeSet<Uuid> = pre
                .get_ava_refer(if was_in_bin {
                    Attribute::RecycledDirectMemberOf
                } else {
                    Attribute::DirectMemberOf
                })
                .into_iter()
                .flatten()
                .copied()
                .collect();
            let is_group = entry.attribute_equality(Attribute::Class, &EntryClass::Group.into());
            let own_group = ADMINS
                .into_iter()
                .find(|(admin, _)| *admin == uuid)
                .map(|(_, group)| group);
            let offered_by: Vec<&Cid> = before
                .offered
                .get(&uuid)
                .into_iter()
                .flatten()
                .filter(|(group, _)| own_group.is_none_or(|own_group| own_group == *group))
                .map(|(_, changed_at)| changed_at)
                .collect();
            // The group that has to protect it, and those that did.
            let (target, protected_by) = if let Some(group) = own_group {
                let has_lost = !is_direct_member_of(&entry, group)
                    && (was_in_bin || before_in.contains(&group) || !offered_by.is_empty());
                (has_lost.then_some(group), BTreeSet::from([group]))
            } else if is_group
                && (was_in_bin || privileged.contains(&uuid) || !offered_by.is_empty())
            {
                let has_lost = !is_member_of(&entry, UUID_IDM_HIGH_PRIVILEGE);
                (
                    has_lost.then_some(UUID_IDM_HIGH_PRIVILEGE),
                    before_in.intersection(&privileged).copied().collect(),
                )
            } else {
                (None, BTreeSet::new())
            };

            let removed_at = privilege_mark::removed_at(&entry);
            let mut in_doubt = (was_in_bin
                && removed_at <= pre.get_changestate().get_attr_cid(&Attribute::Class))
                || uuid == UUID_IDM_HIGH_PRIVILEGE
                || offered_by
                    .into_iter()
                    .any(|changed_at| removed_at <= Some(changed_at));
            if target.is_some() {
                for group in protected_by {
                    in_doubt |= self.consumer_removal_in_doubt(pre, &entry, group, pre_cand)?;
                }
            }
            let mut restored = None;
            if let Some(group) = target.filter(|_| in_doubt) {
                if self.internal_exists_uuid(group)? {
                    // The older server only takes the entry out of its recycle bin if the class is
                    // newer. Until then, it would remove the membership again after each pull.
                    self.consumer_renew_repair(uuid)
                        .and_then(|()| {
                            self.internal_modify_uuid(
                                group,
                                &ModifyList::new_append(Attribute::Member, Value::ReferN(uuid)),
                            )
                        })
                        .inspect_err(|err| {
                            error!(
                                ?err,
                                %uuid,
                                entry = %entry.get_display_id(),
                                %group,
                                "Unable to put an entry back into the group that protects it, so the changes of the other server can't be applied"
                            );
                        })?;
                    restored = Some(group);
                } else {
                    error!(
                        %uuid,
                        entry = %entry.get_display_id(),
                        %group,
                        "SECURITY: this entry must be a member of a built-in group that is missing. Add it once that group is there again."
                    );
                }
            }

            let not_restored: BTreeSet<Uuid> = before_in
                .into_iter()
                .filter(|group| Some(*group) != restored && !is_direct_member_of(&entry, *group))
                .collect();
            if restored.is_none() && (not_restored.is_empty() || !before.marked.contains(&uuid)) {
                continue;
            }
            warn!(
                %uuid,
                entry = %entry.get_display_id(),
                ?restored,
                ?not_restored,
                "SECURITY: this entry was taken out of groups by an older server, or by changes of two servers at the same time. If it should not be in the restored group, take it out again on a server with this version. Add it to the other groups if it should be in them."
            );
        }
        Ok(())
    }

    /// Kubidm: whether the pull took `entry` out of `group`, and nobody is known to have wanted that.
    /// `pre_entry` and `pre_cand` are the entries as they were before the pull.
    fn consumer_removal_in_doubt(
        &mut self,
        pre_entry: &EntrySealedCommitted,
        entry: &EntrySealedCommitted,
        group: Uuid,
        pre_cand: &[Arc<EntrySealedCommitted>],
    ) -> Result<bool, OperationError> {
        let stored = match self.internal_search_all_uuid(group) {
            Ok(stored) => stored,
            Err(OperationError::NoMatchingEntries) => return Ok(false),
            Err(err) => return Err(err),
        };
        if stored.mask_recycled_ts().is_none() {
            // Somebody deleted the group, or it is in a conflict.
            return Ok(group != UUID_IDM_HIGH_PRIVILEGE
                && stored.attribute_equality(Attribute::Class, &EntryClass::Conflict.into()));
        }
        let member = PartialValue::Refer(entry.get_uuid());
        if stored.attribute_equality(Attribute::Member, &member) {
            // Then the group itself lost the protection, and gets it back or not.
            return Ok(false);
        }
        let Some(pre) = pre_cand.iter().find(|pre| {
            pre.get_uuid() == group && pre.attribute_equality(Attribute::Member, &member)
        }) else {
            return Ok(false);
        };
        // If this server had the mark already, it is from before the entry got its protection. If not,
        // an older mark is from before the entry was added to the member list that this server had.
        let removed_at = privilege_mark::removed_at(entry);
        Ok(removed_at == privilege_mark::removed_at(pre_entry)
            || removed_at <= pre.get_changestate().get_attr_cid(&Attribute::Member))
    }

    /// Kubidm: let older servers take the entry out of their recycle bins, see `renew_repair`.
    fn consumer_renew_repair(&mut self, uuid: Uuid) -> Result<(), OperationError> {
        let filter = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)));
        let mut work_set = self.internal_search_writeable(&filter)?;
        for (_, post) in &mut work_set {
            post.renew_repair();
        }
        self.internal_apply_writable(work_set)
    }

    fn consumer_incremental_apply_entries(
        &mut self,
        ctx_entries: Vec<ReplIncrementalEntryV1>,
    ) -> Result<bool, OperationError> {
        // trace!(?ctx_entries);

        // No action needed for this if the entries are empty.
        if ctx_entries.is_empty() {
            debug!("No entries to act upon");
            return Ok(false);
        }

        /*
         *  Incremental is very similar to modify in how we have to treat the entries
         *  with a pre and post state. However we need an incremental prepare so that
         *  when new entries are provided to us we can merge to a stub and then commit
         *  it correctly. This takes an extra backend interface that prepares the
         *  entry stubs for us.
         */

        // I think we need to rehydrate all the repl content to a partial
        // entry. This way all the types are consistent and ready.
        let ctx_entries: Vec<_> = ctx_entries.into_iter().map(
            EntryIncrementalNew::rehydrate
        )
        .collect::<Result<Vec<_>, _>>()
        .inspect_err(|err| {
            error!(?err, "Unable to process replication incremental entries to valid entry states for replication");
        })?;

        trace!(?ctx_entries);

        let db_entries = self
            .be_txn
            .incremental_prepare(&ctx_entries)
            .inspect_err(|err| {
                error!(?err, "Failed to access entries from db");
            })?;

        trace!(?db_entries);

        // Need to probably handle conflicts here in this phase. I think they
        // need to be pushed to a separate list where they are then "created"
        // as a conflict.

        // First find if entries are in a conflict state. Remember, these conflicts are purely
        // UUID creation conflicts at this phase in the process.

        let (conflicts, proceed): (Vec<_>, Vec<_>) = ctx_entries
            .iter()
            .zip(db_entries)
            .partition(|(ctx_ent, db_ent)| ctx_ent.is_add_conflict(db_ent.as_ref()));

        debug!(conflicts = %conflicts.len(), proceed = %proceed.len());

        // Now we have a set of conflicts and a set of entries to proceed.
        //
        //    /- entries that need to be created as conflicts.
        //    |                /- entries that survive and need update to the db in place.
        //    v                v
        let (conflict_create, conflict_update): (
            Vec<Option<EntrySealedNew>>,
            Vec<(EntryIncrementalCommitted, Arc<EntrySealedCommitted>)>,
        ) = conflicts
            .into_iter()
            .map(
                |(ctx_ent, db_ent): (&EntryIncrementalNew, Arc<EntrySealedCommitted>)| {
                    let (opt_create, ent) =
                        ctx_ent.resolve_add_conflict(self.get_cid(), db_ent.as_ref());
                    (opt_create, (ent, db_ent))
                },
            )
            .unzip();

        // ⚠️  If we end up with plugins triggering other entries to conflicts, we DON'T need to
        // add them to this list. This is just for uuid conflicts, not higher level ones!
        //
        // ⚠️  We need to collect this from conflict_update since we may NOT be the originator
        // server for some conflicts, but we still need to know the UUID is IN the conflict
        // state for plugins. We also need to do this here before the conflict_update
        // set is consumed by later steps.
        //
        // ⚠️  When we upgrade between two nodes, migrations will often create *new* system
        // entries on both nodes. Until both nodes upgrade they can't replicate. This creates
        // a situation where both nodes have identical entry content for system entries, but
        // the entries that were created now are conflicts. Normally this is okay, because the
        // first node to upgrade will have it's entries persisted, and the other nodes duplicate
        // entries will be removed. However, just through the nature of being in the conflict
        // state, these entries are then added to the conflict_uuid set. This conflict_uuid set
        // is used by referential integrity to remove uuids from references so that group
        // memberships don't accidentally leak to recipients that were not intended.
        //
        // To avoid this, we remove any system entries from this conflict set, so that they are
        // exempt from this conflict handling which allows upgrades to work.
        let mut conflict_uuids: BTreeSet<_> = conflict_update
            .iter()
            .filter_map(|(_, e)| {
                let u = e.get_uuid();
                if u >= DYNAMIC_RANGE_MINIMUM_UUID {
                    // It is a user created node, process the conflict within plugins
                    Some(u)
                } else {
                    // It is in a system range, do not process this entry
                    None
                }
            })
            .collect();

        // Filter out None from conflict_create
        let conflict_create: Vec<EntrySealedNew> = conflict_create.into_iter().flatten().collect();

        // Kubidm: what must keep its protection, see `consumer_keep_protected`.
        let marked: BTreeSet<Uuid> = proceed
            .iter()
            .filter(|(ctx_ent, _)| ctx_ent.is_marked_by_older())
            .map(|(_, db_ent)| db_ent.get_uuid())
            .collect();
        let mut offered = Offered::new();
        for (ctx_ent, db_ent) in &proceed {
            for (member, groups) in offered_members(ctx_ent, db_ent.as_ref()) {
                offered.entry(member).or_default().extend(groups);
            }
        }
        let protected = self.consumer_protected(marked, offered)?;

        let proceed_update: Vec<(EntryIncrementalCommitted, Arc<EntrySealedCommitted>)> = proceed
            .into_iter()
            .map(|(ctx_ent, db_ent)| {
                // This now is the set of entries that are able to be updated. Merge
                // their attribute sets/states per the change state rules.

                // This must create an EntryInvalidCommitted
                let merge_ent = ctx_ent.merge_state(
                    db_ent.as_ref(),
                    &self.schema,
                    self.get_cid(),
                    self.trim_cid(),
                );
                // Kubidm: the merge can break the schema although both sides are valid.
                let merge_ent =
                    merge_ent.repair_merge(ctx_ent, db_ent.as_ref(), &self.schema, self.get_cid());
                (merge_ent, db_ent)
            })
            .collect();

        // We now merge the conflict updates and the updates that can proceed. This is correct
        // since if an entry was conflicting by uuid then there is nothing for it to merge with
        // so as a result we can just by pass that step. We now have all_updates which is
        // the set of live entries to write back.
        let mut all_updates = conflict_update
            .into_iter()
            .chain(proceed_update)
            .collect::<Vec<_>>();

        // ⚠️  This hook is probably not what you want to use for checking entries are consistent.
        //
        // The main issue is that at this point we have a set of entries that need to be
        // created / marked into conflicts, and until that occurs it's hard to proceed with validations
        // like attr unique because then we would need to walk the various sets to find cases where
        // an attribute may not be unique "currently" but *would* be unique once the various entries
        // have then been conflicted and updated.
        //
        // Instead we treat this like refint - we allow the database to "temporarily" become
        // inconsistent, then we fix it immediately. This hook remains for cases in future
        // where we may wish to have session cleanup performed for example.
        Plugins::run_pre_repl_incremental(self, all_updates.as_mut_slice()).map_err(|e| {
            admin_error!("Operation failed (pre_repl_incremental plugin), {:?}", e);
            e
        })?;

        // Now we have to schema check our entries. Remember, here because this is
        // using into_iter it's possible that entries may be conflicted due to becoming
        // schema invalid during the merge process.
        let all_updates_valid = all_updates
            .into_iter()
            .map(|(ctx_ent, db_ent)| {
                // Check the schema
                //
                // In these cases when an entry fails schema, we mark it to
                // a conflict state and then retain it in the update process.
                //
                // The marking is done INSIDE this function!
                let sealed_ent = ctx_ent.validate_repl(&self.schema).seal(&self.schema);
                (sealed_ent, db_ent)
            })
            .collect::<Vec<_>>();

        // We now have two sets!
        //
        // * conflict_create - entries to be created that are conflicted via add statements (duplicate uuid)
        //                     these are only created on the entry origin node!
        // * all_updates_valid - this has two types of entries
        //   * entries that have survived a uuid conflict and need inplace write. Unlikely to become invalid.
        //   * entries that were merged and are schema valid.
        //   * entries that were merged and their attribute state has now become invalid and are conflicts.

        // Kubidm: merging may have created changes of our own (see merge_state), and so do the
        // conflict entries that we create. The change id must be in the RUV before the entries are
        // stored, because they are only added to change ids that the RUV has. This also records it
        // as added in this transaction. Otherwise it isn't persisted, and after a restart we would
        // not supply these changes.
        let txn_cid = *self.get_cid();
        if !conflict_create.is_empty()
            || all_updates_valid
                .iter()
                .any(|(ent, _)| ent.get_changestate().contains_tail_cid(&txn_cid))
        {
            self.be_txn
                .get_ruv_write()
                .insert_change(&txn_cid, IDLBitRange::default())?;
        }

        // incremental_apply here handles both the creations and the update processes to ensure that
        // everything is updated in a single consistent operation.
        self.be_txn
            .incremental_apply(&all_updates_valid, conflict_create)
            .map_err(|e| {
                admin_error!("betxn create failure {:?}", e);
                e
            })?;

        // Kubidm: referential integrity must tell these from the conflicts that the plugins add.
        let uuid_conflicts = conflict_uuids.clone();

        Plugins::run_post_repl_incremental_conflict(
            self,
            all_updates_valid.as_slice(),
            &mut conflict_uuids,
        )
        .map_err(|e| {
            error!(
                "Operation failed (post_repl_incremental_conflict plugin), {:?}",
                e
            );
            e
        })?;

        // Plugins need these unzipped
        //
        let (cand, pre_cand): (Vec<_>, Vec<_>) = all_updates_valid
            .into_iter()
            // We previously excluded this to avoid doing unnecessary work on entries that
            // were moving to a conflict state, and the survivor was staying "as is" on this
            // node. However, this gets messy with dyngroups and memberof, where on a conflict
            // the memberships are deleted across the replication boundary. In these cases
            // we need dyngroups to see the valid entries, even if they are "identical to before"
            // to re-assert all their memberships are valid.
            /*
            .filter(|(cand, _)| {
                // Exclude anything that is conflicted as a result of the conflict plugins.
                !conflict_uuids.contains(&cand.get_uuid())
            })
            */
            .unzip();

        // We don't need to process conflict_creates here, since they are all conflicting
        // uuids which means that the conflict_uuids are all *here* so they will trigger anything
        // that requires processing anyway. As well conflict_creates may not be the full
        // set of conflict entries as we may not be the origin node! Conflict_creates is always
        // a subset of the conflicts.
        Plugins::run_post_repl_incremental(
            self,
            pre_cand.as_slice(),
            cand.as_slice(),
            &conflict_uuids,
            &uuid_conflicts,
        )
        .map_err(|e| {
            error!("Operation failed (post_repl_incremental plugin), {:?}", e);
            e
        })?;

        self.consumer_keep_protected(&protected, &pre_cand)?;

        self.changed_uuid.extend(cand.iter().map(|e| e.get_uuid()));

        if !self.changed_flags.contains(ChangeFlag::ACP)
            && cand
                .iter()
                .chain(pre_cand.iter().map(|e| e.as_ref()))
                .any(|e| {
                    e.attribute_equality(Attribute::Class, &EntryClass::AccessControlProfile.into())
                        || crate::server::access::profiles::delegation_lateral_reach(e)
                })
        {
            self.changed_flags.insert(ChangeFlag::ACP)
        }

        if !self.changed_flags.contains(ChangeFlag::OAUTH2)
            && cand
                .iter()
                .chain(pre_cand.iter().map(|e| e.as_ref()))
                .any(|e| {
                    e.attribute_equality(Attribute::Class, &EntryClass::OAuth2ResourceServer.into())
                })
        {
            self.changed_flags.insert(ChangeFlag::OAUTH2)
        }

        if !self.changed_flags.contains(ChangeFlag::OAUTH2_CLIENT)
            && cand
                .iter()
                .chain(pre_cand.iter().map(|e| e.as_ref()))
                // Kubidm: federation entries are client providers too.
                .any(is_oauth2_client_provider)
        {
            self.changed_flags.insert(ChangeFlag::OAUTH2_CLIENT)
        }

        if !self.changed_flags.contains(ChangeFlag::FEATURE)
            && cand
                .iter()
                .chain(pre_cand.iter().map(|e| e.as_ref()))
                .any(|e| e.attribute_equality(Attribute::Class, &EntryClass::Feature.into()))
        {
            self.changed_flags.insert(ChangeFlag::FEATURE)
        }

        if !self.changed_flags.contains(ChangeFlag::APPLICATION)
            && cand
                .iter()
                .chain(pre_cand.iter().map(|e| e.as_ref()))
                .any(|e| e.attribute_equality(Attribute::Class, &EntryClass::Application.into()))
        {
            self.changed_flags.insert(ChangeFlag::APPLICATION)
        }

        if !self.changed_flags.contains(ChangeFlag::SYNC_AGREEMENT)
            && cand
                .iter()
                .chain(pre_cand.iter().map(|e| e.as_ref()))
                .any(|e| e.attribute_equality(Attribute::Class, &EntryClass::SyncAccount.into()))
        {
            self.changed_flags.insert(ChangeFlag::SYNC_AGREEMENT)
        }

        if !self.changed_flags.contains(ChangeFlag::KEY_MATERIAL)
            && cand
                .iter()
                .chain(pre_cand.iter().map(|e| e.as_ref()))
                .any(|e| {
                    e.attribute_equality(Attribute::Class, &EntryClass::KeyProvider.into())
                        || e.attribute_equality(Attribute::Class, &EntryClass::KeyObject.into())
                })
        {
            self.changed_flags.insert(ChangeFlag::KEY_MATERIAL)
        }

        trace!(
            changed = ?self.changed_flags.iter_names().collect::<Vec<_>>(),
        );

        Ok(true)
    }

    pub fn consumer_apply_changes(
        &mut self,
        ctx: ReplIncrementalContext,
    ) -> Result<ConsumerState, OperationError> {
        // Kubidm: post commit reloads of replicated content are lenient.
        self.replication_apply = true;
        // Kubidm: the supplier has these changes.
        self.set_no_own_changes();
        match ctx {
            ReplIncrementalContext::DomainMismatch => {
                error!("Unable to proceed with consumer incremental - the supplier has indicated that our domain_uuid's are not equivalent. This can occur when adding a new consumer to an existing topology.");
                error!("This server's content must be refreshed to proceed. If you have configured automatic refresh, this will occur shortly.");
                Ok(ConsumerState::RefreshRequired)
            }
            ReplIncrementalContext::NoChangesAvailable => {
                debug!("no changes are available");
                Ok(ConsumerState::Ok)
            }
            ReplIncrementalContext::RefreshRequired => {
                error!("Unable to proceed with consumer incremental - the supplier has indicated that our RUV is outdated, and replication would introduce data corruption.");
                error!("This server's content must be refreshed to proceed. If you have configured automatic refresh, this will occur shortly.");
                Ok(ConsumerState::RefreshRequired)
            }
            ReplIncrementalContext::UnwillingToSupply => {
                warn!("Unable to proceed with consumer incremental - the supplier has indicated that our RUV is ahead, and replication would introduce data corruption.");
                // Kubidm: upstream also says here to refresh the supplier. On an outdated server
                // that is the wrong one. The caller logs what to do, with the address.
                Ok(ConsumerState::Ok)
            }
            ReplIncrementalContext::V1 {
                domain_version,
                domain_patch_level,
                domain_uuid,
                ranges,
                known,
                schema_entries,
                meta_entries,
                entries,
            } => {
                self.replication_supplier_known = known;
                self.consumer_apply_changes_v1(
                    domain_version,
                    domain_patch_level,
                    domain_uuid,
                    &ranges,
                    schema_entries,
                    meta_entries,
                    entries,
                )
            }
        }
    }

    /// Kubidm: check that we have the entries that the incoming changes belong to. Otherwise an
    /// entry without a uuid would be stored, and this server could not start again.
    ///
    /// This is always an error, and never `ConsumerState::RefreshRequired`, because that can start
    /// a refresh at once. A refresh would lose what the other servers have not pulled from this one
    /// yet, such as revocations. And if the supplier missed a deletion, it would bring deleted
    /// entries back. So an administrator has to decide.
    fn consumer_check_missing_base(
        &mut self,
        ctx_entries: &[&[ReplIncrementalEntryV1]],
    ) -> Result<(), OperationError> {
        let mut missing_base = false;

        for ctx_entry in ctx_entries.iter().copied().flatten() {
            if ctx_entry.partial_created_at().is_none() {
                continue;
            }
            let db_entry = match self.internal_search_all_uuid(ctx_entry.uuid) {
                Ok(entry) => Some(entry),
                Err(OperationError::NoMatchingEntries) => None,
                Err(err) => return Err(err),
            };
            if ctx_entry.is_missing_base(db_entry.as_deref()) {
                missing_base = true;
                // The runbook tells operators to alert on this text.
                error!(uuid = ?ctx_entry.uuid, "Unable to proceed with consumer incremental - the supplier sent a change of an entry that this server does not have.");
            }
        }

        if missing_base {
            error!("Nothing was changed, and this server takes no more changes from this supplier until one of them is refreshed by hand. If the entry was deleted, refresh the supplier. If not, refresh this server. A refresh loses all changes that only the refreshed server has, including logouts, revoked sessions and revoked keys. So first let the other servers pull from it, and check that they did. Do this within 7 days: after that `automatic_refresh` can replace the content of this server without asking, or this server keeps refusing this supplier with another message.");
            Err(OperationError::InvalidEntryState)
        } else {
            Ok(())
        }
    }

    #[instrument(level = "debug", skip_all)]
    fn consumer_apply_changes_v1(
        &mut self,
        ctx_domain_version: DomainVersion,
        ctx_domain_patch_level: u32,
        ctx_domain_uuid: Uuid,
        ctx_ranges: &BTreeMap<Uuid, ReplAnchoredCidRange>,
        ctx_schema_entries: Vec<ReplIncrementalEntryV1>,
        ctx_meta_entries: Vec<ReplIncrementalEntryV1>,
        ctx_entries: Vec<ReplIncrementalEntryV1>,
    ) -> Result<ConsumerState, OperationError> {
        if ctx_domain_version < DOMAIN_MINIMUM_REPLICATION_LEVEL {
            error!("Unable to proceed with consumer incremental - incoming domain level is lower than our minimum supported level. {} < {}", ctx_domain_version, DOMAIN_MINIMUM_REPLICATION_LEVEL);
            return Err(OperationError::ReplDomainLevelUnsatisfiable);
        } else if ctx_domain_version > DOMAIN_MAXIMUM_REPLICATION_LEVEL {
            error!("Unable to proceed with consumer incremental - incoming domain level is greater than our maximum supported level. {} > {}", ctx_domain_version, DOMAIN_MAXIMUM_REPLICATION_LEVEL);
            return Err(OperationError::ReplDomainLevelUnsatisfiable);
        };

        let domain_patch_level = if self.get_domain_development_taint() {
            u32::MAX
        } else {
            self.get_domain_patch_level()
        };

        if ctx_domain_patch_level != domain_patch_level {
            error!("Unable to proceed with consumer incremental - incoming domain patch level is not equal to our patch level. {} != {}", ctx_domain_patch_level, domain_patch_level);
            return Err(OperationError::ReplDomainLevelUnsatisfiable);
        };

        // Assert that the d_uuid matches the repl domain uuid.
        let db_uuid = self.be_txn.get_db_d_uuid()?;

        if db_uuid != ctx_domain_uuid {
            error!("Unable to proceed with consumer incremental - incoming domain uuid does not match our database uuid. You must investigate this situation. {:?} != {:?}", db_uuid, ctx_domain_uuid);
            return Err(OperationError::ReplDomainUuidMismatch);
        }

        // Preflight checks of the incoming RUV to ensure it's in a good state.
        let txn_cid = *self.get_cid();
        let curtime = self.get_curtime();
        let trim_cid = *self.trim_cid();
        let ruv = self.be_txn.get_ruv_write();

        let change_count = ctx_schema_entries.len() + ctx_meta_entries.len() + ctx_entries.len();

        ruv.incremental_preflight_validate_ruv(ctx_ranges, &txn_cid, curtime)
            .inspect_err(|err| {
                error!(
                    ?err,
                    "Incoming RUV failed preflight checks, unable to proceed."
                );
            })?;

        // Kubidm: keep this before the first change on an upstream sync, see "Trimmed Change
        // Identifiers" in replication_design_and_notes.md.
        ruv.incremental_validate_expired(
            ctx_ranges,
            self.replication_supplier_known.as_ref(),
            &trim_cid,
        )?;

        // Kubidm: keep this before the first change on an upstream sync, see "An Entry Is Created
        // Again" in replication_design_and_notes.md.
        let used_schema_entries: &[ReplIncrementalEntryV1] =
            if ctx_domain_version < DOMAIN_LEVEL_1_11 {
                ctx_schema_entries.as_slice()
            } else {
                // These are ignored below.
                &[]
            };
        self.consumer_check_missing_base(&[
            used_schema_entries,
            ctx_meta_entries.as_slice(),
            ctx_entries.as_slice(),
        ])?;

        // == ⚠️  Below this point we begin to make changes! ==
        debug!(
            "Proceeding to apply incremental with {change_count} changes from domain {ctx_domain_uuid:?} at level {ctx_domain_version}"
        );

        debug!(?ctx_ranges);

        // Kubidm: what we write because of a merge must be newer than what we merged. If the clock of
        // another server is a bit ahead, our change would lose against the one that it corrects, and
        // the servers would stay different. A clock that is far off must not spread. The limit counts
        // from our clock and not from our change id, which follows: otherwise a clock that drifts
        // away slowly would take all servers along.
        let limit = self.get_curtime() + REPL_MAX_CID_ADVANCE;
        let newest = ctx_ranges
            .values()
            .map(|range| range.ts_max)
            .filter(|ts| *ts <= limit)
            .max();
        if let Some(newest) = newest {
            self.advance_cid(&newest);
        }

        // Kubidm: the anchors of the supplier go first, because entries are only added to change
        // ids that the RUV has. See update_entry_changestate.
        self.be_txn
            .get_ruv_write()
            .refresh_update_ruv(ctx_ranges)
            .inspect_err(|err| {
                error!(?err, "Unable to update RUV with supplier ranges.");
            })?;

        if ctx_domain_version < DOMAIN_LEVEL_1_11 {
            // Schema is an in memory property attached to domain level from 1_11, and so the meta entries
            // will trigger the schema to reload if required.
            debug!("Applying {} schema entries", ctx_schema_entries.len());
            // Apply the schema entries first.
            let schema_changed = self
                .consumer_incremental_apply_entries(ctx_schema_entries)
                .inspect_err(|err| {
                    error!(?err, "Failed to apply incremental schema entries");
                })?;

            if schema_changed {
                // We need to reload schema now!
                self.reload_schema().inspect_err(|err| {
                    error!(?err, "Failed to reload schema");
                })?;
            }
        } else if self.get_domain_version() != ctx_domain_version {
            // This rebuilds all indexes at commit.
            self.reload_schema().inspect_err(|err| {
                error!(?err, "Failed to reload schema");
            })?;
        } else {
            // Kubidm: the schema only depends on the domain level, and we have that level, so it
            // can't change. Upstream reloads the schema here too, which rebuilds all indexes on
            // every pull. Keep this on an upstream sync, see "Indexes After a Pull" in
            // replication_design_and_notes.md.
            self.reload_for_replicated_changes().inspect_err(|err| {
                error!(
                    ?err,
                    "Failed to reload what depends on the replicated entries"
                );
            })?;
        }

        debug!("Applying {} meta entries", ctx_meta_entries.len());
        // Apply meta entries now.
        let meta_changed = self
            .consumer_incremental_apply_entries(ctx_meta_entries)
            .inspect_err(|err| {
                error!(?err, "Failed to apply incremental meta entries");
            })?;

        // This is re-loaded in case the domain name changed on the remote
        if meta_changed {
            self.reload_domain_info().inspect_err(|err| {
                error!(?err, "Failed to reload domain info");
            })?;
            self.reload_system_config().inspect_err(|err| {
                error!(?err, "Failed to reload system configuration");
            })?;
        }

        debug!("Applying {} context entries", ctx_entries.len());
        // Update all other entries now.
        self.consumer_incremental_apply_entries(ctx_entries)
            .inspect_err(|err| {
                error!(?err, "Failed to apply incremental meta entries");
            })?;

        // Reload the domain version, doing any needed migrations.
        //
        // While it seems odd that we do the migrations after we receive the entries,
        // this is because the supplier will already be sending us everything that
        // was just migrated. As a result, we only need to apply the migrations to entries
        // that were not on the supplier, and therefore need updates here.
        if meta_changed {
            self.reload_domain_info_version().inspect_err(|err| {
                error!(?err, "Failed to reload domain info version");
            })?;
        }

        // Finally, confirm that no entry has a change that is newer than the ranges from our
        // context. Note that we get this in a writeable form!
        let ruv = self.be_txn.get_ruv_write();

        ruv.refresh_validate_ruv(ctx_ranges).inspect_err(|err| {
            error!(?err, "RUV ranges were not rebuilt correctly.");
        })?;

        Ok(ConsumerState::Ok)
    }

    pub fn consumer_apply_refresh(
        &mut self,
        ctx: ReplRefreshContext,
    ) -> Result<(), OperationError> {
        // Kubidm: post commit reloads of replicated content are lenient.
        self.replication_apply = true;
        self.replication_refresh = true;
        self.set_no_own_changes();
        match ctx {
            ReplRefreshContext::V1 {
                domain_version,
                domain_devel,
                domain_uuid,
                ranges,
                schema_entries,
                meta_entries,
                entries,
            } => self.consumer_apply_refresh_v1(
                domain_version,
                domain_devel,
                domain_uuid,
                &ranges,
                schema_entries,
                meta_entries,
                entries,
            ),
        }
    }

    fn consumer_refresh_create_entries(
        &mut self,
        ctx_entries: Vec<ReplEntryV1>,
    ) -> Result<(), OperationError> {
        let candidates = ctx_entries
            .into_iter()
            .map(EntryRefreshNew::from_repl_entry_v1)
            .collect::<Result<Vec<EntryRefreshNew>, _>>()
            .inspect_err(|err| {
                error!(?err, "Failed to convert entries from supplier");
            })?;

        Plugins::run_pre_repl_refresh(self, candidates.as_slice()).map_err(|e| {
            admin_error!(
                "Refresh operation failed (pre_repl_refresh plugin), {:?}",
                e
            );
            e
        })?;

        // No need to assign CID's since this is a repl import.
        let norm_cand = candidates
            .into_iter()
            .map(|e| {
                e.validate(&self.schema)
                    .map_err(|e| {
                        admin_error!("Schema Violation in refresh validate {:?}", e);
                        OperationError::SchemaViolation(e)
                    })
                    .map(|e| {
                        // Then seal the changes?
                        e.seal(&self.schema)
                    })
            })
            .collect::<Result<Vec<EntrySealedNew>, _>>()?;

        let commit_cand = self.be_txn.refresh(norm_cand).map_err(|e| {
            admin_error!("betxn create failure {:?}", e);
            e
        })?;

        Plugins::run_post_repl_refresh(self, &commit_cand).map_err(|e| {
            admin_error!(
                "Refresh operation failed (post_repl_refresh plugin), {:?}",
                e
            );
            e
        })?;

        self.changed_uuid
            .extend(commit_cand.iter().map(|e| e.get_uuid()));

        Ok(())
    }

    #[instrument(level = "info", skip_all)]
    fn consumer_apply_refresh_v1(
        &mut self,
        ctx_domain_version: DomainVersion,
        ctx_domain_devel: bool,
        ctx_domain_uuid: Uuid,
        ctx_ranges: &BTreeMap<Uuid, ReplAnchoredCidRange>,
        ctx_schema_entries: Vec<ReplEntryV1>,
        ctx_meta_entries: Vec<ReplEntryV1>,
        ctx_entries: Vec<ReplEntryV1>,
    ) -> Result<(), OperationError> {
        // Can we apply the domain version validly?
        // if domain_version >= min_support ...
        let current_devel_flag = option_env!("KUBIDM_PRE_RELEASE").is_some();

        if ctx_domain_version < DOMAIN_MINIMUM_REPLICATION_LEVEL {
            error!("Unable to proceed with consumer refresh - incoming domain level is lower than our minimum supported level. {} < {}", ctx_domain_version, DOMAIN_MINIMUM_REPLICATION_LEVEL);
            return Err(OperationError::ReplDomainLevelUnsatisfiable);
        } else if ctx_domain_version > DOMAIN_MAXIMUM_REPLICATION_LEVEL {
            error!("Unable to proceed with consumer refresh - incoming domain level is greater than our maximum supported level. {} > {}", ctx_domain_version, DOMAIN_MAXIMUM_REPLICATION_LEVEL);
            return Err(OperationError::ReplDomainLevelUnsatisfiable);
        } else if ctx_domain_devel && !current_devel_flag {
            error!("Unable to proceed with consumer refresh - incoming domain is from a development version while this server is a stable release.");
            return Err(OperationError::ReplDomainLevelUnsatisfiable);
        } else if !ctx_domain_devel && current_devel_flag {
            error!("Unable to proceed with consumer refresh - incoming domain is from a stable version while this server is a development release.");
            return Err(OperationError::ReplDomainLevelUnsatisfiable);
        } else {
            debug!(
                "Proceeding to refresh from domain at level {}",
                ctx_domain_version
            );
        };

        // Kubidm: without any range, this server would have no overlap with its supplier, and could
        // not pull from it. A supplier that was away for too long has none until its first purge,
        // which it starts together with replication.
        if ctx_ranges.is_empty() {
            error!("Unable to proceed with consumer refresh - the supplier has no recent changes. This can occur when it has just started after a long time. Nothing was changed. Check that the supplier has the right content, and try again.");
            return Err(OperationError::ReplInvalidRUVState);
        }

        // Kubidm: what this server would otherwise forget to report the end of.
        let jit_active = self.jit_active_before_refresh();

        // == ⚠️  Below this point we begin to make changes! ==
        self.set_phase_bootstrap();

        // Update the d_uuid. This is what defines us as being part of this repl topology!
        self.be_txn
            .set_db_d_uuid(ctx_domain_uuid)
            .inspect_err(|err| {
                error!(?err, "Failed to reset domain uuid");
            })?;

        // We need to reset our server uuid now. This is so that any other servers
        // which had our former server_uuid in their RUV, is able to start to age it
        // out and trim it.
        self.reset_server_uuid()?;

        // Delete all entries - *proper delete, not just tombstone!*
        self.be_txn
            .danger_delete_all_db_content()
            .inspect_err(|err| {
                error!(?err, "Failed to clear existing server database content");
            })?;

        // Kubidm: this also cleared the RUV. The anchors of the supplier go first, because entries
        // are only added to change ids that the RUV has. See update_entry_changestate.
        self.be_txn
            .get_ruv_write()
            .refresh_restore_ruv(ctx_ranges)
            .inspect_err(|err| {
                error!(?err, "Unable to update RUV with supplier ranges.");
            })?;

        // Reset this transactions schema to a completely clean slate.

        // Schema is an in memory property attached to domain level from 1_11, and so we don't actually
        // need to apply these meta entries.
        if ctx_domain_version < DOMAIN_LEVEL_1_11 {
            self.schema.generate_in_memory().inspect_err(|err| {
                error!(?err, "Failed to reset in memory schema to clean state");
            })?;

            // Reindex now to force some basic indexes to exist
            self.reindex(false).inspect_err(|err| {
                error!(?err, "Failed to reload schema");
            })?;

            // Apply the schema entries first. This is the foundation that everything
            // else will build upon!
            self.consumer_refresh_create_entries(ctx_schema_entries)
                .inspect_err(|err| {
                    error!(?err, "Failed to refresh schema entries");
                })?;
        }

        // We need to reload schema now! From 1.11 and above, this is what actually
        // generates the in memory schema.
        self.reload_schema().inspect_err(|err| {
            error!(?err, "Failed to reload schema");
        })?;

        // Schema is now ready
        self.set_phase(ServerPhase::SchemaReady);

        // We have to reindex to force all the existing indexes to be dumped
        // and recreated before we start to import.
        self.reindex(false).inspect_err(|err| {
            error!(?err, "Failed to reload schema");
        })?;

        // Apply the domain info entry / system info / system config entry?
        self.consumer_refresh_create_entries(ctx_meta_entries)
            .inspect_err(|err| {
                error!(?err, "Failed to refresh meta entries");
            })?;

        // NOTE: The domain info we receive here will have the domain version populated!
        // That's okay though, because all the incoming data is already at the right
        // version!
        self.reload_domain_info().inspect_err(|err| {
            error!(?err, "Failed to reload domain info");
        })?;

        // Mark that everything changed so that post commit hooks function as expected.
        self.changed_flags.insert(
            ChangeFlag::SCHEMA
                | ChangeFlag::ACP
                | ChangeFlag::OAUTH2
                | ChangeFlag::OAUTH2_CLIENT
                | ChangeFlag::FEATURE
                | ChangeFlag::DOMAIN
                | ChangeFlag::APPLICATION
                | ChangeFlag::SYSTEM_CONFIG
                | ChangeFlag::SYNC_AGREEMENT
                | ChangeFlag::KEY_MATERIAL,
        );

        // Domain info is now ready.
        self.set_phase(ServerPhase::DomainInfoReady);

        // ==== That's it! We are GOOD to go! ====

        // Create all the entries. Note we don't hit plugins here beside post repl plugs.
        self.consumer_refresh_create_entries(ctx_entries)
            .inspect_err(|err| {
                error!(?err, "Failed to refresh main db entries");
            })?;

        // Finally, confirm that no entry has a change that is newer than the ranges from our
        // context. Note that we get this in a writeable form!
        let ruv = self.be_txn.get_ruv_write();

        ruv.refresh_validate_ruv(ctx_ranges).inspect_err(|err| {
            error!(?err, "RUV ranges were not rebuilt correctly.");
        })?;

        // Refresh complete
        self.set_phase(ServerPhase::Running);

        // Kubidm: report the just-in-time memberships that this refresh ended.
        self.jit_audit_refreshed(&jit_active)?;

        Ok(())
    }
}
