// Referential Integrity
//
// Given an entry, modification or change, ensure that all referential links
// in the database are maintained. IE there are no dangling references that
// are unable to be resolved, as this may cause errors in Item -> ProtoItem
// translation.
//
// It will be important to understand the interaction of this plugin with memberof
// when that is written, as they *both* manipulate and alter entry reference
// data, so we should be careful not to step on each other.

use crate::{
    event::{CreateEvent, DeleteEvent, ModifyEvent},
    plugins::{dyngroup::DynGroup, Plugin},
    prelude::*,
    schema::{SchemaAttribute, SchemaTransaction},
};
use hashbrown::{HashMap, HashSet};
use std::{collections::BTreeSet, sync::Arc};

pub struct ReferentialIntegrity;

pub fn is_always_derived_reference(attr: &Attribute) -> bool {
    matches!(attr, Attribute::MemberOf)
}

pub fn is_derived_reference_for_entry(attr: &Attribute, entry: &EntrySealedCommitted) -> bool {
    if is_always_derived_reference(attr) {
        return true;
    }
    if matches!(attr, Attribute::DynMember) {
        return entry.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into());
    }
    false
}

fn is_attribute_must_for_entry(
    schema: &dyn SchemaTransaction,
    entry: &EntrySealedCommitted,
    attr: &Attribute,
) -> bool {
    let Some(class_set) = entry.get_ava_as_iutf8(Attribute::Class) else {
        return false;
    };
    class_set.iter().any(|cls_name| {
        schema
            .get_classes()
            .get(cls_name.as_str())
            .is_some_and(|cls| cls.systemmust.contains(attr) || cls.must.contains(attr))
    })
}

impl ReferentialIntegrity {
    #[instrument(level = "debug", name = "check_uuids_exist_fast", skip_all)]
    fn check_uuids_exist_fast(
        qs: &mut QueryServerWriteTransaction,
        inner: &[Uuid],
    ) -> Result<bool, OperationError> {
        if inner.is_empty() {
            // There is nothing to check! Move on.
            trace!("no reference types modified, skipping check");
            return Ok(true);
        }

        let inner: Vec<_> = inner
            .iter()
            .map(|u| f_eq(Attribute::Uuid, PartialValue::Uuid(*u)))
            .collect();

        // F_inc(lusion). All items of inner must be 1 or more, or the filter
        // will fail. This will return the union of the inclusion after the
        // operation.
        let filt_in = filter!(f_inc(inner));
        let b = qs.internal_exists(&filt_in).inspect_err(|err| {
            error!(?err, filter = ?filt_in, "internal exists failure");
        })?;

        // Is the existence of all id's confirmed?
        if b {
            Ok(true)
        } else {
            Ok(false)
        }
    }

    #[instrument(level = "debug", name = "check_uuids_exist_slow", skip_all)]
    fn check_uuids_exist_slow(
        qs: &mut QueryServerWriteTransaction,
        inner: &[Uuid],
    ) -> Result<Vec<Uuid>, OperationError> {
        if inner.is_empty() {
            // There is nothing to check! Move on.
            // Should be unreachable.
            trace!("no reference types modified, skipping check");
            return Ok(Vec::with_capacity(0));
        }

        let mut missing = Vec::with_capacity(inner.len());
        for u in inner {
            let filt_in = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(*u)));
            let b = qs.internal_exists(&filt_in).inspect_err(|err| {
                error!(?err, filter = ?filt_in, "internal exists failure");
            })?;

            // If it's missing, we push it to the missing set.
            if !b {
                missing.push(*u)
            }
        }

        Ok(missing)
    }

    /// This function performs two actions. It needs to cleanup any reference entries that should
    /// be removed (aka delete cascade) as a related entry has been removed. Second, it needs to
    /// remove dangling references from entries that are still alive. Importantly, we need to perform
    /// these actions in *order* so that reference entries that relate to something retain their
    /// references to their related entry, so that revival of those entries works as we expect.
    ///
    /// Kubidm: `keep_required` are targets that replication found missing. When removing them
    /// would take the last value of a required (must) reference attribute of a live entry,
    /// the dangling values are kept instead (see [`ReferentialIntegrity::post_repl_refresh`]).
    #[instrument(level = "trace", skip_all)]
    fn remove_references(
        qs: &mut QueryServerWriteTransaction,
        uuids: Vec<Uuid>,
        keep_required: &BTreeSet<Uuid>,
    ) -> Result<(), OperationError> {
        trace!(?uuids);

        // Find all reference types in the schema
        let schema = qs.get_schema();
        let ref_types = schema.get_reference_types();

        let removed: BTreeSet<Uuid> = uuids.iter().copied().collect();

        // Generate a filter which is the set of all schema reference types
        // as EQ to all uuid of all entries in delete. - this INCLUDES recycled
        // types too!
        let filt = filter_all!(f_or(
            uuids
                .into_iter()
                .flat_map(|u| ref_types
                    .values()
                    .map(move |r_type| { f_eq(r_type.name.clone(), PartialValue::Refer(u)) }))
                .collect(),
        ));

        trace!("refint post_delete filter {:?}", filt);

        let mut work_set = qs.internal_search_writeable(&filt)?;

        // Kubidm: the entries that leave a group here, for the rules of dynamic groups.
        let mut stripped = BTreeSet::new();

        // Only the attributes that hold a removed value change, so that an entry that keeps
        // all of them is not rewritten.
        work_set.retain_mut(|(pre, post)| {
            let pre = pre.as_ref();
            let mut changed = false;
            for schema_attribute in ref_types.values() {
                let attr = &schema_attribute.name;
                let Some(values) = pre.get_ava_set(attr).and_then(|vs| vs.as_ref_uuid_iter())
                else {
                    continue;
                };
                let (mut lost, kept): (BTreeSet<Uuid>, BTreeSet<Uuid>) =
                    values.partition(|vu| removed.contains(vu));
                if lost.is_empty() {
                    continue;
                }

                // Kubidm: removing the last value of a required reference would make a live
                // entry schema invalid, failing the whole replication, every time. Keep the
                // dangling value: it resolves to nothing, so it grants nothing, and every
                // node keeps the same value.
                if kept.is_empty()
                    && !keep_required.is_empty()
                    && pre.mask_recycled_ts().is_some()
                    && !is_derived_reference_for_entry(attr, pre)
                    && is_attribute_must_for_entry(schema, pre, attr)
                {
                    for target in lost.iter().filter(|vu| keep_required.contains(vu)) {
                        error!(
                            source_entry_uuid = %pre.get_uuid(),
                            source_entry = %pre.get_display_id(),
                            attribute = %attr,
                            missing_target_uuid = %target,
                            "Keeping a dangling reference in a required attribute: its target is missing \
                             or in the recycle bin. It grants nothing. Revive the target, modify the entry \
                             to reference an existing entry, or delete it."
                        );
                    }
                    lost.retain(|vu| !keep_required.contains(vu));
                    if lost.is_empty() {
                        continue;
                    }
                }

                let lost: BTreeSet<PartialValue> =
                    lost.into_iter().map(PartialValue::Refer).collect();
                post.remove_avas(attr, &lost);
                changed = true;
                if matches!(attr, Attribute::MemberOf | Attribute::DirectMemberOf) {
                    stripped.insert(pre.get_uuid());
                }
            }
            changed
        });

        qs.internal_apply_writable(work_set)?;
        DynGroup::note_stripped(qs, stripped);
        Ok(())
    }

    /// Kubidm: the required reference attributes of each class, as (class, attribute) pairs.
    fn required_reference_pairs(schema: &dyn SchemaTransaction) -> Vec<(AttrString, Attribute)> {
        let ref_types = schema.get_reference_types();
        schema
            .get_classes()
            .values()
            .flat_map(|cls| {
                cls.systemmust
                    .iter()
                    .chain(cls.must.iter())
                    .filter(|attr| ref_types.contains_key(*attr))
                    .map(|attr| (cls.name.clone(), attr.clone()))
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Kubidm: the filter of the entries that hold one of `targets` in a required reference
    /// attribute. Each term is bound by the indexed `class` of the holder, so that an
    /// unindexed reference attribute (such as `oauth2_account_provider`) does not make the
    /// search a scan of the whole database. Tombstones keep no class but `object` and
    /// `tombstone`, so they never match; recycled holders do, as a revive restores them.
    fn required_reference_holders_filter(
        schema: &dyn SchemaTransaction,
        targets: &BTreeSet<Uuid>,
    ) -> Option<Filter<FilterInvalid>> {
        let pairs = Self::required_reference_pairs(schema);
        if pairs.is_empty() || targets.is_empty() {
            return None;
        }
        Some(filter_all!(f_or(
            pairs
                .into_iter()
                .map(|(class, attr)| {
                    f_and(vec![
                        f_eq(Attribute::Class, PartialValue::new_iutf8(class.as_str())),
                        f_or(
                            targets
                                .iter()
                                .map(|u| f_eq(attr.clone(), PartialValue::Refer(*u)))
                                .collect(),
                        ),
                    ])
                })
                .collect(),
        )))
    }

    /// Kubidm: refuse to create an entry whose uuid is the target of a dangling required
    /// reference. Replication keeps such a reference (see `post_repl_refresh`), and it grants
    /// nothing while its target does not exist. Creating an entry with that uuid (a client,
    /// or a sync connector, may choose the uuid once the tombstone of the old target has been
    /// purged) would silently give the new entry what the reference grants, for example the
    /// receivers of an access control profile. The dangling reference must be fixed first.
    ///
    /// Only uuids of the dynamic range are checked: built-in entries have system uuids.
    fn reject_dangling_required_target_reuse(
        qs: &mut QueryServerWriteTransaction,
        cand: &[EntrySealedCommitted],
    ) -> Result<(), OperationError> {
        let cand_uuids: BTreeSet<Uuid> = cand
            .iter()
            .map(|e| e.get_uuid())
            .filter(|u| *u >= DYNAMIC_RANGE_MINIMUM_UUID)
            .collect();

        let schema = qs.get_schema();
        let Some(filt) = Self::required_reference_holders_filter(schema, &cand_uuids) else {
            return Ok(());
        };

        let holders = qs.internal_search(filt).inspect_err(|err| {
            error!(
                ?err,
                "internal search failure during refint uuid reuse check"
            );
        })?;

        let schema = qs.get_schema();
        let ref_types = schema.get_reference_types();
        for holder in holders
            .iter()
            .filter(|h| !cand_uuids.contains(&h.get_uuid()))
        {
            for attr in ref_types
                .keys()
                .filter(|attr| is_attribute_must_for_entry(schema, holder, attr))
            {
                let Some(uuid_iter) = holder
                    .get_ava_set(attr)
                    .and_then(|vs| vs.as_ref_uuid_iter())
                else {
                    continue;
                };
                if let Some(target) = uuid_iter.into_iter().find(|vu| cand_uuids.contains(vu)) {
                    error!(
                        source_entry_uuid = %holder.get_uuid(),
                        source_entry = %holder.get_display_id(),
                        attribute = %attr,
                        target_uuid = %target,
                        "Create rejected: the uuid is the target of a dangling required reference. Fix that reference first."
                    );
                    return Err(OperationError::Plugin(PluginError::ReferentialIntegrity(
                        format!(
                            "uuid {} is the target of the dangling required reference {} of entry {}",
                            target,
                            attr,
                            holder.get_uuid()
                        ),
                    )));
                }
            }
        }

        Ok(())
    }

    #[instrument(level = "debug", skip_all)]
    fn check_refers_to_target_loop_fast(
        qs: &mut QueryServerWriteTransaction,
        inner: &[Uuid],
    ) -> Result<bool, OperationError> {
        if inner.is_empty() {
            // There is nothing to check! Move on.
            trace!("no refers types modified, skipping check");
            return Ok(false);
        }

        let inner: Vec<_> = inner
            .iter()
            .map(|u| {
                f_and(vec![
                    f_eq(Attribute::Uuid, PartialValue::Uuid(*u)),
                    f_andnot(f_pres(Attribute::Refers)),
                ])
            })
            .collect();

        // F_inc(lusion). All items of inner must be 1 or more, or the filter
        // will fail. This will return the union of the inclusion after the
        // operation.
        let filt_in = filter!(f_inc(inner));

        let b = qs.internal_exists(&filt_in).inspect_err(|err| {
            error!(?err, filter = ?filt_in, "internal exists failure");
        })?;

        // If this is true, it means all uuids do NOT have the attribute refers
        // present. So we have to invert this boolean here as we do not have a loop.
        if b {
            Ok(false)
        } else {
            // A loop exists
            Ok(true)
        }
    }

    #[instrument(level = "debug", skip_all)]
    fn check_refers_to_target_loop_slow(
        qs: &mut QueryServerWriteTransaction,
        inner: &[Uuid],
    ) -> Result<Vec<Uuid>, OperationError> {
        if inner.is_empty() {
            // There is nothing to check! Move on.
            // Should be unreachable.
            trace!("no refers types modified, skipping check");
            return Ok(Vec::with_capacity(0));
        }

        let mut looping = Vec::with_capacity(inner.len());
        for u in inner {
            let filt_in = filter!(f_and(vec![
                f_eq(Attribute::Uuid, PartialValue::Uuid(*u)),
                f_pres(Attribute::Refers)
            ]));
            let b = qs.internal_exists(&filt_in).inspect_err(|err| {
                error!(?err, filter = ?filt_in, "internal exists failure");
            })?;

            // If it's missing, we push it to the missing set.
            if !b {
                looping.push(*u)
            }
        }

        Ok(looping)
    }
}

impl Plugin for ReferentialIntegrity {
    fn id() -> &'static str {
        "referential_integrity"
    }

    // Why are these checks all in post?
    //
    // There is a situation to account for which is that a create or mod
    // may introduce the entry which is also to be referenced in the same
    // transaction. Rather than have separate verification paths - one to
    // check the UUID is in the cand set, and one to check the UUID exists
    // in the DB, we do the "correct" thing, write to the DB, and then assert
    // that the DB content is complete and valid instead.
    //
    // Yes, this does mean we do more work to add/index/rollback in an error
    // condition, *but* it means we only have developed a single verification
    // so we can assert stronger trust in it's correct operation and interaction
    // in complex scenarios - It actually simplifies the check from "could
    // be in cand AND db" to simply "is it in the DB?".
    #[instrument(level = "debug", name = "refint_post_create", skip_all)]
    fn post_create(
        qs: &mut QueryServerWriteTransaction,
        cand: &[Entry<EntrySealed, EntryCommitted>],
        _ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        Self::post_modify_inner(qs, None, cand)?;
        // Kubidm: whatever the identity, as a sync connector creates its entries internally.
        // Replication never creates through here, it applies entries directly.
        Self::reject_dangling_required_target_reuse(qs, cand)
    }

    #[instrument(level = "debug", name = "refint_post_modify", skip_all)]
    fn post_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[Entry<EntrySealed, EntryCommitted>],
        _me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        Self::post_modify_inner(qs, Some(pre_cand), cand)
    }

    #[instrument(level = "debug", name = "refint_post_batch_modify", skip_all)]
    fn post_batch_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[Entry<EntrySealed, EntryCommitted>],
        _me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        Self::post_modify_inner(qs, Some(pre_cand), cand)
    }

    /// Kubidm: a refresh removes the dangling references of the supplier's content, except
    /// the last value of a required reference attribute of a live entry. Removing that would
    /// make the entry schema invalid and fail the refresh every time, leaving the node
    /// unable to ever be refreshed. The dangling value is kept (and logged, and reported
    /// by verify) instead: it resolves to nothing, so it grants nothing, and the entry
    /// stays identical on every node, where an administrator can fix it.
    #[instrument(level = "debug", name = "refint_post_repl_refresh", skip_all)]
    fn post_repl_refresh(
        qs: &mut QueryServerWriteTransaction,
        cand: &[EntrySealedCommitted],
    ) -> Result<(), OperationError> {
        let uuids = Self::cand_references_to_uuid_filter(qs, None, cand)?;

        let all_exist_fast = Self::check_uuids_exist_fast(qs, uuids.as_slice())?;

        let missing_uuids = if !all_exist_fast {
            debug!("Not all uuids referenced by these candidates exist. Slow path to remove them.");
            Self::check_uuids_exist_slow(qs, uuids.as_slice())?
        } else {
            debug!("All references are valid!");
            return Ok(());
        };

        if missing_uuids.is_empty() {
            return Ok(());
        }

        for missing in &missing_uuids {
            warn!(
                missing_target_uuid = %missing,
                "Self-healing: removing references to a missing target during refresh"
            );
        }

        let keep_required: BTreeSet<Uuid> = missing_uuids.iter().copied().collect();
        Self::remove_references(qs, missing_uuids, &keep_required)
    }

    #[instrument(level = "debug", name = "attrunique_post_repl_incremental", skip_all)]
    fn post_repl_incremental_conflict(
        qs: &mut QueryServerWriteTransaction,
        _cand: &[(EntrySealedCommitted, Arc<EntrySealedCommitted>)],
        conflict_uuids: &mut BTreeSet<Uuid>,
    ) -> Result<(), OperationError> {
        // Any item that is now a conflict, must have all refers that point to it removed.
        // This is because we can't tell the intent of the refers any more, and so we don't
        // want a refers to linger pointing to an entry that it should not.
        if conflict_uuids.is_empty() {
            return Ok(());
        }

        // Find anything that is a refers to the conflicted uuids.
        let filt_inner = conflict_uuids
            .iter()
            .copied()
            .map(|conflict_uuid| f_eq(Attribute::Refers, PartialValue::Refer(conflict_uuid)))
            .collect::<Vec<_>>();

        let filt = filter!(f_or(filt_inner));

        // Does anything match?
        let conflict_cand = qs.internal_exists(&filt).inspect_err(|err| {
            error!(?err, "internal exists error");
        })?;

        // If so, time to run the filter again on the slow path and actually conflict them.
        if conflict_cand {
            let mut work_set = qs.internal_search_writeable(&filt)?;

            for (_, entry) in work_set.iter_mut() {
                let Some(uuid) = entry.get_uuid() else {
                    error!("Impossible state. Entry that was declared in conflict map does not have a uuid.");
                    return Err(OperationError::InvalidState);
                };

                // Add the uuid to the conflict uuids now.
                conflict_uuids.insert(uuid);

                // Mark that we conflicted against ourself.
                entry.to_conflict([uuid]);
            }

            qs.internal_apply_writable(work_set).map_err(|e| {
                admin_error!("Failed to commit memberof group set {:?}", e);
                e
            })?;
        }

        // Okay we *finally got here. We are done!
        Ok(())
    }

    #[instrument(level = "debug", name = "refint_post_repl_incremental", skip_all)]
    fn post_repl_incremental(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
        conflict_uuids: &BTreeSet<Uuid>,
        uuid_conflicts: &BTreeSet<Uuid>,
    ) -> Result<(), OperationError> {
        // I think we need to check that all values in the ref type values here
        // exist, and if not, we *need to remove them*. We should probably rewrite
        // how we do modify/create inner to actually return missing uuids, so that
        // this fn can delete, and the other parts can report what's missing.
        //
        // This also becomes a path to a "ref int fixup" too?

        let uuids = Self::cand_references_to_uuid_filter(qs, Some(pre_cand), cand)?;

        trace!(?uuids);

        let all_exist_fast = Self::check_uuids_exist_fast(qs, uuids.as_slice())?;

        let mut missing_uuids = if !all_exist_fast {
            debug!("Not all uuids referenced by these candidates exist. Slow path to remove them.");
            Self::check_uuids_exist_slow(qs, uuids.as_slice())?
        } else {
            debug!("All references are valid!");
            Vec::with_capacity(0)
        };

        // If the entry has moved from a live to a deleted state we need to clean it's reference's
        // that *may* have been added on this server - the same that other references would be
        // deleted.
        let inactive_entries: Vec<_> = std::iter::zip(pre_cand, cand)
            .filter_map(|(pre, post)| {
                let pre_live = pre.mask_recycled_ts().is_some();
                let post_live = post.mask_recycled_ts().is_some();

                if !post_live && (pre_live != post_live) {
                    // We have moved from live to recycled/tombstoned. We need to
                    // ensure that these references are masked.
                    Some(post.get_uuid())
                } else {
                    None
                }
            })
            .collect();

        if event_enabled!(tracing::Level::DEBUG) {
            debug!("Removing the following reference uuids for entries that have become recycled or tombstoned");
            for missing in &inactive_entries {
                debug!(?missing);
            }
        }

        // We can now combine this with the conflict uuids from the incoming set.

        // In a conflict case, we need to also add these uuids to the delete logic
        // since on the originator node the original uuid will still persist
        // meaning the member won't be removed.
        // However, on a non-primary conflict handler it will remove the member
        // as well. This is annoyingly a worst case, since then *every* node will
        // attempt to update the cid of this group. But I think the potential cost
        // in the short term will be worth consistent references.

        if !conflict_uuids.is_empty() {
            warn!("conflict uuids have been found, and must be cleaned from existing references. This is to prevent group memberships leaking to un-intended recipients.");
        }

        // Now, we need to find for each of the missing uuids, which values had them.
        // We could use a clever query to internal_search_writeable?
        // Kubidm: targets that are missing (or were just deleted) may stay as the last value
        // of a required reference, as in a refresh. So may the entries that this server just
        // moved to the recycle bin because they have the same name or other unique value: they
        // keep their uuid, so the reference only ever resolves to the entry that it meant.
        // Uuid conflicts are removed as before, so that a reference never resolves to the entry
        // that won the uuid.
        let keep_required: BTreeSet<Uuid> = missing_uuids
            .iter()
            .chain(inactive_entries.iter())
            .chain(conflict_uuids.difference(uuid_conflicts))
            .copied()
            .collect();

        missing_uuids.extend(conflict_uuids.iter().copied());
        missing_uuids.extend_from_slice(&inactive_entries);

        if missing_uuids.is_empty() {
            trace!("Nothing to do, shortcut");
            return Ok(());
        }

        if event_enabled!(tracing::Level::DEBUG) {
            debug!("Removing the following missing reference uuids");
            for missing in &missing_uuids {
                debug!(?missing);
            }
        }

        // Now we have to look them up and clean it up. Turns out this is the
        // same code path as "post delete" so we can share that!
        Self::remove_references(qs, missing_uuids, &keep_required)

        // Complete!
    }

    #[instrument(level = "debug", name = "refint_post_delete", skip_all)]
    fn post_delete(
        qs: &mut QueryServerWriteTransaction,
        cand: &[Entry<EntrySealed, EntryCommitted>],
        _ce: &DeleteEvent,
    ) -> Result<(), OperationError> {
        // Delete is pretty different to the other pre checks. This is
        // actually the bulk of the work we'll do to clean up references
        // when they are deleted.

        // Get the UUID of all entries we are deleting
        let uuids: Vec<Uuid> = cand.iter().map(|e| e.get_uuid()).collect();

        Self::remove_references(qs, uuids, &BTreeSet::new())
    }

    #[instrument(level = "debug", name = "refint::verify", skip_all)]
    fn verify(qs: &mut QueryServerReadTransaction) -> Vec<Result<(), ConsistencyError>> {
        let filt_in = filter_all!(f_pres(Attribute::Class));

        let all_cand = match qs
            .internal_search(filt_in)
            .map_err(|_| Err(ConsistencyError::QueryServerSearchFailure))
        {
            Ok(all_cand) => all_cand,
            Err(e) => return vec![e],
        };

        let acu_map: HashSet<Uuid> = all_cand.iter().map(|e| e.get_uuid()).collect();
        // Kubidm: replication keeps the last value of a required reference when its target
        // is missing, recycled or deleted (see `post_repl_refresh`). Such a value is reported
        // too, so that operators find it.
        let live_map: HashSet<Uuid> = all_cand
            .iter()
            .filter(|e| e.mask_recycled_ts().is_some())
            .map(|e| e.get_uuid())
            .collect();

        let schema = qs.get_schema();
        let ref_types = schema.get_reference_types();

        let mut res = Vec::with_capacity(0);
        for c in &all_cand {
            let entry_uuid = c.get_uuid();
            let entry_name = c
                .get_ava_single_iname(Attribute::Name)
                .map(|s| s.to_string());

            let live_source = c.mask_recycled_ts().is_some();

            for rtype in ref_types.values() {
                if is_derived_reference_for_entry(&rtype.name, c) {
                    continue;
                }

                let required = live_source && is_attribute_must_for_entry(schema, c, &rtype.name);

                if let Some(vs) = c.get_ava_set(&rtype.name) {
                    match vs.as_ref_uuid_iter() {
                        Some(uuid_iter) => {
                            for vu in uuid_iter {
                                if acu_map.get(&vu).is_none()
                                    || (required && live_map.get(&vu).is_none())
                                {
                                    res.push(Err(ConsistencyError::RefintNotUpheld {
                                        entry_id: c.get_id(),
                                        entry_uuid: Some(entry_uuid),
                                        entry_name: entry_name.clone(),
                                        attribute: Some(rtype.name.to_string()),
                                        missing_target: Some(vu),
                                    }))
                                }
                            }
                        }
                        None => res.push(Err(ConsistencyError::InvalidAttributeType(
                            "A non-value-ref type was found.".to_string(),
                        ))),
                    }
                }
            }
        }

        res
    }
}

fn update_reference_set<'a, I>(
    ref_types: &HashMap<Attribute, SchemaAttribute>,
    entry_iter: I,
    reference_set: &mut BTreeSet<Uuid>,
) -> Result<(), OperationError>
where
    I: Iterator<Item = &'a EntrySealedCommitted>,
{
    update_reference_set_inner(ref_types, entry_iter, reference_set, true)
}

fn update_reference_set_inner<'a, I>(
    ref_types: &HashMap<Attribute, SchemaAttribute>,
    entry_iter: I,
    reference_set: &mut BTreeSet<Uuid>,
    skip_derived: bool,
) -> Result<(), OperationError>
where
    I: Iterator<Item = &'a EntrySealedCommitted>,
{
    for cand in entry_iter {
        trace!(cand_id = %cand.get_display_id());

        let cand_ref_valuesets = ref_types.values().filter_map(|rtype| {
            if skip_derived && is_derived_reference_for_entry(&rtype.name, cand) {
                None
            } else {
                cand.get_ava_set(&rtype.name)
            }
        });

        for vs in cand_ref_valuesets {
            trace!(?vs);
            if let Some(uuid_iter) = vs.as_ref_uuid_iter() {
                reference_set.extend(uuid_iter);
                Ok(())
            } else {
                error!(?vs, "reference value could not convert to reference uuid.");
                error!("If you are sure the name/uuid/spn exist, and that this is in error, you should run a verify task.");
                Err(OperationError::InvalidAttribute(
                    "uuid could not become reference value".to_string(),
                ))
            }?;
        }
    }
    Ok(())
}

impl ReferentialIntegrity {
    fn cand_references_to_uuid_filter(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: Option<&[Arc<EntrySealedCommitted>]>,
        post_cand: &[EntrySealedCommitted],
    ) -> Result<Vec<Uuid>, OperationError> {
        let schema = qs.get_schema();
        let ref_types = schema.get_reference_types();

        let mut previous_reference_set = BTreeSet::new();
        let mut reference_set = BTreeSet::new();

        trace!("{pre_cand:#?}");
        trace!("{post_cand:#?}");

        if let Some(pre_cand) = pre_cand {
            update_reference_set(
                ref_types,
                pre_cand.iter().map(|e| e.as_ref()),
                &mut previous_reference_set,
            )?;
        }

        update_reference_set(ref_types, post_cand.iter(), &mut reference_set)?;

        // Now build the reference set from the current candidates.

        // Return only the values that are present in the new reference set. These are the values
        // we actually need to check the integrity of.
        Ok(reference_set
            .difference(&previous_reference_set)
            .copied()
            .collect())
    }

    fn cand_refers_to_target_uuid(post_cand: &[EntrySealedCommitted]) -> Vec<Uuid> {
        post_cand
            .iter()
            .filter_map(|entry| entry.get_ava_refer_single(Attribute::Refers))
            .collect()
    }

    fn post_modify_inner(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: Option<&[Arc<EntrySealedCommitted>]>,
        post_cand: &[EntrySealedCommitted],
    ) -> Result<(), OperationError> {
        let uuids = Self::cand_references_to_uuid_filter(qs, pre_cand, post_cand)?;

        let all_exist_fast = Self::check_uuids_exist_fast(qs, uuids.as_slice())?;

        if !all_exist_fast {
            let missing_uuids = Self::check_uuids_exist_slow(qs, uuids.as_slice())?;

            error!("some uuids that were referenced in this operation do not exist.");

            for cand in post_cand {
                let entry_uuid = cand.get_uuid();
                let entry_name = cand
                    .get_ava_single_iname(Attribute::Name)
                    .map(|s| s.to_string());
                let schema = qs.get_schema();
                let ref_types = schema.get_reference_types();
                for rtype in ref_types.values() {
                    if is_derived_reference_for_entry(&rtype.name, cand) {
                        continue;
                    }
                    if let Some(vs) = cand.get_ava_set(&rtype.name) {
                        if let Some(uuid_iter) = vs.as_ref_uuid_iter() {
                            for vu in uuid_iter {
                                if missing_uuids.contains(&vu) {
                                    error!(
                                        source_entry_uuid = %entry_uuid,
                                        source_entry_name = ?entry_name,
                                        attribute = %rtype.name,
                                        missing_target_uuid = %vu,
                                        "referential integrity violation"
                                    );
                                }
                            }
                        }
                    }
                }
            }

            return Err(OperationError::Plugin(PluginError::ReferentialIntegrity(
                "Uuid referenced not found in database".to_string(),
            )));
        }

        let refers_target_uuids = Self::cand_refers_to_target_uuid(post_cand);

        let loops_present =
            Self::check_refers_to_target_loop_fast(qs, refers_target_uuids.as_slice())?;

        if loops_present {
            let looping_uuids =
                Self::check_refers_to_target_loop_slow(qs, refers_target_uuids.as_slice())?;

            error!("some entries introduce an invalid reference to another reference.");
            error!(?looping_uuids);

            return Err(OperationError::ReferenceLoop);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        is_always_derived_reference, is_derived_reference_for_entry, ReferentialIntegrity,
    };
    use crate::{
        credential::Credential,
        event::CreateEvent,
        prelude::*,
        value::{AuthType, OAuth2Session, OauthClaimMapJoin, Session, SessionState},
    };
    use crypto_glue::{traits::DecodePem, x509::Certificate};
    use kubidm_lib_crypto::CryptoPolicy;
    use kubidm_proto::internal::Filter as ProtoFilter;
    use std::collections::BTreeSet;
    use time::OffsetDateTime;

    const TEST_TESTGROUP_A_UUID: Uuid = uuid::uuid!("aaa496bd-8493-47b7-8142-f568b5cf47ee");
    const TEST_TESTGROUP_B_UUID: Uuid = uuid::uuid!("bbbf42bc-2cac-43e4-96b3-8f54561885ca");

    // The create references a uuid that doesn't exist - reject
    #[test]
    fn test_create_uuid_reference_not_exist() {
        let e = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Description, Value::new_utf8s("testgroup")),
            (Attribute::Member, Value::ReferN(TEST_TESTGROUP_B_UUID))
        );

        let create = vec![e];
        let preload = Vec::with_capacity(0);
        run_create_test!(
            Err(OperationError::Plugin(PluginError::ReferentialIntegrity(
                "Uuid referenced not found in database".to_string()
            ))),
            preload,
            create,
            None,
            |_| {}
        );
    }

    // The create references a uuid that does exist - validate
    #[test]
    fn test_create_uuid_reference_exist() {
        let ea = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_a")),
            (Attribute::Description, Value::new_utf8s("testgroup")),
            (Attribute::Uuid, Value::Uuid(TEST_TESTGROUP_A_UUID))
        );
        let eb = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_b")),
            (Attribute::Description, Value::new_utf8s("testgroup")),
            (Attribute::Member, Value::ReferN(TEST_TESTGROUP_A_UUID))
        );

        let preload = vec![ea];
        let create = vec![eb];

        run_create_test!(
            Ok(None),
            preload,
            create,
            None,
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("testgroup_b")
                    )))
                    .expect("Internal search failure");
                let _ue = cands.first().expect("No cand");
            }
        );
    }

    // The create references itself - allow
    #[test]
    fn test_create_uuid_reference_self() {
        let preload: Vec<Entry<EntryInit, EntryNew>> = Vec::with_capacity(0);

        let id = uuid::uuid!("8cef42bc-2cac-43e4-96b3-8f54561885ca");

        let e_group = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(id)),
            (Attribute::Member, Value::ReferN(id))
        );

        let create = vec![e_group];

        run_create_test!(
            Ok(None),
            preload,
            create,
            None,
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("testgroup")
                    )))
                    .expect("Internal search failure");
                let _ue = cands.first().expect("No cand");
            }
        );
    }

    // Modify references a different object - allow
    #[test]
    fn test_modify_uuid_reference_exist() {
        let ea = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_a")),
            (Attribute::Uuid, Value::Uuid(TEST_TESTGROUP_A_UUID))
        );

        let eb = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_b"))
        );

        let preload = vec![ea, eb];

        run_modify_test!(
            Ok(()),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("testgroup_b")
            )),
            ModifyList::new_list(vec![Modify::Present(
                Attribute::Member,
                Value::ReferN(TEST_TESTGROUP_A_UUID)
            )]),
            None,
            |_| {},
            |_| {}
        );
    }

    // Modify reference something that doesn't exist - must be rejected
    #[test]
    fn test_modify_uuid_reference_not_exist() {
        let eb = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_b"))
        );

        let preload = vec![eb];

        run_modify_test!(
            Err(OperationError::Plugin(PluginError::ReferentialIntegrity(
                "Uuid referenced not found in database".to_string()
            ))),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("testgroup_b")
            )),
            ModifyList::new_list(vec![Modify::Present(
                Attribute::Member,
                Value::ReferN(TEST_TESTGROUP_A_UUID)
            )]),
            None,
            |_| {},
            |_| {}
        );
    }

    // Check that even when SOME references exist, so long as one does not,
    // we fail.
    #[test]
    fn test_modify_uuid_reference_partial_not_exist() {
        let ea = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_a")),
            (Attribute::Uuid, Value::Uuid(TEST_TESTGROUP_A_UUID))
        );

        let eb = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_b"))
        );

        let preload = vec![ea, eb];

        run_modify_test!(
            Err(OperationError::Plugin(PluginError::ReferentialIntegrity(
                "Uuid referenced not found in database".to_string()
            ))),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("testgroup_b")
            )),
            ModifyList::new_list(vec![
                Modify::Present(Attribute::Member, Value::ReferN(TEST_TESTGROUP_A_UUID)),
                Modify::Present(Attribute::Member, Value::ReferN(UUID_DOES_NOT_EXIST)),
            ]),
            None,
            |_| {},
            |_| {}
        );
    }

    // Modify removes the reference to an entry
    #[test]
    fn test_modify_remove_referee() {
        let ea = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_a")),
            (Attribute::Uuid, Value::Uuid(TEST_TESTGROUP_A_UUID))
        );

        let eb = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_b")),
            (Attribute::Member, Value::ReferN(TEST_TESTGROUP_A_UUID))
        );

        let preload = vec![ea, eb];

        run_modify_test!(
            Ok(()),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("testgroup_b")
            )),
            ModifyList::new_list(vec![Modify::Purged(Attribute::Member)]),
            None,
            |_| {},
            |_| {}
        );
    }

    // Modify adds reference to self - allow
    #[test]
    fn test_modify_uuid_reference_self() {
        let ea = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_a")),
            (Attribute::Uuid, Value::Uuid(TEST_TESTGROUP_A_UUID))
        );

        let preload = vec![ea];

        run_modify_test!(
            Ok(()),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("testgroup_a")
            )),
            ModifyList::new_list(vec![Modify::Present(
                Attribute::Member,
                Value::ReferN(TEST_TESTGROUP_A_UUID)
            )]),
            None,
            |_| {},
            |_| {}
        );
    }

    // Test that deleted entries can not be referenced
    #[test]
    fn test_modify_reference_deleted() {
        let ea = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_a")),
            (Attribute::Uuid, Value::Uuid(TEST_TESTGROUP_A_UUID))
        );

        let eb = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_b"))
        );

        let preload = vec![ea, eb];

        run_modify_test!(
            Err(OperationError::Plugin(PluginError::ReferentialIntegrity(
                "Uuid referenced not found in database".to_string()
            ))),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("testgroup_b")
            )),
            ModifyList::new_list(vec![Modify::Present(
                Attribute::Member,
                Value::ReferN(TEST_TESTGROUP_A_UUID)
            )]),
            None,
            |qs: &mut QueryServerWriteTransaction| {
                // Any pre_hooks we need. In this case, we need to trigger the delete of testgroup_a
                let de_sin =
                    crate::event::DeleteEvent::new_internal_invalid(filter!(f_or!([f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("testgroup_a")
                    )])));
                assert!(qs.delete(&de_sin).is_ok());
            },
            |_| {}
        );
    }

    // Delete of something that is referenced - must remove ref in other (unless would make inconsistent)
    //
    // This is the valid case, where the reference is MAY.
    #[test]
    fn test_delete_remove_referent_valid() {
        let ea: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_a")),
            (Attribute::Description, Value::new_utf8s("testgroup")),
            (Attribute::Uuid, Value::Uuid(TEST_TESTGROUP_A_UUID))
        );
        let eb: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_b")),
            (Attribute::Description, Value::new_utf8s("testgroup")),
            (Attribute::Member, Value::ReferN(TEST_TESTGROUP_A_UUID))
        );

        let preload = vec![ea, eb];

        run_delete_test!(
            Ok(()),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("testgroup_a")
            )),
            None,
            |_qs: &mut QueryServerWriteTransaction| {}
        );
    }

    // Delete of something that is referenced - must remove ref in other (unless would make inconsistent)
    //
    // this is the invalid case, where the reference is MUST.
    //
    // There are very few types in the server where this condition exists. The primary example
    // is access controls, where a target group is a must condition referencing the
    // group that the access control applies to.
    //
    // This means that the delete of the group will be blocked because it would make the access control
    // structurally invalid.
    #[test]
    fn test_delete_remove_referent_invalid() {
        let target_uuid = Uuid::new_v4();

        let e_group: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_a")),
            (Attribute::Description, Value::new_utf8s("testgroup")),
            (Attribute::Uuid, Value::Uuid(target_uuid))
        );

        let e_acp: Entry<EntryInit, EntryNew> = entry_init!(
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
            (Attribute::Name, Value::new_iname("acp_referer")),
            (Attribute::AcpReceiverGroup, Value::ReferN(target_uuid)),
            (
                Attribute::AcpTargetScope,
                Value::new_json_filter_s("{\"eq\":[\"name\",\"a\"]}").expect("filter")
            )
        );

        let preload = vec![e_group, e_acp];

        run_delete_test!(
            Err(OperationError::SchemaViolation(
                SchemaError::MissingMustAttribute(vec![Attribute::AcpReceiverGroup])
            )),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("testgroup_a")
            )),
            None,
            |_qs: &mut QueryServerWriteTransaction| {}
        );
    }

    // Delete of something that holds references.
    #[test]
    fn test_delete_remove_referee() {
        let ea: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_a")),
            (Attribute::Description, Value::new_utf8s("testgroup")),
            (Attribute::Uuid, Value::Uuid(TEST_TESTGROUP_A_UUID))
        );
        let eb: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_b")),
            (Attribute::Description, Value::new_utf8s("testgroup")),
            (Attribute::Member, Value::ReferN(TEST_TESTGROUP_A_UUID))
        );

        let preload = vec![ea, eb];

        run_delete_test!(
            Ok(()),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("testgroup_b")
            )),
            None,
            |_qs: &mut QueryServerWriteTransaction| {}
        );
    }

    // Delete something that has a self reference.
    #[test]
    fn test_delete_remove_reference_self() {
        let eb: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_b")),
            (Attribute::Description, Value::new_utf8s("testgroup")),
            (Attribute::Uuid, Value::Uuid(TEST_TESTGROUP_A_UUID)),
            (Attribute::Member, Value::ReferN(TEST_TESTGROUP_A_UUID))
        );
        let preload = vec![eb];

        run_delete_test!(
            Ok(()),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("testgroup_b")
            )),
            None,
            |_qs: &mut QueryServerWriteTransaction| {}
        );
    }

    #[test]
    fn test_delete_remove_reference_oauth2() {
        // Oauth2 types are also capable of uuid referencing to groups for their
        // scope maps, so we need to check that when the group is deleted, that the
        // scope map is also appropriately affected.
        let ea: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServer.to_value()
            ),
            // (Attribute::Class, EntryClass::OAuth2ResourceServerBasic.into()),
            (Attribute::Name, Value::new_iname("test_resource_server")),
            (
                Attribute::DisplayName,
                Value::new_utf8s("test_resource_server")
            ),
            (
                Attribute::OAuth2RsOriginLanding,
                Value::new_url_s("https://demo.example.com").unwrap()
            ),
            (
                Attribute::OAuth2RsScopeMap,
                Value::new_oauthscopemap(
                    TEST_TESTGROUP_B_UUID,
                    btreeset![OAUTH2_SCOPE_READ.to_string()]
                )
                .expect("Invalid scope")
            )
        );

        let eb: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(TEST_TESTGROUP_B_UUID)),
            (Attribute::Description, Value::new_utf8s("testgroup"))
        );

        let preload = vec![ea, eb];

        run_delete_test!(
            Ok(()),
            preload,
            filter!(f_eq(Attribute::Name, PartialValue::new_iname("testgroup"))),
            None,
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_resource_server")
                    )))
                    .expect("Internal search failure");
                let ue = cands.first().expect("No entry");
                assert!(ue
                    .get_ava_as_oauthscopemaps(Attribute::OAuth2RsScopeMap)
                    .is_none())
            }
        );
    }

    #[qs_test]
    async fn test_delete_oauth2_rs_remove_sessions(server: &QueryServer) {
        let curtime = duration_from_epoch_now();
        let curtime_odt = OffsetDateTime::UNIX_EPOCH + curtime;

        let p = CryptoPolicy::minimum();
        let cred =
            Credential::new_password_only(&p, "test_password", OffsetDateTime::UNIX_EPOCH).unwrap();
        let cred_id = cred.uuid;

        // Create a user
        let mut server_txn = server.write(curtime).await.unwrap();

        let tuuid = TEST_TESTGROUP_B_UUID;
        let rs_uuid = Uuid::new_v4();

        let e1 = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(tuuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1")),
            (
                Attribute::PrimaryCredential,
                Value::Cred("primary".to_string(), cred.clone())
            )
        );

        let e2 = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServer.to_value()
            ),
            (Attribute::Uuid, Value::Uuid(rs_uuid)),
            (Attribute::Name, Value::new_iname("test_resource_server")),
            (
                Attribute::DisplayName,
                Value::new_utf8s("test_resource_server")
            ),
            (
                Attribute::OAuth2RsOriginLanding,
                Value::new_url_s("https://demo.example.com").unwrap()
            ),
            // System admins
            (
                Attribute::OAuth2RsScopeMap,
                Value::new_oauthscopemap(
                    UUID_IDM_ALL_ACCOUNTS,
                    btreeset![OAUTH2_SCOPE_OPENID.to_string()]
                )
                .expect("invalid oauthscope")
            )
        );

        let ce = CreateEvent::new_internal(vec![e1, e2]);
        assert!(server_txn.create(&ce).is_ok());

        // Create a fake session and oauth2 session.

        let session_id = Uuid::new_v4();
        let pv_session_id = PartialValue::Refer(session_id);

        let parent_id = Uuid::new_v4();
        let pv_parent_id = PartialValue::Refer(parent_id);
        let issued_at = curtime_odt;
        let issued_by = IdentityId::User(tuuid);
        let scope = SessionScope::ReadOnly;

        // Mod the user
        let modlist = modlist!([
            Modify::Present(
                Attribute::OAuth2Session,
                Value::OAuth2Session(
                    session_id,
                    OAuth2Session {
                        parent: Some(parent_id),
                        // Note we set the exp to None so we are not removing based on exp
                        state: SessionState::NeverExpires,
                        issued_at,
                        rs_uuid,
                    },
                )
            ),
            Modify::Present(
                Attribute::UserAuthTokenSession,
                Value::Session(
                    parent_id,
                    Session {
                        label: "label".to_string(),
                        // Note we set the exp to None so we are not removing based on removal of the parent.
                        state: SessionState::NeverExpires,
                        // Need the other inner bits?
                        // for the gracewindow.
                        issued_at,
                        // Who actually created this?
                        issued_by,
                        cred_id,
                        // What is the access scope of this session? This is
                        // for auditing purposes.
                        scope,
                        type_: AuthType::Passkey,
                        ext_metadata: Default::default(),
                    },
                )
            ),
        ]);

        server_txn
            .internal_modify(
                &filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(tuuid))),
                &modlist,
            )
            .expect("Failed to modify user");

        // Still there

        let entry = server_txn.internal_search_uuid(tuuid).expect("failed");
        assert!(entry.attribute_equality(Attribute::UserAuthTokenSession, &pv_parent_id));
        assert!(entry.attribute_equality(Attribute::OAuth2Session, &pv_session_id));

        // Delete the oauth2 resource server.
        assert!(server_txn.internal_delete_uuid(rs_uuid).is_ok());

        // Oauth2 Session gone.
        let entry = server_txn.internal_search_uuid(tuuid).expect("failed");

        // Note the uat is present still.
        let session = entry
            .get_ava_as_session_map(Attribute::UserAuthTokenSession)
            .and_then(|sessions| sessions.get(&parent_id))
            .expect("No session map found");
        assert!(matches!(session.state, SessionState::NeverExpires));

        // The oauth2 session is revoked.
        let session = entry
            .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
            .and_then(|sessions| sessions.get(&session_id))
            .expect("No session map found");
        assert!(matches!(session.state, SessionState::RevokedAt(_)));

        assert!(server_txn.commit().is_ok());
    }

    #[qs_test]
    async fn test_ignore_references_for_regen(server: &QueryServer) {
        // Test that we ignore certain reference types that are specifically
        // regenerated in the code paths that *follow* refint. We have to have
        // refint before memberof just due to the nature of how it works. But
        // we still want to ignore invalid memberOf values and certain invalid
        // member sets from dyngroups to allow them to self-heal at run time.
        let curtime = duration_from_epoch_now();
        let mut server_txn = server.write(curtime).await.unwrap();

        let tgroup_uuid = Uuid::new_v4();
        let dyn_uuid = Uuid::new_v4();
        let inv_mo_uuid = Uuid::new_v4();
        let inv_mb_uuid = Uuid::new_v4();

        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Uuid, Value::Uuid(dyn_uuid)),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
            (Attribute::DynMember, Value::ReferN(inv_mb_uuid)),
            (
                Attribute::DynGroupFilter,
                Value::JsonFilt(ProtoFilter::Eq(
                    Attribute::Name.to_string(),
                    "testgroup".to_string()
                ))
            )
        );

        let e_group: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::MemberOf.to_value()),
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(tgroup_uuid)),
            (Attribute::MemberOf, Value::ReferN(inv_mo_uuid))
        );

        let ce = CreateEvent::new_internal(vec![e_dyn, e_group]);
        assert!(server_txn.create(&ce).is_ok());

        let dyna = server_txn
            .internal_search_uuid(dyn_uuid)
            .expect("Failed to access dyn group");

        let dyn_member = dyna
            .get_ava_refer(Attribute::DynMember)
            .expect("Failed to get dyn member attribute");
        assert_eq!(dyn_member.len(), 1);
        assert!(dyn_member.contains(&tgroup_uuid));

        let group = server_txn
            .internal_search_uuid(tgroup_uuid)
            .expect("Failed to access mo group");

        let grp_member = group
            .get_ava_refer(Attribute::MemberOf)
            .expect("Failed to get memberof attribute");
        assert_eq!(grp_member.len(), 1);
        assert!(grp_member.contains(&dyn_uuid));

        assert!(server_txn.commit().is_ok());
    }

    #[qs_test]
    async fn test_entry_managed_by_references(server: &QueryServer) {
        let curtime = duration_from_epoch_now();
        let mut server_txn = server.write(curtime).await.unwrap();

        let manages_uuid = Uuid::new_v4();
        let e_manages: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("entry_manages")),
            (Attribute::Uuid, Value::Uuid(manages_uuid))
        );

        let group_uuid = Uuid::new_v4();
        let e_group: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("entry_managed_by")),
            (Attribute::Uuid, Value::Uuid(group_uuid)),
            (Attribute::EntryManagedBy, Value::Refer(manages_uuid))
        );

        let ce = CreateEvent::new_internal(vec![e_manages, e_group]);
        assert!(server_txn.create(&ce).is_ok());

        let group = server_txn
            .internal_search_uuid(group_uuid)
            .expect("Failed to access group");

        let entry_managed_by = group
            .get_ava_single_refer(Attribute::EntryManagedBy)
            .expect("No entry managed by");

        assert_eq!(entry_managed_by, manages_uuid);

        // It's valid to delete this, since entryManagedBy is may not must.
        assert!(server_txn.internal_delete_uuid(manages_uuid).is_ok());

        let group = server_txn
            .internal_search_uuid(group_uuid)
            .expect("Failed to access group");

        assert!(group
            .get_ava_single_refer(Attribute::EntryManagedBy)
            .is_none());

        assert!(server_txn.commit().is_ok());
    }

    #[test]
    fn test_delete_remove_reference_oauth2_claim_map() {
        let ea: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServer.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::OAuth2ResourceServerPublic.to_value()
            ),
            (Attribute::Name, Value::new_iname("test_resource_server")),
            (
                Attribute::DisplayName,
                Value::new_utf8s("test_resource_server")
            ),
            (
                Attribute::OAuth2RsOriginLanding,
                Value::new_url_s("https://demo.example.com").unwrap()
            ),
            (
                Attribute::OAuth2RsClaimMap,
                Value::OauthClaimMap(
                    "custom_a".to_string(),
                    OauthClaimMapJoin::CommaSeparatedValue,
                )
            ),
            (
                Attribute::OAuth2RsClaimMap,
                Value::OauthClaimValue(
                    "custom_a".to_string(),
                    TEST_TESTGROUP_B_UUID,
                    btreeset!["value_a".to_string()],
                )
            )
        );

        let eb: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(TEST_TESTGROUP_B_UUID)),
            (Attribute::Description, Value::new_utf8s("testgroup"))
        );

        let preload = vec![ea, eb];

        run_delete_test!(
            Ok(()),
            preload,
            filter!(f_eq(Attribute::Name, PartialValue::new_iname("testgroup"))),
            None,
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_resource_server")
                    )))
                    .expect("Internal search failure");
                let ue = cands.first().expect("No entry");

                assert!(ue
                    .get_ava_set(Attribute::OAuth2RsClaimMap)
                    .and_then(|vs| vs.as_oauthclaim_map())
                    .is_none())
            }
        );
    }

    // =======================================================================
    // This section tests behaviour of reference *entries* rather than just
    // referential ID's. The reason this is different is because reference
    // entries similar to SQL are cascade deleted. That means we need to
    // handle this case cleanly when we delete entries that their
    // referencing entries are also deleted. Similar we need to ensure they
    // are also revived correctly.
    //
    // What is tricky here is the case when you delete a reference entry
    // intentionally, rather than just the parent entry. In this case you
    // don't want the manually deleted reference entry to be revived.
    //
    // Similar we also need to test when we delete an entry, that if we revive
    // something that references it, that the operation is rejected as the
    // reference would then be invalid.

    #[qs_test]
    async fn test_reference_entry_basic(server: &QueryServer) {
        // Create
        let curtime = duration_from_epoch_now();
        let mut server_txn = server.write(curtime).await.unwrap();

        let user_uuid = TEST_TESTGROUP_A_UUID;
        let ref_uuid = TEST_TESTGROUP_B_UUID;

        let cert_data = Box::new(
            Certificate::from_pem(TEST_X509_CERT_DATA)
                .expect("Unable to parse test X509 cert data"),
        );

        let user_entry = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(user_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        );

        let ref_entry = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::ClientCertificate.to_value()),
            (Attribute::Uuid, Value::Uuid(ref_uuid)),
            (Attribute::Refers, Value::Refer(user_uuid)),
            (
                Attribute::Certificate,
                Value::Certificate(cert_data.clone())
            )
        );

        assert!(server_txn
            .internal_create(vec![user_entry, ref_entry])
            .is_ok());

        // Delete
        assert!(server_txn.internal_delete_uuid(user_uuid).is_ok());

        // Assert the referenced cert is gone.
        assert!(!server_txn
            .internal_exists_uuid(ref_uuid)
            .expect("Unable to check if entry exists"));

        assert!(server_txn.commit().is_ok());
        // =========== new txn
        let mut server_txn = server.write(curtime).await.unwrap();

        // You can't revive just the cert.
        let result = server_txn.internal_revive_uuid(ref_uuid).unwrap_err();
        debug!(?result);

        assert!(matches!(
            result,
            OperationError::Plugin(PluginError::ReferentialIntegrity(_))
        ));

        // Roll back
        drop(server_txn);

        // Revive
        // Assert both the user and the ref are back
        let mut server_txn = server.write(curtime).await.unwrap();

        assert!(server_txn.internal_revive_uuid(user_uuid).is_ok());

        assert!(server_txn
            .internal_exists_uuid(user_uuid)
            .expect("Unable to check if entry exists"));

        assert!(server_txn
            .internal_exists_uuid(ref_uuid)
            .expect("Unable to check if entry exists"));

        assert!(server_txn.commit().is_ok());

        // ===========================================
        // Now test when you delete the cert separately to the user,
        // that when you revive the user the cert stays deleted.

        let mut server_txn = server.write(curtime).await.unwrap();

        assert!(server_txn.internal_delete_uuid(ref_uuid).is_ok());

        assert!(server_txn
            .internal_exists_uuid(user_uuid)
            .expect("Unable to check if entry exists"));

        assert!(!server_txn
            .internal_exists_uuid(ref_uuid)
            .expect("Unable to check if entry exists"));

        assert!(server_txn.internal_delete_uuid(user_uuid).is_ok());

        assert!(server_txn.commit().is_ok());
        // =========== new txn
        let mut server_txn = server.write(curtime).await.unwrap();

        // You can't revive just the cert.
        assert!(server_txn.internal_revive_uuid(ref_uuid).is_err());

        // Roll back
        drop(server_txn);
        // =========== new txn
        let mut server_txn = server.write(curtime).await.unwrap();
        assert!(server_txn.internal_revive_uuid(user_uuid).is_ok());

        assert!(server_txn
            .internal_exists_uuid(user_uuid)
            .expect("Unable to check if entry exists"));

        // But the cert was NOT revived at the same time!!!
        assert!(!server_txn
            .internal_exists_uuid(ref_uuid)
            .expect("Unable to check if entry exists"));

        assert!(server_txn.commit().is_ok());
    }

    // Add in a test to assert a refers can't refers to another refers. No bad ouroboros
    #[qs_test]
    async fn test_reference_ouroboros_denied(server: &QueryServer) {
        // Create
        let curtime = duration_from_epoch_now();
        let mut server_txn = server.write(curtime).await.unwrap();

        let user_uuid = Uuid::new_v4();
        let ref_uuid = Uuid::new_v4();
        let ref_ouroboros_uuid = Uuid::new_v4();
        let cert_data = Box::new(
            Certificate::from_pem(TEST_X509_CERT_DATA)
                .expect("Unable to parse test X509 cert data"),
        );

        let user_entry = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname("testperson1")),
            (Attribute::Uuid, Value::Uuid(user_uuid)),
            (Attribute::Description, Value::new_utf8s("testperson1")),
            (Attribute::DisplayName, Value::new_utf8s("testperson1"))
        );

        let ref_entry = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::ClientCertificate.to_value()),
            (Attribute::Uuid, Value::Uuid(ref_uuid)),
            (Attribute::Refers, Value::Refer(user_uuid)),
            (
                Attribute::Certificate,
                Value::Certificate(cert_data.clone())
            )
        );

        assert!(server_txn
            .internal_create(vec![user_entry, ref_entry])
            .is_ok());

        assert!(server_txn.commit().is_ok());

        // =========== new txn
        let mut server_txn = server.write(curtime).await.unwrap();

        // May not create a reference to a reference.
        // This is a naughty entry.
        let ref_entry = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::ClientCertificate.to_value()),
            (Attribute::Uuid, Value::Uuid(ref_ouroboros_uuid)),
            (Attribute::Refers, Value::Refer(ref_uuid)),
            (
                Attribute::Certificate,
                Value::Certificate(cert_data.clone())
            )
        );

        assert!(server_txn.internal_create(vec![ref_entry]).is_err());

        // Roll back
        drop(server_txn);

        // =========== new txn
        let mut server_txn = server.write(curtime).await.unwrap();

        // May not create a reference to a reference.
        // This is a naughty entry.
        let ref_entry = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::ClientCertificate.to_value()),
            (Attribute::Uuid, Value::Uuid(ref_ouroboros_uuid)),
            // Start by referencing the person.
            (Attribute::Refers, Value::Refer(user_uuid)),
            (
                Attribute::Certificate,
                Value::Certificate(cert_data.clone())
            )
        );

        assert!(server_txn.internal_create(vec![ref_entry]).is_ok());

        // Now, modify to make it point at the other reference.
        let modlist = modlist!([
            Modify::Purged(Attribute::Refers),
            Modify::Present(Attribute::Refers, Value::Refer(ref_uuid)),
        ]);

        assert!(server_txn
            .internal_modify_uuid(ref_ouroboros_uuid, &modlist)
            .is_err());

        // Roll back
        drop(server_txn);
    }

    // Test with replication that on a conflict that the refers is deleted too?

    // Ensure that the refers are all removed when conflict occurs.

    #[qs_test]
    async fn test_verify_skips_derived_references(server: &QueryServer) {
        let curtime = duration_from_epoch_now();
        let mut server_txn = server.write(curtime).await.unwrap();

        let dyn_uuid = Uuid::new_v4();
        let dangling_mb_uuid = Uuid::new_v4();
        let dangling_mo_uuid = Uuid::new_v4();
        let tgroup_uuid = Uuid::new_v4();

        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Uuid, Value::Uuid(dyn_uuid)),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
            (Attribute::DynMember, Value::ReferN(dangling_mb_uuid)),
            (
                Attribute::DynGroupFilter,
                Value::JsonFilt(ProtoFilter::Eq(
                    Attribute::Name.to_string(),
                    "testgroup".to_string()
                ))
            )
        );

        let e_group: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::MemberOf.to_value()),
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(tgroup_uuid)),
            (Attribute::MemberOf, Value::ReferN(dangling_mo_uuid))
        );

        let ce = CreateEvent::new_internal(vec![e_dyn, e_group]);
        assert!(server_txn.create(&ce).is_ok());
        assert!(server_txn.commit().is_ok());

        let mut server_txn = server.read().await.unwrap();

        let verify_results = server_txn.verify();
        let refint_errors: Vec<_> = verify_results
            .iter()
            .filter(|r| matches!(r, Err(ConsistencyError::RefintNotUpheld { .. })))
            .collect();

        assert!(
            refint_errors.is_empty(),
            "verify should not report derived references as errors, got: {:?}",
            refint_errors
        );
    }

    #[qs_test]
    async fn test_verify_reports_authoritative_missing_references(server: &QueryServer) {
        let curtime = duration_from_epoch_now();
        let mut server_txn = server.write(curtime).await.unwrap();

        let g_uuid = Uuid::new_v4();
        let dangling_uuid = Uuid::new_v4();

        // Create group without dangling reference first (refint would reject it)
        let e_group: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup_auth")),
            (Attribute::Uuid, Value::Uuid(g_uuid))
        );

        let ce = CreateEvent::new_internal(vec![e_group]);
        assert!(server_txn.create(&ce).is_ok());
        assert!(server_txn.commit().is_ok());

        // Now inject the dangling reference through the backend, bypassing refint
        let curtime = duration_from_epoch_now();
        let mut server_txn = server.write(curtime).await.unwrap();

        let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(g_uuid)));
        let mut work_set = server_txn.internal_search_writeable(&filt).unwrap();

        for (_, entry) in work_set.iter_mut() {
            entry.add_ava(Attribute::Member, Value::ReferN(dangling_uuid));
        }

        assert!(server_txn.internal_apply_writable(work_set).is_ok());
        assert!(server_txn.commit().is_ok());

        // Verify should report the dangling reference
        let mut server_txn = server.read().await.unwrap();

        let verify_results = server_txn.verify();
        let refint_errors: Vec<_> = verify_results
            .iter()
            .filter_map(|r| match r {
                Err(ConsistencyError::RefintNotUpheld {
                    entry_uuid,
                    attribute,
                    missing_target,
                    ..
                }) => Some((entry_uuid, attribute, missing_target)),
                _ => None,
            })
            .collect();

        assert!(
            !refint_errors.is_empty(),
            "verify should report authoritative missing references"
        );

        let (_, attr, target) = refint_errors[0];
        assert_eq!(attr.as_deref(), Some("member"));
        assert_eq!(*target, Some(dangling_uuid));

        drop(server_txn);

        let curtime = duration_from_epoch_now();
        let mut server_txn = server.write(curtime).await.unwrap();

        let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(g_uuid)));
        let mut work_set = server_txn.internal_search_writeable(&filt).unwrap();

        for (_, entry) in work_set.iter_mut() {
            entry.remove_ava(Attribute::Member, &PartialValue::Refer(dangling_uuid));
        }

        assert!(server_txn.internal_apply_writable(work_set).is_ok());
        assert!(server_txn.commit().is_ok());
    }

    /// The single classification of derived reference attributes that the write path,
    /// the replication refresh path and `verify` all share. If this changes, every one of
    /// those paths changes with it.
    #[test]
    fn test_derived_reference_classification() {
        let dyn_group = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Uuid, Value::Uuid(Uuid::new_v4())),
            (Attribute::Name, Value::new_iname("classify_dyngroup"))
        )
        .into_sealed_committed();

        let group = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::MemberOf.to_value()),
            (Attribute::Uuid, Value::Uuid(Uuid::new_v4())),
            (Attribute::Name, Value::new_iname("classify_group"))
        )
        .into_sealed_committed();

        // MemberOf is regenerated by the memberof plugin on every entry.
        assert!(is_always_derived_reference(&Attribute::MemberOf));
        assert!(is_derived_reference_for_entry(
            &Attribute::MemberOf,
            &dyn_group
        ));
        assert!(is_derived_reference_for_entry(&Attribute::MemberOf, &group));

        // DynMember is regenerated only on dynamic groups. On any other entry it is an
        // authoritative reference.
        assert!(!is_always_derived_reference(&Attribute::DynMember));
        assert!(is_derived_reference_for_entry(
            &Attribute::DynMember,
            &dyn_group
        ));
        assert!(!is_derived_reference_for_entry(
            &Attribute::DynMember,
            &group
        ));

        // Authoritative references are never derived, on any entry.
        for attr in [
            Attribute::Member,
            Attribute::EntryManagedBy,
            Attribute::Refers,
        ] {
            assert!(!is_always_derived_reference(&attr));
            assert!(!is_derived_reference_for_entry(&attr, &dyn_group));
            assert!(!is_derived_reference_for_entry(&attr, &group));
        }
    }

    /// Dangling derived references that are stored in the database (not healed by the
    /// write path) must not be reported by `verify`, while the write path keeps rejecting
    /// dangling authoritative references on the same entries.
    #[qs_test]
    async fn test_verify_tolerates_stored_dangling_derived_references(server: &QueryServer) {
        let curtime = duration_from_epoch_now();
        let mut server_txn = server.write(curtime).await.unwrap();

        let dyn_uuid = Uuid::new_v4();
        let group_uuid = Uuid::new_v4();
        let dangling_dyn_member = Uuid::new_v4();
        let dangling_member_of = Uuid::new_v4();
        let dangling_member = Uuid::new_v4();

        // Create the entries cleanly. The write path would heal any dangling derived
        // value here, so the dangling values are injected afterwards.
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Uuid, Value::Uuid(dyn_uuid)),
            (Attribute::Name, Value::new_iname("stored_dyngroup")),
            (
                Attribute::DynGroupFilter,
                Value::JsonFilt(ProtoFilter::Eq(
                    Attribute::Name.to_string(),
                    "stored_group".to_string()
                ))
            )
        );

        let e_group: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::MemberOf.to_value()),
            (Attribute::Uuid, Value::Uuid(group_uuid)),
            (Attribute::Name, Value::new_iname("stored_group"))
        );

        let ce = CreateEvent::new_internal(vec![e_dyn, e_group]);
        assert!(server_txn.create(&ce).is_ok());
        assert!(server_txn.commit().is_ok());

        // Inject the dangling derived references through the backend, bypassing the
        // plugins, exactly as a database that drifted would store them.
        let curtime = duration_from_epoch_now();
        let mut server_txn = server.write(curtime).await.unwrap();

        let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(dyn_uuid)));
        let mut work_set = server_txn.internal_search_writeable(&filt).unwrap();
        for (_, entry) in work_set.iter_mut() {
            entry.add_ava(Attribute::DynMember, Value::ReferN(dangling_dyn_member));
        }
        assert!(server_txn.internal_apply_writable(work_set).is_ok());

        let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(group_uuid)));
        let mut work_set = server_txn.internal_search_writeable(&filt).unwrap();
        for (_, entry) in work_set.iter_mut() {
            entry.add_ava(Attribute::MemberOf, Value::ReferN(dangling_member_of));
        }
        assert!(server_txn.internal_apply_writable(work_set).is_ok());
        assert!(server_txn.commit().is_ok());

        // Both dangling values are really stored.
        let mut server_txn = server.read().await.unwrap();
        let dyn_group = server_txn.internal_search_uuid(dyn_uuid).unwrap();
        assert!(dyn_group
            .get_ava_refer(Attribute::DynMember)
            .is_some_and(|set| set.contains(&dangling_dyn_member)));
        let group = server_txn.internal_search_uuid(group_uuid).unwrap();
        assert!(group
            .get_ava_refer(Attribute::MemberOf)
            .is_some_and(|set| set.contains(&dangling_member_of)));

        // Neither is a referential integrity error: both are regenerated.
        let refint_errors: Vec<_> = server_txn
            .verify()
            .into_iter()
            .filter(|r| matches!(r, Err(ConsistencyError::RefintNotUpheld { .. })))
            .collect();
        assert!(
            refint_errors.is_empty(),
            "verify must not report dangling derived references, got: {:?}",
            refint_errors
        );
        drop(server_txn);

        // The write path agrees: an authoritative dangling reference on the very same
        // entry is still rejected by referential integrity.
        let curtime = duration_from_epoch_now();
        let mut server_txn = server.write(curtime).await.unwrap();
        let modlist = ModifyList::new_append(Attribute::Member, Value::ReferN(dangling_member));
        let result = server_txn.internal_modify_uuid(group_uuid, &modlist);
        assert!(
            matches!(
                result,
                Err(OperationError::Plugin(PluginError::ReferentialIntegrity(_)))
            ),
            "write path must reject a dangling authoritative reference, got: {:?}",
            result
        );
        drop(server_txn);

        // Clean up the injected values so the database is consistent again.
        let curtime = duration_from_epoch_now();
        let mut server_txn = server.write(curtime).await.unwrap();

        let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(dyn_uuid)));
        let mut work_set = server_txn.internal_search_writeable(&filt).unwrap();
        for (_, entry) in work_set.iter_mut() {
            entry.remove_ava(
                Attribute::DynMember,
                &PartialValue::Refer(dangling_dyn_member),
            );
        }
        assert!(server_txn.internal_apply_writable(work_set).is_ok());

        let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(group_uuid)));
        let mut work_set = server_txn.internal_search_writeable(&filt).unwrap();
        for (_, entry) in work_set.iter_mut() {
            entry.remove_ava(
                Attribute::MemberOf,
                &PartialValue::Refer(dangling_member_of),
            );
        }
        assert!(server_txn.internal_apply_writable(work_set).is_ok());
        assert!(server_txn.commit().is_ok());
    }

    /// Kubidm: the uuid reuse guard runs on every create, so its search must be bound by
    /// indexes. `oauth2_account_provider` is a required reference without an index: on its
    /// own, a term on it makes the whole search a scan of all entries.
    #[qs_test]
    async fn test_refint_reuse_guard_filter_is_indexed(server: &QueryServer) {
        use crate::be::{BackendTransaction, IdList};

        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let targets = BTreeSet::from([Uuid::new_v4(), Uuid::new_v4()]);

        let pairs = ReferentialIntegrity::required_reference_pairs(server_txn.get_schema());
        assert!(pairs.iter().any(|(class, attr)| class.as_str()
            == EntryClass::OAuth2Account.as_ref()
            && *attr == Attribute::OAuth2AccountProvider));

        let holders_filt = ReferentialIntegrity::required_reference_holders_filter(
            server_txn.get_schema(),
            &targets,
        )
        .expect("there are required references");

        let mut plan_of = |filt: Filter<FilterInvalid>| {
            let filt = filt
                .validate(server_txn.get_schema())
                .expect("invalid filter");
            let filt = {
                let idxmeta = server_txn.get_be_txn().get_idxmeta_ref();
                filt.resolve(&Identity::from_internal(), Some(idxmeta), None)
                    .expect("unable to resolve the filter")
            };
            server_txn
                .get_be_txn()
                .filter2idl(filt.to_inner(), 0)
                .expect("unable to plan the filter")
        };

        // Control: an unbound term on the unindexed attribute is a full scan.
        let (idl, plan) = plan_of(filter_all!(f_or(
            pairs
                .iter()
                .flat_map(|(_, attr)| {
                    targets
                        .iter()
                        .map(move |u| f_eq(attr.clone(), PartialValue::Refer(*u)))
                })
                .collect()
        )));
        assert!(matches!(idl, IdList::AllIds), "{plan}");

        let (idl, plan) = plan_of(holders_filt);
        assert!(!matches!(idl, IdList::AllIds), "{plan}");
    }
}
