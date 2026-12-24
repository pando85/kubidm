use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use kubidm_proto::internal::Filter as ProtoFilter;

use crate::{
    filter::{FilterInvalid, FilterValidResolved},
    plugins::memberof::apply_memberof,
    prelude::*,
    server::ServerPhase,
};

#[derive(Clone, Default)]
pub struct DynGroupCache {
    insts: BTreeMap<Uuid, Filter<FilterInvalid>>,
}

/// Kubidm: a cached rule that refers to membership.
struct MembershipRule {
    group: Uuid,
    filter: Filter<FilterInvalid>,
    resolved: Filter<FilterValidResolved>,
}

/// Kubidm: whether `rule` refers to `memberof` or `directmemberof`. The members of its group
/// can then change when a membership starts or ends by time.
pub(crate) fn rule_refers_to_membership(rule: &ProtoFilter) -> bool {
    match rule {
        ProtoFilter::Eq(attr, _) | ProtoFilter::Cnt(attr, _) | ProtoFilter::Pres(attr) => {
            matches!(
                Attribute::from(attr.as_str()),
                Attribute::MemberOf | Attribute::DirectMemberOf
            )
        }
        ProtoFilter::Or(rules) | ProtoFilter::And(rules) => {
            rules.iter().any(rule_refers_to_membership)
        }
        ProtoFilter::AndNot(rule) => rule_refers_to_membership(rule),
        ProtoFilter::SelfUuid => false,
    }
}

pub struct DynGroup;

impl DynGroup {
    /// Kubidm: check a rule against the current schema and make it ready to be matched.
    fn resolve_rule(
        qs: &mut QueryServerWriteTransaction,
        ident_internal: &Identity,
        rule: &Filter<FilterInvalid>,
    ) -> Result<Filter<FilterValidResolved>, OperationError> {
        rule.validate(qs.get_schema())
            .map_err(OperationError::SchemaViolation)
            .and_then(|f| f.resolve(ident_internal, None, qs.get_resolve_filter_cache()))
    }

    /// Kubidm: load the rule of a dynamic group. Fails if the rule can't be evaluated, for
    /// example because it refers to an attribute that is no longer in the schema.
    fn load_rule(
        qs: &mut QueryServerWriteTransaction,
        ident_internal: &Identity,
        group: &EntrySealedCommitted,
    ) -> Result<Filter<FilterInvalid>, OperationError> {
        let scope_f: ProtoFilter = group
            .get_ava_single_protofilter(Attribute::DynGroupFilter)
            .cloned()
            .ok_or_else(|| {
                error!("Missing {}", Attribute::DynGroupFilter);
                OperationError::InvalidEntryState
            })?;

        let scope_i = Filter::from_rw(ident_internal, &scope_f, qs)?;
        Self::resolve_rule(qs, ident_internal, &scope_i)?;
        Ok(scope_i)
    }

    /// Determine if any dynamic groups changed as part of this operation.
    #[allow(clippy::too_many_arguments)]
    fn apply_dyngroup_change(
        qs: &mut QueryServerWriteTransaction,
        // The uuids that are affected by the dyngroup change. This is both addition
        // and removal of the uuids as members.
        affected_uuids: &mut BTreeSet<Uuid>,
        // Kubidm: the dyn groups whose rule this operation wrote. A rule that can't be
        // evaluated is refused for these. For any other group, a stored rule can't fail an
        // operation that did not write it: the group is logged, left out of the cache, and
        // keeps the members it has.
        written: &BTreeSet<Uuid>,
        // The identity in use.
        ident_internal: &Identity,
        // The dyn group cache
        dyn_groups: &mut DynGroupCache,
        // The list of dyn groups that were in the change set
        n_dyn_groups: &[&Entry<EntrySealed, EntryCommitted>],
    ) -> Result<(), OperationError> {
        /*
         * This triggers even if we are modifying the dyngroups account policy attributes, which
         * is allowed now. So we relax this, because systemprotection still blocks the creation
         * of dyngroups.
        if !ident.is_internal() {
            // It should be impossible to trigger this right now due to protected plugin.
            error!("It is currently an error to create a dynamic group");
            return Err(OperationError::SystemProtectedObject);
        }
        */

        if qs.get_phase() < ServerPhase::SchemaReady {
            debug!("Server is not ready to load dyngroups");
            return Ok(());
        }

        // Search all dyn groups that were involved in the operation.
        let filt = filter!(FC::Or(
            n_dyn_groups
                .iter()
                .map(|e| f_eq(Attribute::Uuid, PartialValue::Uuid(e.get_uuid())))
                .collect()
        ));
        // Load the dyn groups as a writeable set.
        let mut work_set = qs.internal_search_writeable(&filt)?;

        // Go through them all and update the groups.
        for (ref pre, ref mut nd_group) in work_set.iter_mut() {
            trace!(dyngroup_id = %nd_group.get_display_id());
            let uuid = pre.get_uuid();

            // Load the dyngroups filter
            let scope_i = match Self::load_rule(qs, ident_internal, pre) {
                Ok(scope_i) => scope_i,
                Err(err) if written.contains(&uuid) => {
                    error!(?err, "{} validation failed", Attribute::DynGroupFilter);
                    return Err(err);
                }
                Err(err) => {
                    error!(
                        ?err,
                        dyngroup_id = %pre.get_display_id(),
                        "The rule of a dynamic group can't be evaluated. Its members are left as they are until the rule is corrected."
                    );
                    dyn_groups.insts.remove(&uuid);
                    continue;
                }
            };

            trace!(dyngroup_filter = ?scope_i);

            // Add our uuid as affected.
            affected_uuids.insert(uuid);

            // Apply the filter and get all the uuids that are members of this dyngroup.
            let entries = qs.internal_search(scope_i.clone()).map_err(|e| {
                error!("internal search failure -> {:?}", e);
                e
            })?;

            trace!(entries_len = %entries.len());

            // Kubidm: a group is never a member of itself through its own rule.
            let members = ValueSetReferN::from_iter(
                entries
                    .iter()
                    .map(|e| e.get_uuid())
                    .filter(|member| *member != uuid),
            );
            trace!(?members);

            if let Some(uuid_iter) = members.as_ref().and_then(|a| a.as_ref_uuid_iter()) {
                affected_uuids.extend(uuid_iter);
            }

            // Mark the former members as being affected also.
            if let Some(uuid_iter) = pre.get_ava_as_refuuid(Attribute::DynMember) {
                affected_uuids.extend(uuid_iter);
            }

            if let Some(members) = members {
                // Only set something if there is actually something to do!
                nd_group.set_ava_set(&Attribute::DynMember, members);
                // push the entries to pre/cand
            } else {
                nd_group.purge_ava(Attribute::DynMember);
            }

            // Insert it to the dyngroup cache with the parsed filter for
            // fast matching in other paths.
            //
            // Kubidm: the group may be missing from the cache here even though it is not new,
            // when its previous rule could not be evaluated.
            dyn_groups.insts.insert(uuid, scope_i);
        }

        if !work_set.is_empty() {
            qs.internal_apply_writable(work_set).map_err(|e| {
                error!("Failed to commit dyngroup set {:?}", e);
                e
            })?;
        }

        Ok(())
    }

    #[instrument(level = "debug", name = "dyngroup::reload", skip_all)]
    pub fn reload(qs: &mut QueryServerWriteTransaction) -> Result<(), OperationError> {
        let ident_internal = Identity::from_internal();
        // Internal search all our definitions.
        let filt = filter!(f_eq(Attribute::Class, EntryClass::DynGroup.into()));
        let entries = qs.internal_search(filt).map_err(|e| {
            error!("internal search failure -> {:?}", e);
            e
        })?;

        let mut reload_groups = BTreeMap::default();

        // Kubidm: a local change of the schema may not break a rule that works. In any other
        // case (start up, migrations, replication) a stored rule that can't be evaluated is
        // logged and skipped, because it must not stop the server.
        let refuse_broken = qs.get_phase() >= ServerPhase::Running && !qs.is_replication_apply();

        for nd_group in entries.into_iter() {
            let uuid = nd_group.get_uuid();

            let worked = qs.get_dyngroup_cache().insts.contains_key(&uuid);

            let scope_i = match Self::load_rule(qs, &ident_internal, &nd_group) {
                Ok(scope_i) => scope_i,
                Err(err) if refuse_broken && worked => {
                    error!(
                        ?err,
                        dyngroup_id = %nd_group.get_display_id(),
                        "The schema change breaks the rule of a dynamic group"
                    );
                    return Err(err);
                }
                Err(err) => {
                    error!(
                        ?err,
                        dyngroup_id = %nd_group.get_display_id(),
                        "The rule of a dynamic group can't be evaluated. Its members are left as they are until the rule is corrected."
                    );
                    continue;
                }
            };

            if reload_groups.insert(uuid, scope_i).is_some() {
                error!("dyngroup cache uuid conflict {}", uuid);
                return Err(OperationError::InvalidState);
            }
        }

        let dyn_groups = qs.get_dyngroup_cache();
        std::mem::swap(&mut reload_groups, &mut dyn_groups.insts);

        // Kubidm: start up reloads the schema in this phase, once.
        if qs.get_phase() == ServerPhase::SchemaReady && !qs.is_replication_apply() {
            Self::correct_membership_rules(qs)?;
        }

        Ok(())
    }

    /// Kubidm: the cached rules that refer to membership.
    fn membership_rules(qs: &mut QueryServerWriteTransaction) -> Vec<MembershipRule> {
        if qs.get_phase() < ServerPhase::SchemaReady {
            return Vec::with_capacity(0);
        }
        let ident_internal = Identity::from_internal();
        let rules: Vec<_> = qs
            .get_dyngroup_cache()
            .insts
            .iter()
            .filter(|(_, filter)| filter.refers_to_membership())
            .map(|(group, filter)| (*group, filter.clone()))
            .collect();

        let mut membership_rules = Vec::with_capacity(rules.len());
        for (group, filter) in rules {
            match Self::resolve_rule(qs, &ident_internal, &filter) {
                Ok(resolved) => membership_rules.push(MembershipRule {
                    group,
                    filter,
                    resolved,
                }),
                Err(err) => {
                    warn!(?err, dg_uuid = %group, "skipping a dynamic group rule that can't be evaluated");
                }
            }
        }
        membership_rules
    }

    /// Kubidm: the live entries among `uuids`.
    fn live_entries(
        qs: &mut QueryServerWriteTransaction,
        uuids: &BTreeSet<Uuid>,
    ) -> Result<Vec<Arc<EntrySealedCommitted>>, OperationError> {
        if uuids.is_empty() {
            return Ok(Vec::with_capacity(0));
        }
        qs.internal_search(filter!(f_or(
            uuids
                .iter()
                .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(*uuid)))
                .collect()
        )))
    }

    /// Kubidm: the members of the dynamic group `group`.
    fn dynmembers(
        qs: &mut QueryServerWriteTransaction,
        group: Uuid,
    ) -> Result<BTreeSet<Uuid>, OperationError> {
        Ok(Self::live_entries(qs, &BTreeSet::from([group]))?
            .first()
            .and_then(|entry| entry.get_ava_refer(Attribute::DynMember))
            .cloned()
            .unwrap_or_default())
    }

    /// Kubidm: make those of `entries` that match `rule` members of its group, and take the
    /// others out of it. This compares with the members the group has, not with an earlier
    /// version of the entries, and leaves its other members alone. Returns who joined or left.
    fn assert_rule(
        qs: &mut QueryServerWriteTransaction,
        rule: &MembershipRule,
        entries: &[Arc<EntrySealedCommitted>],
        may_join: bool,
    ) -> Result<BTreeSet<Uuid>, OperationError> {
        let members = Self::dynmembers(qs, rule.group)?;
        let mut join = BTreeSet::new();
        let mut leave = BTreeSet::new();
        for entry in entries {
            let uuid = entry.get_uuid();
            // A group is never a member of itself through its own rule.
            let matches = uuid != rule.group && entry.entry_match_no_index(&rule.resolved);
            if matches && !members.contains(&uuid) {
                join.insert(uuid);
            } else if !matches && members.contains(&uuid) {
                leave.insert(uuid);
            }
        }

        if !may_join && !join.is_empty() {
            error!(
                dg_uuid = %rule.group,
                "The rule of a dynamic group depends on its own membership, so its members can't be decided. Correct the rule."
            );
            join.clear();
        }
        if join.is_empty() && leave.is_empty() {
            return Ok(join);
        }

        let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(rule.group)));
        let mut work_set = qs.internal_search_writeable(&filt)?;
        if work_set.is_empty() {
            // The group was deleted. Its rule leaves the cache at the next reload.
            return Ok(BTreeSet::new());
        }
        for (_, d_group) in work_set.iter_mut() {
            for uuid in &join {
                d_group.add_ava(Attribute::DynMember, Value::ReferN(*uuid));
            }
            for uuid in &leave {
                d_group.remove_ava(Attribute::DynMember, &PartialValue::Refer(*uuid));
            }
        }
        qs.internal_apply_writable(work_set).inspect_err(|err| {
            error!(?err, "Failed to commit dyngroup set");
        })?;

        join.append(&mut leave);
        Ok(join)
    }

    /// Kubidm: follow a change of the memberof of the entries `changed` in the rules that
    /// refer to membership. Returns the entries that joined or left a group, whose memberof
    /// must be recomputed, which can lead to the next `round`.
    ///
    /// Rules that build on each other settle in at most one round per rule. A rule that
    /// depends on the membership it produces is refused when a user writes it, but an older
    /// version accepted it, and it may never settle. So after that many rounds entries can
    /// only leave, which ends.
    #[instrument(level = "debug", name = "dyngroup::post_memberof", skip_all)]
    pub(super) fn post_memberof(
        qs: &mut QueryServerWriteTransaction,
        changed: &BTreeSet<Uuid>,
        round: usize,
    ) -> Result<BTreeSet<Uuid>, OperationError> {
        let mut affected_uuids = BTreeSet::new();
        let rules = Self::membership_rules(qs);
        if rules.is_empty() {
            return Ok(affected_uuids);
        }
        let may_join = round < rules.len();
        let entries = Self::live_entries(qs, changed)?;
        for rule in &rules {
            affected_uuids.extend(Self::assert_rule(qs, rule, &entries, may_join)?);
        }
        Ok(affected_uuids)
    }

    /// Kubidm: older versions did not follow a change of membership in the rules that refer
    /// to it, so their groups can hold entries that no longer match, or miss some that do.
    /// Every start evaluates these rules again. `dynmember` and `memberof` are not
    /// replicated: each server corrects its own.
    #[instrument(level = "debug", name = "dyngroup::correct_membership_rules", skip_all)]
    fn correct_membership_rules(
        qs: &mut QueryServerWriteTransaction,
    ) -> Result<(), OperationError> {
        let mut affected_uuids = BTreeSet::new();
        for rule in Self::membership_rules(qs) {
            let mut candidates = Self::dynmembers(qs, rule.group)?;
            candidates.extend(
                qs.internal_search(rule.filter.clone())?
                    .iter()
                    .map(|entry| entry.get_uuid()),
            );
            let entries = Self::live_entries(qs, &candidates)?;
            let corrected = Self::assert_rule(qs, &rule, &entries, true)?;
            if !corrected.is_empty() {
                warn!(
                    dg_uuid = %rule.group,
                    count = corrected.len(),
                    "Corrected the members of a dynamic group that did not follow its rule"
                );
                affected_uuids.extend(corrected);
            }
        }
        if affected_uuids.is_empty() {
            return Ok(());
        }
        apply_memberof(qs, affected_uuids)
    }

    #[instrument(level = "debug", name = "dyngroup::post_create", skip_all)]
    pub fn post_create(
        qs: &mut QueryServerWriteTransaction,
        cand: &[Entry<EntrySealed, EntryCommitted>],
        _ident: &Identity,
    ) -> Result<BTreeSet<Uuid>, OperationError> {
        let mut affected_uuids = BTreeSet::new();

        if qs.get_phase() < ServerPhase::SchemaReady {
            debug!("Server is not ready to apply dyngroups");
            return Ok(affected_uuids);
        }

        let ident_internal = Identity::from_internal();

        let (n_dyn_groups, entries): (Vec<&Entry<_, _>>, Vec<_>) = cand.iter().partition(|entry| {
            entry.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into())
        });

        // DANGER: Why do we have to do this? During the use of qs for internal search
        // and other operations we need qs to be mut. But when we borrow dyn groups here we
        // cause multiple borrows to occur on struct members that freaks rust out. This *IS*
        // safe however because no element of the search or write process calls the dyngroup
        // cache excepting for this plugin within a single thread, meaning that stripping the
        // lifetime here is safe since we are the sole accessor.
        let dyn_groups: &mut DynGroupCache = unsafe { &mut *(qs.get_dyngroup_cache() as *mut _) };

        // For any other entries, check if they SHOULD trigger
        // a dyn group inclusion. We do this FIRST because the new
        // dyn groups will see the created entries on an internal search
        // so we don't need to reference them.

        let mut candidate_tuples = Vec::with_capacity(cand.len());

        // Apply existing dyn_groups to entries.
        trace!(?dyn_groups.insts);
        for (dg_uuid, dg_filter) in dyn_groups.insts.iter() {
            // Kubidm: rules are checked when they are cached, so this only fails when the
            // schema changed since, in this transaction. The reload that follows reports it.
            let dg_filter_valid = match Self::resolve_rule(qs, &ident_internal, dg_filter) {
                Ok(dg_filter_valid) => dg_filter_valid,
                Err(err) => {
                    warn!(?err, %dg_uuid, "skipping a dynamic group rule that can't be evaluated");
                    continue;
                }
            };

            // Did any of our modified entries match our dyn group filter?
            let matches: Vec<_> = entries
                .iter()
                .filter_map(|e| {
                    if e.entry_match_no_index(&dg_filter_valid) {
                        Some(e.get_uuid())
                    } else {
                        None
                    }
                })
                .collect();

            // If any of them did, we retrieve the dyngroup and setup to write the new
            // members to it.
            if !matches.is_empty() {
                let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(*dg_uuid)));
                let mut work_set = qs.internal_search_writeable(&filt)?;

                if let Some((pre, mut d_group)) = work_set.pop() {
                    matches
                        .iter()
                        .copied()
                        .for_each(|u| d_group.add_ava(Attribute::DynMember, Value::ReferN(u)));

                    // The *dyn group* isn't changing, it's that a member OF the dyn group
                    // is being added. This means the dyngroup isn't part of the set that
                    // needs update to MO, only the affected members do!

                    let pre_dynmember = pre.get_ava_refer(Attribute::DynMember);
                    let post_dynmember = d_group.get_ava_refer(Attribute::DynMember);

                    match (pre_dynmember, post_dynmember) {
                        (Some(pre_m), Some(post_m)) => {
                            // Show only the *changed* uuids.
                            affected_uuids.extend(pre_m.symmetric_difference(post_m));
                        }
                        (Some(members), None) | (None, Some(members)) => {
                            // Doesn't matter what order, just that they are affected
                            affected_uuids.extend(members);
                        }
                        (None, None) => {}
                    };

                    candidate_tuples.push((pre, d_group));
                }
            }
        }

        // Write back the new changes.
        // Write this stripe if populated.
        if !candidate_tuples.is_empty() {
            qs.internal_apply_writable(candidate_tuples).map_err(|e| {
                error!("Failed to commit dyngroup set {:?}", e);
                e
            })?;
        }

        // If we created any dyn groups, populate them now.
        //    if the event is not internal, reject (for now)

        if !n_dyn_groups.is_empty() {
            trace!("considering new dyngroups");
            let written = if qs.is_replication_apply() {
                BTreeSet::new()
            } else {
                n_dyn_groups.iter().map(|e| e.get_uuid()).collect()
            };
            Self::apply_dyngroup_change(
                qs,
                &mut affected_uuids,
                &written,
                &ident_internal,
                dyn_groups,
                n_dyn_groups.as_slice(),
            )?;
        }

        Ok(affected_uuids)
    }

    #[instrument(level = "debug", name = "dyngroup::post_modify", skip_all)]
    pub fn post_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<Entry<EntrySealed, EntryCommitted>>],
        cand: &[Entry<EntrySealed, EntryCommitted>],
        _ident: &Identity,
        force_cand_updates: bool,
    ) -> Result<BTreeSet<Uuid>, OperationError> {
        let mut affected_uuids = BTreeSet::new();

        if qs.get_phase() < ServerPhase::SchemaReady {
            debug!("Server is not ready to apply dyngroups");
            return Ok(affected_uuids);
        }

        let ident_internal = Identity::from_internal();

        // Probably should be filter here instead.
        let (_, pre_entries): (Vec<&Arc<Entry<_, _>>>, Vec<_>) =
            pre_cand.iter().partition(|entry| {
                entry.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into())
            });

        let (n_dyn_groups, post_entries): (Vec<&Entry<_, _>>, Vec<_>) =
            cand.iter().partition(|entry| {
                entry.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into())
            });

        // DANGER: Why do we have to do this? During the use of qs for internal search
        // and other operations we need qs to be mut. But when we borrow dyn groups here we
        // cause multiple borrows to occur on struct members that freaks rust out. This *IS*
        // safe however because no element of the search or write process calls the dyngroup
        // cache excepting for this plugin within a single thread, meaning that stripping the
        // lifetime here is safe since we are the sole accessor.
        let dyn_groups: &mut DynGroupCache = unsafe { &mut *(qs.get_dyngroup_cache() as *mut _) };

        let mut candidate_tuples = Vec::with_capacity(dyn_groups.insts.len() + cand.len());

        // If we modified a dyngroups member or filter, re-trigger it here.
        //    if the event is not internal, reject (for now)
        // We do this *first* so that we don't accidentally include/exclude anything that
        // changed in this op.

        if !n_dyn_groups.is_empty() {
            let written = if qs.is_replication_apply() {
                BTreeSet::new()
            } else {
                pre_cand
                    .iter()
                    .zip(cand.iter())
                    .filter(|(pre, post)| {
                        pre.get_ava_single_protofilter(Attribute::DynGroupFilter)
                            != post.get_ava_single_protofilter(Attribute::DynGroupFilter)
                    })
                    .map(|(_, post)| post.get_uuid())
                    .collect()
            };
            Self::apply_dyngroup_change(
                qs,
                &mut affected_uuids,
                &written,
                &ident_internal,
                dyn_groups,
                n_dyn_groups.as_slice(),
            )?;
        }

        // If we modified anything else, check if a dyngroup is affected by it's change
        // if it was a member.
        trace!(?force_cand_updates, ?dyn_groups.insts);

        for (dg_uuid, dg_filter) in dyn_groups.insts.iter() {
            // Kubidm: rules are checked when they are cached, so this only fails when the
            // schema changed since, in this transaction. The reload that follows reports it.
            let dg_filter_valid = match Self::resolve_rule(qs, &ident_internal, dg_filter) {
                Ok(dg_filter_valid) => dg_filter_valid,
                Err(err) => {
                    warn!(?err, %dg_uuid, "skipping a dynamic group rule that can't be evaluated");
                    continue;
                }
            };

            let matches: Vec<_> = pre_entries
                .iter()
                .zip(post_entries.iter())
                .filter_map(|(pre, post)| {
                    let pre_t = pre.entry_match_no_index(&dg_filter_valid);
                    let post_t = post.entry_match_no_index(&dg_filter_valid);

                    trace!(?post_t, ?force_cand_updates, ?pre_t);

                    // There are some cases where rather than the optimisation to skip
                    // asserting membership, we need to always assert that membership. Generally
                    // this occurs in replication where if a candidate was conflicted it can
                    // trigger a membership delete, but we need to ensure it's still re-added.
                    if post_t && (force_cand_updates || !pre_t) {
                        // The entry was added
                        Some(Ok(post.get_uuid()))
                    } else if pre_t && !post_t {
                        // The entry was deleted
                        Some(Err(post.get_uuid()))
                    } else {
                        None
                    }
                })
                .collect();

            trace!(?matches);

            if !matches.is_empty() {
                let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(*dg_uuid)));
                let mut work_set = qs.internal_search_writeable(&filt)?;

                if let Some((pre, mut d_group)) = work_set.pop() {
                    matches.iter().copied().for_each(|choice| match choice {
                        Ok(u) => d_group.add_ava(Attribute::DynMember, Value::ReferN(u)),
                        Err(u) => d_group.remove_ava(Attribute::DynMember, &PartialValue::Refer(u)),
                    });

                    // The *dyn group* isn't changing, it's that a member OF the dyn group
                    // is being added. This means the dyngroup isn't part of the set that
                    // needs update to MO, only the affected members do!
                    let pre_dynmember = pre.get_ava_refer(Attribute::DynMember);
                    let post_dynmember = d_group.get_ava_refer(Attribute::DynMember);

                    match (pre_dynmember, post_dynmember) {
                        (Some(pre_m), Some(post_m)) => {
                            // Show only the *changed* uuids.
                            affected_uuids.extend(pre_m.symmetric_difference(post_m));
                        }
                        (Some(members), None) | (None, Some(members)) => {
                            // Doesn't matter what order, just that they are affected
                            affected_uuids.extend(members);
                        }
                        (None, None) => {}
                    };

                    candidate_tuples.push((pre, d_group));
                }
            }
        }

        // Write back the new changes.
        // Write this stripe if populated.
        trace!(candidate_tuples_len = %candidate_tuples.len());
        if !candidate_tuples.is_empty() {
            qs.internal_apply_writable(candidate_tuples).map_err(|e| {
                error!("Failed to commit dyngroup set {:?}", e);
                e
            })?;
        }

        trace!(?affected_uuids);

        Ok(affected_uuids)
    }

    // No post_delete handler is needed as refint takes care of this for us.

    pub fn verify(_qs: &mut QueryServerReadTransaction) -> Vec<Result<(), ConsistencyError>> {
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use kubidm_proto::internal::Filter as ProtoFilter;

    use crate::prelude::*;
    use crate::schema::SchemaTransaction;
    use crate::value::TimeBoundedMember;
    use std::time::Duration;
    use time::OffsetDateTime;

    const UUID_TEST_GROUP: Uuid = uuid::uuid!("7bfd9931-06c2-4608-8a46-78719bb746fe");

    #[test]
    fn test_create_dyngroup_add_new_group() {
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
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
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(UUID_TEST_GROUP))
        );

        let preload = vec![e_group];
        let create = vec![e_dyn];

        run_create_test!(
            Ok(None),
            preload,
            create,
            None,
            // Need to validate it did things
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_dyngroup")
                    )))
                    .expect("Internal search failure");

                let d_group = cands.first().expect("Unable to access group.");
                let members = d_group
                    .get_ava_set(Attribute::DynMember)
                    .expect("No members on dyn group");

                assert_eq!(members.to_refer_single(), Some(UUID_TEST_GROUP));
            }
        );
    }

    #[test]
    fn test_create_dyngroup_add_matching_entry() {
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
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
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(UUID_TEST_GROUP))
        );

        let preload = vec![e_dyn];
        let create = vec![e_group];

        run_create_test!(
            Ok(None),
            preload,
            create,
            None,
            // Need to validate it did things
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_dyngroup")
                    )))
                    .expect("Internal search failure");

                let d_group = cands.first().expect("Unable to access group.");
                let members = d_group
                    .get_ava_set(Attribute::DynMember)
                    .expect("No members on dyn group");

                assert_eq!(members.to_refer_single(), Some(UUID_TEST_GROUP));
            }
        );
    }

    #[test]
    fn test_create_dyngroup_add_non_matching_entry() {
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
            (
                Attribute::DynGroupFilter,
                Value::JsonFilt(ProtoFilter::Eq(
                    Attribute::Name.to_string(),
                    "no_possible_match_to_be_found".to_string()
                ))
            )
        );

        let e_group: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(UUID_TEST_GROUP))
        );

        let preload = vec![e_dyn];
        let create = vec![e_group];

        run_create_test!(
            Ok(None),
            preload,
            create,
            None,
            // Need to validate it did things
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_dyngroup")
                    )))
                    .expect("Internal search failure");

                let d_group = cands.first().expect("Unable to access group.");
                assert!(d_group.get_ava_set(Attribute::DynMember).is_none());
            }
        );
    }

    #[test]
    fn test_create_dyngroup_add_matching_entry_and_group() {
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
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
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(UUID_TEST_GROUP))
        );

        let preload = vec![];
        let create = vec![e_dyn, e_group];

        run_create_test!(
            Ok(None),
            preload,
            create,
            None,
            // Need to validate it did things
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_dyngroup")
                    )))
                    .expect("Internal search failure");

                let d_group = cands.first().expect("Unable to access group.");
                let members = d_group
                    .get_ava_set(Attribute::DynMember)
                    .expect("No members on dyn group");

                assert_eq!(members.to_refer_single(), Some(UUID_TEST_GROUP));
                assert!(d_group.get_ava_set(Attribute::Member).is_none());
            }
        );
    }

    #[test]
    fn test_modify_dyngroup_existing_dyngroup_filter_into_scope() {
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
            (
                Attribute::DynGroupFilter,
                Value::JsonFilt(ProtoFilter::Eq(
                    Attribute::Name.to_string(),
                    "no_such_entry_exists".to_string()
                ))
            )
        );

        let e_group: Entry<EntryInit, EntryNew> = entry_init!(
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(UUID_TEST_GROUP))
        );

        let preload = vec![e_dyn, e_group];

        run_modify_test!(
            Ok(()),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("test_dyngroup")
            )),
            ModifyList::new_list(vec![
                Modify::Purged("dyngroup_filter".into()),
                Modify::Present(
                    Attribute::DynGroupFilter,
                    Value::JsonFilt(ProtoFilter::Eq(
                        Attribute::Name.to_string(),
                        "testgroup".to_string()
                    ))
                )
            ]),
            None,
            |_| {},
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_dyngroup")
                    )))
                    .expect("Internal search failure");

                let d_group = cands.first().expect("Unable to access group.");
                let members = d_group
                    .get_ava_set(Attribute::DynMember)
                    .expect("No members on dyn group");

                assert_eq!(members.to_refer_single(), Some(UUID_TEST_GROUP));
            }
        );
    }

    #[test]
    fn test_modify_dyngroup_existing_dyngroup_filter_outof_scope() {
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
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
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(UUID_TEST_GROUP))
        );

        let preload = vec![e_dyn, e_group];

        run_modify_test!(
            Ok(()),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("test_dyngroup")
            )),
            ModifyList::new_list(vec![
                Modify::Purged("dyngroup_filter".into()),
                Modify::Present(
                    Attribute::DynGroupFilter,
                    Value::JsonFilt(ProtoFilter::Eq(
                        Attribute::Name.to_string(),
                        "no_such_entry_exists".to_string()
                    ))
                )
            ]),
            None,
            |_| {},
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_dyngroup")
                    )))
                    .expect("Internal search failure");

                let d_group = cands.first().expect("Unable to access group.");
                assert!(d_group.get_ava_set(Attribute::DynMember).is_none());
            }
        );
    }

    #[test]
    fn test_modify_dyngroup_existing_dyngroup_member_add() {
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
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
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(UUID_TEST_GROUP))
        );

        let preload = vec![e_dyn, e_group];

        run_modify_test!(
            Ok(()),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("test_dyngroup")
            )),
            ModifyList::new_list(vec![Modify::Present(
                Attribute::DynMember,
                Value::ReferN(UUID_ADMIN)
            )]),
            None,
            |_| {},
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_dyngroup")
                    )))
                    .expect("Internal search failure");

                let d_group = cands.first().expect("Unable to access group.");
                let members = d_group
                    .get_ava_set(Attribute::DynMember)
                    .expect("No members on dyn group");
                // We assert to refer single here because we should have "removed" uuid_admin being added
                // at all.
                assert_eq!(members.to_refer_single(), Some(UUID_TEST_GROUP));
            }
        );
    }

    #[test]
    fn test_modify_dyngroup_existing_dyngroup_member_remove() {
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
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
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(UUID_TEST_GROUP))
        );

        let preload = vec![e_dyn, e_group];

        run_modify_test!(
            Ok(()),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("test_dyngroup")
            )),
            ModifyList::new_list(vec![Modify::Purged(Attribute::DynMember,)]),
            None,
            |_| {},
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_dyngroup")
                    )))
                    .expect("Internal search failure");

                let d_group = cands.first().expect("Unable to access group.");
                let members = d_group
                    .get_ava_set(Attribute::DynMember)
                    .expect("No members on dyn group");
                // We assert to refer single here because we should have re-added the members
                assert_eq!(members.to_refer_single(), Some(UUID_TEST_GROUP));
            }
        );
    }

    #[test]
    fn test_modify_dyngroup_into_matching_entry() {
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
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
            (Attribute::Name, Value::new_iname("not_testgroup")),
            (Attribute::Uuid, Value::Uuid(UUID_TEST_GROUP))
        );

        let preload = vec![e_dyn, e_group];

        run_modify_test!(
            Ok(()),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("not_testgroup")
            )),
            ModifyList::new_list(vec![
                Modify::Purged(Attribute::Name,),
                Modify::Present(Attribute::Name, Value::new_iname("testgroup"))
            ]),
            None,
            |_| {},
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_dyngroup")
                    )))
                    .expect("Internal search failure");

                let d_group = cands.first().expect("Unable to access group.");
                let members = d_group
                    .get_ava_set(Attribute::DynMember)
                    .expect("No members on dyn group");

                assert_eq!(members.to_refer_single(), Some(UUID_TEST_GROUP));
            }
        );
    }

    #[test]
    fn test_modify_dyngroup_into_non_matching_entry() {
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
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
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(UUID_TEST_GROUP))
        );

        let preload = vec![e_dyn, e_group];

        run_modify_test!(
            Ok(()),
            preload,
            filter!(f_eq(Attribute::Name, PartialValue::new_iname("testgroup"))),
            ModifyList::new_list(vec![
                Modify::Purged(Attribute::Name,),
                Modify::Present(Attribute::Name, Value::new_iname("not_testgroup"))
            ]),
            None,
            |_| {},
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_dyngroup")
                    )))
                    .expect("Internal search failure");

                let d_group = cands.first().expect("Unable to access group.");
                assert!(d_group.get_ava_set(Attribute::DynMember).is_none());
            }
        );
    }

    #[test]
    fn test_delete_dyngroup_matching_entry() {
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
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
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(UUID_TEST_GROUP))
        );

        let preload = vec![e_dyn, e_group];

        run_delete_test!(
            Ok(()),
            preload,
            filter!(f_eq(Attribute::Name, PartialValue::new_iname("testgroup"))),
            None,
            |qs: &mut QueryServerWriteTransaction| {
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("test_dyngroup")
                    )))
                    .expect("Internal search failure");

                let d_group = cands.first().expect("Unable to access group.");
                assert!(d_group.get_ava_set(Attribute::DynMember).is_none());
            }
        );
    }

    #[test]
    fn test_delete_dyngroup_group() {
        let e_dyn = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname("test_dyngroup")),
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
            (Attribute::Name, Value::new_iname("testgroup")),
            (Attribute::Uuid, Value::Uuid(UUID_TEST_GROUP))
        );

        let preload = vec![e_dyn, e_group];

        run_delete_test!(
            Ok(()),
            preload,
            filter!(f_eq(
                Attribute::Name,
                PartialValue::new_iname("test_dyngroup")
            )),
            None,
            |qs: &mut QueryServerWriteTransaction| {
                // Note we check memberof is empty here!
                let cands = qs
                    .internal_search(filter!(f_eq(
                        Attribute::Name,
                        PartialValue::new_iname("testgroup")
                    )))
                    .expect("Internal search failure");

                let d_group = cands.first().expect("Unable to access group.");
                assert!(d_group.get_ava_set(Attribute::MemberOf).is_none());
            }
        );
    }

    const UUID_RULE_GROUP: Uuid = uuid::uuid!("7bfd9931-06c2-4608-8a46-78719bb746f0");
    const UUID_RULE_PERSON: Uuid = uuid::uuid!("7bfd9931-06c2-4608-8a46-78719bb746f1");
    const UUID_RULE_ATTR: Uuid = uuid::uuid!("7bfd9931-06c2-4608-8a46-78719bb746f2");

    fn rule_person(name: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::DisplayName, Value::new_utf8s(name))
        )
    }

    fn rule_members(server_txn: &mut QueryServerWriteTransaction) -> Vec<Uuid> {
        server_txn
            .internal_search_uuid(UUID_RULE_GROUP)
            .expect("group missing")
            .get_ava_refer(Attribute::DynMember)
            .map(|members| members.iter().copied().collect())
            .unwrap_or_default()
    }

    fn write_rule(
        server_txn: &mut QueryServerWriteTransaction,
        rule: ProtoFilter,
    ) -> Result<(), OperationError> {
        server_txn.internal_modify_uuid(
            UUID_RULE_GROUP,
            &ModifyList::new_purge_and_set(Attribute::DynGroupFilter, Value::JsonFilt(rule)),
        )
    }

    /// Kubidm: a stored rule that can no longer be evaluated does not block other writes,
    /// and its group keeps its members. Such a rule can't be written, and a local schema
    /// change can't break a rule that works.
    #[qs_test]
    async fn test_dyngroup_broken_rule_does_not_block_writes(server: &QueryServer) {
        let test_attr = || Attribute::TestAttr.to_string();
        let by_name = |name: &str| ProtoFilter::Eq(Attribute::Name.to_string(), name.to_string());

        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        // The schema only lives in memory: attribute entries in the database are not loaded.
        // This attribute lasts until the next schema reload, like one that an older version
        // had and this one does not.
        let attributes: Vec<_> = server_txn
            .schema
            .get_attributes()
            .values()
            .cloned()
            .chain(std::iter::once(SchemaAttribute {
                name: Attribute::TestAttr,
                uuid: UUID_RULE_ATTR,
                description: "Test Attribute".to_string(),
                syntax: SyntaxType::Utf8String,
                ..Default::default()
            }))
            .collect();
        server_txn
            .schema
            .update_attributes(attributes.into_iter())
            .expect("attribute");
        server_txn.commit().expect("commit");

        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        server_txn
            .internal_create(vec![
                rule_person("rule_person", UUID_RULE_PERSON),
                entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::Group.to_value()),
                    (Attribute::Class, EntryClass::DynGroup.to_value()),
                    (Attribute::Name, Value::new_iname("rule_group")),
                    (Attribute::Uuid, Value::Uuid(UUID_RULE_GROUP)),
                    (
                        Attribute::DynGroupFilter,
                        Value::JsonFilt(ProtoFilter::Or(vec![
                            by_name("rule_person"),
                            ProtoFilter::Pres(test_attr()),
                        ]))
                    )
                ),
            ])
            .expect("group");
        assert_eq!(rule_members(&mut server_txn), vec![UUID_RULE_PERSON]);
        server_txn.commit().expect("commit");

        // Locally, a schema change can't remove an attribute that a rule needs.
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        assert!(matches!(
            server_txn.reload_schema(),
            Err(OperationError::SchemaViolation(SchemaError::InvalidAttribute(attr)))
                if attr == test_attr()
        ));
        drop(server_txn);

        // A replica can still receive that state.
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        server_txn.replication_apply = true;
        server_txn
            .reload_schema()
            .expect("a broken rule was not skipped");
        assert!(!server_txn
            .schema
            .get_attributes()
            .contains_key(&Attribute::TestAttr));
        server_txn.commit().expect("commit");

        // Creating and changing other entries works, and so does changing the group.
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let other = Uuid::new_v4();
        server_txn
            .internal_create(vec![rule_person("rule_other", other)])
            .expect("create");
        for (uuid, attr) in [
            (other, Attribute::DisplayName),
            (UUID_RULE_GROUP, Attribute::Description),
        ] {
            server_txn
                .internal_modify_uuid(
                    uuid,
                    &ModifyList::new_purge_and_set(attr, Value::new_utf8s("changed")),
                )
                .expect("modify");
        }
        assert_eq!(rule_members(&mut server_txn), vec![UUID_RULE_PERSON]);
        server_txn.commit().expect("commit");

        // A rule that can't be evaluated is refused when it is written.
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        assert!(write_rule(
            &mut server_txn,
            ProtoFilter::Eq(test_attr(), "value".to_string())
        )
        .is_err());
        drop(server_txn);

        // Correcting the rule brings the group back.
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        write_rule(&mut server_txn, by_name("rule_other")).expect("corrected rule");
        assert_eq!(rule_members(&mut server_txn), vec![other]);
        let third = Uuid::new_v4();
        write_rule(&mut server_txn, by_name("rule_third")).expect("rule");
        server_txn
            .internal_create(vec![rule_person("rule_third", third)])
            .expect("create");
        assert_eq!(rule_members(&mut server_txn), vec![third]);
        server_txn.commit().expect("commit");
    }

    /// Kubidm: a rule that matches its own group does not make it a member of itself.
    #[qs_test]
    async fn test_dyngroup_never_its_own_member(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        server_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Class, EntryClass::DynGroup.to_value()),
                (Attribute::Name, Value::new_iname("rule_group")),
                (Attribute::Uuid, Value::Uuid(UUID_RULE_GROUP)),
                (
                    Attribute::DynGroupFilter,
                    Value::JsonFilt(ProtoFilter::Eq(
                        Attribute::Name.to_string(),
                        "rule_group".to_string()
                    ))
                )
            )])
            .expect("group");
        assert!(rule_members(&mut server_txn).is_empty());
        server_txn.commit().expect("commit");
    }

    const UUID_FOLLOW_A: Uuid = uuid::uuid!("7bfd9931-06c2-4608-8a46-78719bb74700");
    const UUID_FOLLOW_NESTED: Uuid = uuid::uuid!("7bfd9931-06c2-4608-8a46-78719bb74701");
    const UUID_FOLLOW_DYN: Uuid = uuid::uuid!("7bfd9931-06c2-4608-8a46-78719bb74702");
    const UUID_FOLLOW_CHAIN: Uuid = uuid::uuid!("7bfd9931-06c2-4608-8a46-78719bb74703");
    const UUID_FOLLOW_WITHOUT: Uuid = uuid::uuid!("7bfd9931-06c2-4608-8a46-78719bb74704");
    const UUID_FOLLOW_PERSON: Uuid = uuid::uuid!("7bfd9931-06c2-4608-8a46-78719bb74705");
    const UUID_FOLLOW_OTHER: Uuid = uuid::uuid!("7bfd9931-06c2-4608-8a46-78719bb74706");

    fn follow_group(name: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::TimeBoundedGrant.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid))
        )
    }

    fn follow_dyngroup(name: &str, uuid: Uuid, rule: &str) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (
                Attribute::DynGroupFilter,
                Value::new_json_filter_s(rule).expect("rule")
            )
        )
    }

    /// Two persons, a group `follow_a`, a group to nest in it, and dynamic groups with those
    /// in `follow_a`, those in that dynamic group, and the persons not in `follow_a`.
    fn follow_setup(server_txn: &mut QueryServerWriteTransaction) {
        server_txn
            .internal_create(vec![
                rule_person("follow_person", UUID_FOLLOW_PERSON),
                rule_person("follow_other", UUID_FOLLOW_OTHER),
                follow_group("follow_a", UUID_FOLLOW_A),
                follow_group("follow_nested", UUID_FOLLOW_NESTED),
            ])
            .expect("create");
        server_txn
            .internal_create(vec![follow_dyngroup(
                "follow_dyn",
                UUID_FOLLOW_DYN,
                r#"{"eq":["memberof","follow_a"]}"#,
            )])
            .expect("create");
        server_txn
            .internal_create(vec![
                follow_dyngroup(
                    "follow_chain",
                    UUID_FOLLOW_CHAIN,
                    r#"{"and":[{"eq":["class","person"]},{"eq":["memberof","follow_dyn"]}]}"#,
                ),
                follow_dyngroup(
                    "follow_without",
                    UUID_FOLLOW_WITHOUT,
                    r#"{"and":[{"eq":["class","person"]},{"andnot":{"eq":["memberof","follow_a"]}}]}"#,
                ),
            ])
            .expect("create");
    }

    /// Whether `member` is in `group`, which both entries must agree on.
    fn is_in(server_txn: &mut QueryServerWriteTransaction, member: Uuid, group: Uuid) -> bool {
        let listed = server_txn
            .internal_search_uuid(group)
            .expect("group")
            .attribute_equality(Attribute::DynMember, &PartialValue::Refer(member));
        let reflected = server_txn
            .internal_search_uuid(member)
            .expect("member")
            .attribute_equality(Attribute::DirectMemberOf, &PartialValue::Refer(group));
        assert_eq!(listed, reflected);
        listed
    }

    /// Whether all three dynamic groups follow that `member` is in `follow_a`, or is not.
    #[track_caller]
    fn assert_follows(server_txn: &mut QueryServerWriteTransaction, member: Uuid, inside: bool) {
        assert_eq!(is_in(server_txn, member, UUID_FOLLOW_DYN), inside);
        assert_eq!(is_in(server_txn, member, UUID_FOLLOW_CHAIN), inside);
        assert_eq!(is_in(server_txn, member, UUID_FOLLOW_WITHOUT), !inside);
    }

    fn add_member(server_txn: &mut QueryServerWriteTransaction, group: Uuid, member: Uuid) {
        server_txn
            .internal_modify_uuid(
                group,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(member)),
            )
            .expect("add member");
    }

    fn remove_member(server_txn: &mut QueryServerWriteTransaction, group: Uuid, member: Uuid) {
        server_txn
            .internal_modify_uuid(
                group,
                &ModifyList::new_remove(Attribute::Member, PartialValue::Refer(member)),
            )
            .expect("remove member");
    }

    /// Kubidm: a rule on membership follows every write that changes the membership.
    #[qs_test]
    async fn test_dyngroup_follows_membership_writes(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        follow_setup(&mut server_txn);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);

        // Directly.
        add_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_PERSON);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        assert_follows(&mut server_txn, UUID_FOLLOW_OTHER, false);
        remove_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_PERSON);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);

        // Through a nested group, where either link can end.
        add_member(&mut server_txn, UUID_FOLLOW_NESTED, UUID_FOLLOW_PERSON);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);
        add_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_NESTED);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        // The rule names no class, so the nested group is a member too.
        assert!(is_in(&mut server_txn, UUID_FOLLOW_NESTED, UUID_FOLLOW_DYN));
        remove_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_NESTED);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);
        assert!(!is_in(&mut server_txn, UUID_FOLLOW_NESTED, UUID_FOLLOW_DYN));
        add_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_NESTED);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        remove_member(&mut server_txn, UUID_FOLLOW_NESTED, UUID_FOLLOW_PERSON);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);

        // By deleting the group.
        add_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_PERSON);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        server_txn
            .internal_delete_uuid(UUID_FOLLOW_A)
            .expect("delete");
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);
        server_txn.commit().expect("commit");
    }

    /// Kubidm: access through a rule on membership starts and ends with the grant, in the
    /// transaction of the refresh that applies the grant.
    #[qs_test]
    async fn test_dyngroup_follows_time_bounded_grants(server: &QueryServer) {
        let secs = Duration::from_secs;
        // In the past, because the check after the test uses the wall clock.
        let ct = duration_from_epoch_now() - secs(86_400);
        let odt = |ct: Duration| OffsetDateTime::UNIX_EPOCH + ct;
        let purge = || Modify::Purged(Attribute::TimeBoundedMemberAttr);
        let grant = |from: Option<Duration>, until: Duration| {
            ModifyList::new_list(vec![
                purge(),
                Modify::Present(
                    Attribute::TimeBoundedMemberAttr,
                    Value::TimeBoundedMember(TimeBoundedMember::new(
                        UUID_FOLLOW_PERSON,
                        from.map(odt),
                        odt(until),
                    )),
                ),
            ])
        };

        let mut server_txn = server.write(ct).await.unwrap();
        follow_setup(&mut server_txn);
        server_txn
            .internal_modify_uuid(UUID_FOLLOW_A, &grant(Some(ct + secs(100)), ct + secs(200)))
            .expect("grant");
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);
        assert_eq!(server_txn.refresh_time_bounded_memberships(), Ok(0));
        server_txn.commit().expect("commit");

        // The start and the end arrive without a write.
        for (at, inside) in [(100, true), (200, false)] {
            let mut server_txn = server.write(ct + secs(at)).await.unwrap();
            assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, !inside);
            assert_eq!(server_txn.refresh_time_bounded_memberships(), Ok(1));
            assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, inside);
            assert_eq!(server_txn.refresh_time_bounded_memberships(), Ok(0));
            server_txn.commit().expect("commit");
        }

        // A write to the person after the end, but before the refresh, applies it too.
        let mut server_txn = server.write(ct + secs(300)).await.unwrap();
        server_txn
            .internal_modify_uuid(UUID_FOLLOW_A, &grant(None, ct + secs(400)))
            .expect("grant");
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        server_txn.commit().expect("commit");
        let mut server_txn = server.write(ct + secs(400)).await.unwrap();
        server_txn
            .internal_modify_uuid(
                UUID_FOLLOW_PERSON,
                &ModifyList::new_purge_and_set(Attribute::DisplayName, Value::new_utf8s("changed")),
            )
            .expect("modify");
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);

        // Revoked before its end.
        server_txn
            .internal_modify_uuid(UUID_FOLLOW_A, &grant(None, ct + secs(900)))
            .expect("grant");
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        server_txn
            .internal_modify_uuid(UUID_FOLLOW_A, &ModifyList::new_list(vec![purge()]))
            .expect("revoke");
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);

        // Suppressed while the group is high privilege.
        server_txn
            .internal_modify_uuid(UUID_FOLLOW_A, &grant(None, ct + secs(900)))
            .expect("grant");
        add_member(&mut server_txn, UUID_IDM_HIGH_PRIVILEGE, UUID_FOLLOW_A);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);
        remove_member(&mut server_txn, UUID_IDM_HIGH_PRIVILEGE, UUID_FOLLOW_A);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        server_txn.commit().expect("commit");

        let mut server_txn = server.write(ct + secs(900)).await.unwrap();
        assert_eq!(server_txn.refresh_time_bounded_memberships(), Ok(1));
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);
        server_txn.commit().expect("commit");
    }

    /// Kubidm: older versions did not follow membership. The first start of a version that
    /// does takes out who was left in a group, and adds who is missing.
    #[qs_test]
    async fn test_dyngroup_start_corrects_members(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut server_txn = server.write(ct).await.unwrap();
        follow_setup(&mut server_txn);
        add_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_PERSON);
        server_txn.commit().expect("commit");

        // Without the rules in the cache nothing follows, as in an older version.
        let mut server_txn = server.write(ct).await.unwrap();
        server_txn.get_dyngroup_cache().insts.clear();
        remove_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_PERSON);
        add_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_OTHER);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        assert_follows(&mut server_txn, UUID_FOLLOW_OTHER, false);
        // The next start begins here.
        server_txn.set_phase_bootstrap();
        server_txn.commit().expect("commit");

        server
            .initialise_helper(ct, DOMAIN_TGT_LEVEL)
            .await
            .expect("start");
        let mut server_txn = server.write(ct).await.unwrap();
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);
        assert_follows(&mut server_txn, UUID_FOLLOW_OTHER, true);
    }

    /// Kubidm: a stored rule that contradicts its own membership ends without a member, and
    /// blocks no write.
    #[qs_test]
    async fn test_dyngroup_self_dependent_rule_ends(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        follow_setup(&mut server_txn);
        server_txn
            .internal_modify_uuid(
                UUID_FOLLOW_DYN,
                &ModifyList::new_purge_and_set(
                    Attribute::DynGroupFilter,
                    Value::new_json_filter_s(
                        r#"{"and":[{"eq":["class","person"]},{"andnot":{"eq":["memberof","follow_dyn"]}}]}"#,
                    )
                    .expect("rule"),
                ),
            )
            .expect("an internal rule change was refused");
        assert!(!is_in(&mut server_txn, UUID_FOLLOW_PERSON, UUID_FOLLOW_DYN));
        assert!(!is_in(
            &mut server_txn,
            UUID_FOLLOW_PERSON,
            UUID_FOLLOW_CHAIN
        ));

        // The other rules still follow.
        assert!(is_in(
            &mut server_txn,
            UUID_FOLLOW_PERSON,
            UUID_FOLLOW_WITHOUT
        ));
        add_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_PERSON);
        assert!(!is_in(
            &mut server_txn,
            UUID_FOLLOW_PERSON,
            UUID_FOLLOW_WITHOUT
        ));
        assert!(!is_in(&mut server_txn, UUID_FOLLOW_PERSON, UUID_FOLLOW_DYN));
        server_txn.commit().expect("commit");
    }
}
