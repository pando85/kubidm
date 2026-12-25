use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use kubidm_proto::internal::Filter as ProtoFilter;

use crate::{
    filter::{FilterInvalid, FilterValidResolved},
    plugins::{
        dyngroup_admin::{self_dependent, AdminDynGroup},
        dyngroup_blocked::{self, Reason, Report},
        memberof::apply_memberof,
    },
    prelude::*,
    server::ServerPhase,
};

/// Kubidm: the references in a rule, as attribute and value, with the live entry that each one
/// resolves to.
pub(super) type References = BTreeMap<(Attribute, String), Option<Uuid>>;

#[derive(Clone, Default)]
pub struct DynGroupCache {
    insts: BTreeMap<Uuid, Filter<FilterInvalid>>,
    /// Kubidm: the references of the rules that have any.
    references: BTreeMap<Uuid, References>,
    /// Kubidm: the entries that referential integrity took out of a deleted or conflicting
    /// group, until the recompute of memberof that follows it in the same operation.
    stripped: BTreeSet<Uuid>,
    /// Kubidm: the groups that have no members for now, see `plugins::dyngroup_blocked`.
    blocked: BTreeMap<Uuid, Reason>,
    /// Kubidm: what the commit logs about them. A change that is refused logs nothing.
    reports: Vec<Report>,
    /// Kubidm: `blocked` as it was before the current change by a user.
    blocked_before: BTreeMap<Uuid, Reason>,
}

/// Kubidm: a cached rule that refers to membership, or that matches nobody because one of its
/// references doesn't resolve.
struct MembershipRule {
    group: Uuid,
    filter: Filter<FilterInvalid>,
    resolved: Filter<FilterValidResolved>,
    /// The groups it refers to with `memberof`.
    refers: BTreeSet<Uuid>,
    /// The groups it refers to with `directmemberof`.
    refers_direct: BTreeSet<Uuid>,
}

/// Kubidm: who joined and who left a dynamic group.
#[derive(Default)]
struct Moved {
    joined: BTreeSet<Uuid>,
    left: BTreeSet<Uuid>,
}

/// Kubidm: the round of [`DynGroup::post_memberof`] that looks for rules that depend on their
/// own membership. Most changes settle before it, so they don't pay for the search.
const SELF_DEPENDENT_ROUND: usize = 2;

/// Kubidm: the most entries that the log names for each group and direction when a start
/// corrects a dynamic group.
const MAX_LOGGED_ENTRIES: usize = 50;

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
    pub(super) fn resolve_rule<'a>(
        qs: &mut impl QueryServerTransaction<'a>,
        ident_internal: &Identity,
        rule: &Filter<FilterInvalid>,
    ) -> Result<Filter<FilterValidResolved>, OperationError> {
        rule.validate(qs.get_schema())
            .map_err(OperationError::SchemaViolation)
            .and_then(|f| f.resolve(ident_internal, None, qs.get_resolve_filter_cache()))
    }

    /// Kubidm: the live entry that a term of a rule refers to. `None` if the term is not a
    /// reference, `Some(None)` if it is one that doesn't resolve.
    pub(super) fn resolve_reference<'a>(
        qs: &mut impl QueryServerTransaction<'a>,
        attr: &Attribute,
        value: &str,
    ) -> Result<Option<Option<Uuid>>, OperationError> {
        let target = match qs.clone_partialvalue(attr, value)? {
            PartialValue::Refer(target) => target,
            // The `uuid` attribute can be compared with a name too. With a literal UUID there
            // is nothing to resolve.
            PartialValue::Uuid(target) if Uuid::parse_str(value).is_err() => target,
            _ => return Ok(None),
        };
        Ok(Some(qs.internal_exists_uuid(target)?.then_some(target)))
    }

    /// Kubidm: collect the references of a rule.
    pub(super) fn collect_references<'a>(
        qs: &mut impl QueryServerTransaction<'a>,
        rule: &ProtoFilter,
        references: &mut References,
    ) -> Result<(), OperationError> {
        match rule {
            ProtoFilter::Eq(attr, value) | ProtoFilter::Cnt(attr, value) => {
                let attr = Attribute::from(attr.as_str());
                if let Some(target) = Self::resolve_reference(qs, &attr, value)? {
                    references.insert((attr, value.clone()), target);
                }
                Ok(())
            }
            ProtoFilter::Or(rules) | ProtoFilter::And(rules) => rules
                .iter()
                .try_for_each(|rule| Self::collect_references(qs, rule, references)),
            ProtoFilter::AndNot(rule) => Self::collect_references(qs, rule, references),
            ProtoFilter::Pres(_) | ProtoFilter::SelfUuid => Ok(()),
        }
    }

    /// Kubidm: load the rule of a dynamic group. Fails if the rule can't be evaluated, for
    /// example because it refers to an attribute that is no longer in the schema.
    ///
    /// A rule with a reference that doesn't resolve matches nobody, wherever the reference
    /// stands: "not in a group that doesn't exist" would match everyone. `previous` are the
    /// references of the cached rule, so that the same problem is logged once. The rule of a
    /// `blocked` group matches nobody either.
    fn load_rule(
        qs: &mut QueryServerWriteTransaction,
        ident_internal: &Identity,
        group: &EntrySealedCommitted,
        previous: Option<&References>,
        blocked: bool,
    ) -> Result<(Filter<FilterInvalid>, References), OperationError> {
        let scope_f: ProtoFilter = group
            .get_ava_single_protofilter(Attribute::DynGroupFilter)
            .cloned()
            .ok_or_else(|| {
                error!("Missing {}", Attribute::DynGroupFilter);
                OperationError::InvalidEntryState
            })?;

        let scope_i = Filter::from_rw(ident_internal, &scope_f, qs)?;
        Self::resolve_rule(qs, ident_internal, &scope_i)?;

        let mut references = References::new();
        Self::collect_references(qs, &scope_f, &mut references)?;
        let resolved = references.values().all(Option::is_some);
        if resolved && !blocked {
            return Ok((scope_i, references));
        }
        if !resolved && previous != Some(&references) {
            for (attr, value) in references
                .iter()
                .filter(|(_, target)| target.is_none())
                .map(|(reference, _)| reference)
            {
                error!(
                    dyngroup_id = %group.get_display_id(),
                    dg_uuid = %group.get_uuid(),
                    attribute = %attr,
                    reference = %value,
                    "The rule of a dynamic group refers to an entry that does not exist. The group has no members until the rule is corrected."
                );
            }
        }
        Ok((Self::nobody(), references))
    }

    /// Kubidm: a rule that matches nobody.
    fn nobody() -> Filter<FilterInvalid> {
        filter!(f_eq(
            Attribute::Uuid,
            PartialValue::Uuid(UUID_DOES_NOT_EXIST)
        ))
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
            let previous = dyn_groups.references.get(&uuid);
            let blocked = dyn_groups.blocked.contains_key(&uuid);
            let loaded = Self::load_rule(qs, ident_internal, pre, previous, blocked);
            let (scope_i, references) = match loaded {
                Ok(loaded) => loaded,
                Err(err) if written.contains(&uuid) => {
                    error!(?err, "{} validation failed", Attribute::DynGroupFilter);
                    return Err(err);
                }
                // It doesn't matter what the rule says.
                Err(_) if blocked => (Self::nobody(), References::new()),
                Err(err) => {
                    error!(
                        ?err,
                        dyngroup_id = %pre.get_display_id(),
                        "The rule of a dynamic group can't be evaluated. Its members are left as they are until the rule is corrected."
                    );
                    dyn_groups.insts.remove(&uuid);
                    dyn_groups.references.remove(&uuid);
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

            // Kubidm: a group is never a member of itself through its own rule, and a
            // recycled entry, which the search returns too, is in no group.
            let members = ValueSetReferN::from_iter(
                entries
                    .iter()
                    .filter(|e| e.mask_recycled_ts().is_some())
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
            dyn_groups.references.remove(&uuid);
            if !references.is_empty() {
                dyn_groups.references.insert(uuid, references);
            }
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
        let mut reload_references = BTreeMap::default();

        // Kubidm: a local change of the schema may not break a rule that works. In any other
        // case (start up, migrations, replication) a stored rule that can't be evaluated is
        // logged and skipped, because it must not stop the server.
        let refuse_broken = qs.get_phase() >= ServerPhase::Running && !qs.is_replication_apply();

        for nd_group in entries.into_iter() {
            let uuid = nd_group.get_uuid();

            let worked = qs.get_dyngroup_cache().insts.contains_key(&uuid);

            let previous = qs.get_dyngroup_cache().references.get(&uuid).cloned();
            let blocked = qs.get_dyngroup_cache().blocked.contains_key(&uuid);
            let loaded =
                Self::load_rule(qs, &ident_internal, &nd_group, previous.as_ref(), blocked);
            let (scope_i, references) = match loaded {
                Ok(loaded) => loaded,
                Err(err) if refuse_broken && worked => {
                    error!(
                        ?err,
                        dyngroup_id = %nd_group.get_display_id(),
                        "The schema change breaks the rule of a dynamic group"
                    );
                    return Err(err);
                }
                Err(_) if blocked => (Self::nobody(), References::new()),
                Err(err) => {
                    error!(
                        ?err,
                        dyngroup_id = %nd_group.get_display_id(),
                        "The rule of a dynamic group can't be evaluated. Its members are left as they are until the rule is corrected."
                    );
                    continue;
                }
            };

            if !references.is_empty() {
                reload_references.insert(uuid, references);
            }
            if reload_groups.insert(uuid, scope_i).is_some() {
                error!("dyngroup cache uuid conflict {}", uuid);
                return Err(OperationError::InvalidState);
            }
        }

        let dyn_groups = qs.get_dyngroup_cache();
        std::mem::swap(&mut reload_groups, &mut dyn_groups.insts);
        dyn_groups.references = reload_references;

        // Kubidm: start up reloads the schema in this phase, once.
        if qs.get_phase() == ServerPhase::SchemaReady && !qs.is_replication_apply() {
            let affected_uuids = Self::follow_blocked(qs)?;
            if !affected_uuids.is_empty() {
                apply_memberof(qs, affected_uuids)?;
            }
            Self::correct_rules_at_start(qs)?;
        }

        Ok(())
    }

    /// Kubidm: decide again which groups have no members, see `plugins::dyngroup_blocked`, before
    /// memberof is computed for `affected_uuids`. Adds the entries whose membership this changed.
    pub(super) fn update_blocked(
        qs: &mut QueryServerWriteTransaction,
        affected_uuids: &mut BTreeSet<Uuid>,
    ) -> Result<(), OperationError> {
        if qs.get_phase() < ServerPhase::SchemaReady {
            return Ok(());
        }
        let dyn_groups = qs.get_dyngroup_cache();
        let has_admin_groups = dyn_groups
            .insts
            .keys()
            .chain(dyn_groups.blocked.keys())
            .any(|group| *group >= DYNAMIC_RANGE_MINIMUM_UUID);
        if !has_admin_groups {
            return Ok(());
        }
        // A group can only become blocked by a change of a rule, or of the groups that a group is
        // in. Both affect a group. The end of it can affect nobody else, because the blocked group
        // had no members.
        if dyn_groups.blocked.is_empty() && !Self::has_group(qs, affected_uuids)? {
            return Ok(());
        }
        affected_uuids.extend(Self::follow_blocked(qs)?);
        Ok(())
    }

    /// Kubidm: whether one of `uuids` is a live group.
    fn has_group(
        qs: &mut QueryServerWriteTransaction,
        uuids: &BTreeSet<Uuid>,
    ) -> Result<bool, OperationError> {
        if uuids.is_empty() {
            return Ok(false);
        }
        let terms = uuids
            .iter()
            .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(*uuid)))
            .collect();
        let filter = filter!(f_and(vec![
            f_eq(Attribute::Class, EntryClass::Group.into()),
            f_or(terms)
        ]));
        qs.internal_exists(&filter)
    }

    /// Kubidm: empty the groups that are blocked now, and evaluate the rules of those that no
    /// longer are. Returns the entries whose membership changed.
    fn follow_blocked(
        qs: &mut QueryServerWriteTransaction,
    ) -> Result<BTreeSet<Uuid>, OperationError> {
        let mut affected_uuids = BTreeSet::new();
        let references = qs.get_dyngroup_cache().references.clone();
        let now = dyngroup_blocked::find_blocked(qs, &references, None)?;
        let before = std::mem::take(&mut qs.get_dyngroup_cache().blocked);

        let changed: BTreeSet<Uuid> = now
            .keys()
            .chain(before.keys())
            .filter(|group| now.contains_key(*group) != before.contains_key(*group))
            .copied()
            .collect();
        let groups = Self::live_entries(qs, &changed)?;
        for group in &groups {
            let report = match now.get(&group.get_uuid()) {
                Some(reason) => dyngroup_blocked::report(qs, group, reason)?,
                None => Report::Refilled {
                    group: format!("{} ({})", group.get_display_id(), group.get_uuid()),
                },
            };
            qs.get_dyngroup_cache().reports.push(report);
        }
        qs.get_dyngroup_cache().blocked = now;
        if groups.is_empty() {
            return Ok(affected_uuids);
        }

        // Nothing below reads the cache of the transaction.
        let mut dyn_groups = std::mem::take(qs.get_dyngroup_cache());
        let groups: Vec<&EntrySealedCommitted> =
            groups.iter().map(|group| group.as_ref()).collect();
        let applied = Self::apply_dyngroup_change(
            qs,
            &mut affected_uuids,
            // No rule was written.
            &BTreeSet::new(),
            &Identity::from_internal(),
            &mut dyn_groups,
            &groups,
        );
        *qs.get_dyngroup_cache() = dyn_groups;
        applied.map(|()| affected_uuids)
    }

    /// Kubidm: a user is about to change something, see [`Self::closed_loops`].
    pub(super) fn note_blocked(qs: &mut QueryServerWriteTransaction) {
        let dyn_groups = qs.get_dyngroup_cache();
        dyn_groups.blocked_before = dyn_groups.blocked.clone();
    }

    /// Kubidm: the groups whose rule depends on itself because of the change since
    /// [`Self::note_blocked`]. None if that change also ended the reason of another block: it
    /// corrects something, and what it reveals is reported.
    pub(super) fn closed_loops(qs: &mut QueryServerWriteTransaction) -> BTreeMap<Uuid, Reason> {
        let dyn_groups = qs.get_dyngroup_cache();
        let before = std::mem::take(&mut dyn_groups.blocked_before);
        dyngroup_blocked::new_loops(&before, &dyn_groups.blocked)
    }

    /// Kubidm: the groups whose rule would depend on itself if `group` listed `member`.
    pub(super) fn loops_with(
        qs: &mut QueryServerWriteTransaction,
        member: Uuid,
        group: Uuid,
    ) -> Result<BTreeMap<Uuid, Reason>, OperationError> {
        let references = qs.get_dyngroup_cache().references.clone();
        let then = dyngroup_blocked::find_blocked(qs, &references, Some((member, group)))?;
        Ok(dyngroup_blocked::new_loops(
            &qs.get_dyngroup_cache().blocked,
            &then,
        ))
    }

    /// Kubidm: log what this transaction did to the groups that have no members for now.
    pub(crate) fn log_blocked(qs: &mut QueryServerWriteTransaction) {
        for report in std::mem::take(&mut qs.get_dyngroup_cache().reports) {
            report.log();
        }
    }

    /// Kubidm: load again the rules with a reference that no longer resolves to what it did,
    /// because an entry was created, renamed, deleted or revived, and set the members of
    /// their groups. The entries whose membership changed are added to `affected_uuids`.
    fn follow_references(
        qs: &mut QueryServerWriteTransaction,
        affected_uuids: &mut BTreeSet<Uuid>,
        ident_internal: &Identity,
        dyn_groups: &mut DynGroupCache,
    ) -> Result<(), OperationError> {
        let mut outdated = BTreeSet::new();
        for (group, references) in &dyn_groups.references {
            for ((attr, value), target) in references {
                // A term that can't be evaluated any more is reported by the reload that
                // follows the schema change.
                if Self::resolve_reference(qs, attr, value)
                    .is_ok_and(|resolved| resolved != Some(*target))
                {
                    outdated.insert(*group);
                    break;
                }
            }
        }
        let groups = Self::live_entries(qs, &outdated)?;
        if groups.is_empty() {
            return Ok(());
        }
        let groups: Vec<&EntrySealedCommitted> =
            groups.iter().map(|group| group.as_ref()).collect();
        Self::apply_dyngroup_change(
            qs,
            affected_uuids,
            // No rule was written.
            &BTreeSet::new(),
            ident_internal,
            dyn_groups,
            &groups,
        )
    }

    /// Kubidm: note the entries that referential integrity took out of a group. It writes
    /// their memberof itself, so the recompute that follows sees no change for them.
    pub(super) fn note_stripped(qs: &mut QueryServerWriteTransaction, uuids: BTreeSet<Uuid>) {
        let dyn_groups = qs.get_dyngroup_cache();
        if dyn_groups
            .insts
            .values()
            .any(|filter| filter.refers_to_membership())
        {
            dyn_groups.stripped.extend(uuids);
        }
    }

    /// Kubidm: take the entries that [`Self::note_stripped`] noted.
    pub(super) fn take_stripped(qs: &mut QueryServerWriteTransaction) -> BTreeSet<Uuid> {
        std::mem::take(&mut qs.get_dyngroup_cache().stripped)
    }

    /// Kubidm: the cached rules that refer to membership, or that match nobody because of a
    /// reference.
    fn membership_rules(qs: &mut QueryServerWriteTransaction) -> Vec<MembershipRule> {
        Self::cached_rules(qs, |_| false)
    }

    /// Kubidm: the cached rules of [`Self::membership_rules`], and those that `also` picks.
    fn cached_rules(
        qs: &mut QueryServerWriteTransaction,
        also: impl Fn(&Filter<FilterInvalid>) -> bool,
    ) -> Vec<MembershipRule> {
        if qs.get_phase() < ServerPhase::SchemaReady {
            return Vec::with_capacity(0);
        }
        let ident_internal = Identity::from_internal();
        let dyn_groups = qs.get_dyngroup_cache();
        let rules: Vec<_> = dyn_groups
            .insts
            .iter()
            .map(|(group, filter)| (group, filter, dyn_groups.references.get(group)))
            .filter(|(_, filter, references)| {
                also(filter)
                    || filter.refers_to_membership()
                    || references.is_some_and(|references| references.values().any(Option::is_none))
            })
            .map(|(group, filter, references)| {
                (
                    *group,
                    filter.clone(),
                    references.cloned().unwrap_or_default(),
                )
            })
            .collect();

        let mut membership_rules = Vec::with_capacity(rules.len());
        for (group, filter, references) in rules {
            let refers_with = |with: Attribute| -> BTreeSet<Uuid> {
                references
                    .iter()
                    .filter(|((attr, _), _)| *attr == with)
                    .filter_map(|(_, target)| *target)
                    .collect()
            };
            match Self::resolve_rule(qs, &ident_internal, &filter) {
                Ok(resolved) => membership_rules.push(MembershipRule {
                    group,
                    filter,
                    resolved,
                    refers: refers_with(Attribute::MemberOf),
                    refers_direct: refers_with(Attribute::DirectMemberOf),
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

    /// Kubidm: the live groups of `rules`. A deleted group is missing here: its rule leaves the
    /// cache at the next reload.
    fn rule_groups(
        qs: &mut QueryServerWriteTransaction,
        rules: &[MembershipRule],
    ) -> Result<BTreeMap<Uuid, Arc<EntrySealedCommitted>>, OperationError> {
        let uuids = rules.iter().map(|rule| rule.group).collect();
        Ok(Self::live_entries(qs, &uuids)?
            .into_iter()
            .map(|group| (group.get_uuid(), group))
            .collect())
    }

    /// Kubidm: the groups of `rules` whose rule depends on the membership that it produces.
    fn self_dependent_groups(
        rules: &[MembershipRule],
        groups: &BTreeMap<Uuid, Arc<EntrySealedCommitted>>,
    ) -> BTreeSet<Uuid> {
        let related: Vec<_> = rules
            .iter()
            .filter_map(|rule| {
                groups.get(&rule.group).map(|group| AdminDynGroup {
                    uuid: rule.group,
                    display_id: group.get_display_id(),
                    memberof: group
                        .get_ava_refer(Attribute::MemberOf)
                        .cloned()
                        .unwrap_or_default(),
                    refers: rule.refers.clone(),
                    refers_direct: rule.refers_direct.clone(),
                })
            })
            .collect();
        self_dependent(&related)
    }

    /// Kubidm: make those of `entries` that match `rule` members of its `group`, and take the
    /// others out of it. This compares with the members the group has, not with an earlier
    /// version of the entries, and leaves its other members alone. Returns who joined or left.
    fn assert_rule(
        qs: &mut QueryServerWriteTransaction,
        rule: &MembershipRule,
        group: &EntrySealedCommitted,
        entries: &[Arc<EntrySealedCommitted>],
        may_join: bool,
    ) -> Result<Moved, OperationError> {
        let empty = BTreeSet::new();
        let members = group.get_ava_refer(Attribute::DynMember).unwrap_or(&empty);
        let mut moved = Moved::default();
        for entry in entries {
            let uuid = entry.get_uuid();
            // A group is never a member of itself through its own rule.
            let matches = uuid != rule.group && entry.entry_match_no_index(&rule.resolved);
            if matches && !members.contains(&uuid) {
                moved.joined.insert(uuid);
            } else if !matches && members.contains(&uuid) {
                moved.left.insert(uuid);
            }
        }

        if !may_join && !moved.joined.is_empty() {
            error!(
                dyngroup_id = %group.get_display_id(),
                dg_uuid = %rule.group,
                "The rule of a dynamic group depends on its own membership, so its members can't be decided. Correct the rule."
            );
            moved.joined.clear();
        }
        if moved.joined.is_empty() && moved.left.is_empty() {
            return Ok(moved);
        }

        let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(rule.group)));
        let mut work_set = qs.internal_search_writeable(&filt)?;
        for (_, d_group) in work_set.iter_mut() {
            for uuid in &moved.joined {
                d_group.add_ava(Attribute::DynMember, Value::ReferN(*uuid));
            }
            for uuid in &moved.left {
                d_group.remove_ava(Attribute::DynMember, &PartialValue::Refer(*uuid));
            }
        }
        qs.internal_apply_writable(work_set).inspect_err(|err| {
            error!(?err, "Failed to commit dyngroup set");
        })?;

        Ok(moved)
    }

    /// Kubidm: follow a change of the memberof of the entries `changed` in the rules that
    /// refer to membership. Returns the entries that joined or left a group, whose memberof
    /// must be recomputed, which can lead to the next `round`.
    ///
    /// Rules that build on each other settle after as many rounds as they are deep. A rule
    /// that depends on the membership it produces may never settle. It is refused when a user
    /// writes it, but only after this ran, and an older version accepted it. So such rules are
    /// collected in `looped` after a few rounds, and from then on entries can only leave their
    /// groups, which ends. The number of rules is a limit for all of them.
    #[instrument(level = "debug", name = "dyngroup::post_memberof", skip_all)]
    pub(super) fn post_memberof(
        qs: &mut QueryServerWriteTransaction,
        changed: &BTreeSet<Uuid>,
        round: usize,
        looped: &mut BTreeSet<Uuid>,
    ) -> Result<BTreeSet<Uuid>, OperationError> {
        let mut affected_uuids = BTreeSet::new();
        let rules = Self::membership_rules(qs);
        if rules.is_empty() {
            return Ok(affected_uuids);
        }
        let groups = Self::rule_groups(qs, &rules)?;
        if round == SELF_DEPENDENT_ROUND {
            *looped = Self::self_dependent_groups(&rules, &groups);
        }
        let entries = Self::live_entries(qs, changed)?;
        for rule in &rules {
            let Some(group) = groups.get(&rule.group) else {
                continue;
            };
            let may_join =
                round < rules.len().max(SELF_DEPENDENT_ROUND) && !looped.contains(&rule.group);
            let moved = Self::assert_rule(qs, rule, group, &entries, may_join)?;
            affected_uuids.extend(moved.joined);
            affected_uuids.extend(moved.left);
        }
        Ok(affected_uuids)
    }

    /// Kubidm: older versions did not follow a change of membership in the rules that refer
    /// to it, and their searches could find the wrong entries for a rule with a "not". So the
    /// groups of these rules can hold entries that don't match, or miss some that do. Every
    /// start evaluates these rules again. `dynmember` and `memberof` are not replicated: each
    /// server corrects its own.
    #[instrument(level = "debug", name = "dyngroup::correct_rules_at_start", skip_all)]
    fn correct_rules_at_start(qs: &mut QueryServerWriteTransaction) -> Result<(), OperationError> {
        let rules = Self::cached_rules(qs, Filter::was_searched_wrong);
        Self::correct_members(qs, &rules, None).map(|_| ())
    }

    /// Kubidm: evaluate all rules again. Upstream can leave an entry in a dynamic group on one of
    /// several servers, so the migration does this once. `live` are all live entries. Returns
    /// whether any members were wrong.
    #[instrument(level = "debug", name = "dyngroup::correct_rules", skip_all)]
    pub(super) fn correct_rules(
        qs: &mut QueryServerWriteTransaction,
        live: &[Arc<EntrySealedCommitted>],
    ) -> Result<bool, OperationError> {
        let rules = Self::cached_rules(qs, |_| true);
        Self::correct_members(qs, &rules, Some(live))
    }

    /// Kubidm: take entries that aren't live out of a dynamic group.
    fn remove_members(
        qs: &mut QueryServerWriteTransaction,
        group: Uuid,
        members: &BTreeSet<Uuid>,
    ) -> Result<(), OperationError> {
        let filt = filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(group)));
        let mut work_set = qs.internal_search_writeable(&filt)?;
        for (_, d_group) in work_set.iter_mut() {
            for uuid in members {
                d_group.remove_ava(Attribute::DynMember, &PartialValue::Refer(*uuid));
            }
        }
        qs.internal_apply_writable(work_set)
            .inspect_err(|err| error!(?err, "Failed to commit dyngroup set"))
    }

    /// Kubidm: evaluate `rules` again, for the entries `live`, or for those that a search finds.
    /// Returns whether any members were wrong.
    fn correct_members(
        qs: &mut QueryServerWriteTransaction,
        rules: &[MembershipRule],
        live: Option<&[Arc<EntrySealedCommitted>]>,
    ) -> Result<bool, OperationError> {
        let mut affected_uuids = BTreeSet::new();
        let groups = Self::rule_groups(qs, rules)?;
        for rule in rules {
            let Some(group) = groups.get(&rule.group) else {
                continue;
            };
            let mut candidates = group
                .get_ava_refer(Attribute::DynMember)
                .cloned()
                .unwrap_or_default();
            let found;
            let entries = match live {
                Some(live) => live,
                None => {
                    candidates.extend(
                        qs.internal_search(rule.filter.clone())?
                            .iter()
                            .map(|entry| entry.get_uuid()),
                    );
                    found = Self::live_entries(qs, &candidates)?;
                    found.as_slice()
                }
            };
            let mut moved = Self::assert_rule(qs, rule, group, entries, true)?;
            // An entry in the recycle bin that is still listed would be a member again if it is
            // revived, whether it matches the rule or not.
            for entry in entries {
                candidates.remove(&entry.get_uuid());
            }
            if !candidates.is_empty() {
                Self::remove_members(qs, rule.group, &candidates)?;
                warn!(
                    dyngroup_id = %group.get_display_id(),
                    dg_uuid = %rule.group,
                    uuids = ?candidates,
                    "A dynamic group listed entries that are not live. They had no access through it."
                );
                moved.left.append(&mut candidates);
            }
            if moved.joined.is_empty() && moved.left.is_empty() {
                continue;
            }
            let named = |uuids: &BTreeSet<Uuid>| -> Vec<String> {
                entries
                    .iter()
                    .filter(|entry| uuids.contains(&entry.get_uuid()))
                    .take(MAX_LOGGED_ENTRIES)
                    .map(|entry| format!("{} ({})", entry.get_display_id(), entry.get_uuid()))
                    .collect()
            };
            warn!(
                dyngroup_id = %group.get_display_id(),
                dg_uuid = %rule.group,
                joined_count = moved.joined.len(),
                left_count = moved.left.len(),
                joined = ?named(&moved.joined),
                left = ?named(&moved.left),
                "Corrected the members of a dynamic group that did not follow its rule. At most {MAX_LOGGED_ENTRIES} entries are listed for each direction."
            );
            affected_uuids.extend(moved.joined);
            affected_uuids.extend(moved.left);
        }
        if affected_uuids.is_empty() {
            return Ok(false);
        }
        apply_memberof(qs, affected_uuids).map(|()| true)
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

        let n_dyn_groups: Vec<&Entry<_, _>> = cand
            .iter()
            .filter(|entry| {
                entry.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into())
            })
            .collect();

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
            // Kubidm: a dynamic group can be a member of another one, but not of itself.
            let matches: Vec<_> = cand
                .iter()
                .filter_map(|e| {
                    if e.get_uuid() != *dg_uuid && e.entry_match_no_index(&dg_filter_valid) {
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

        // Kubidm: a new entry can be the one that a rule refers to.
        if qs.is_replication_apply()
            || dyn_groups
                .references
                .values()
                .any(|references| references.values().any(Option::is_none))
        {
            Self::follow_references(qs, &mut affected_uuids, &ident_internal, dyn_groups)?;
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

        let n_dyn_groups: Vec<&Entry<_, _>> = cand
            .iter()
            .filter(|entry| {
                entry.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into())
            })
            .collect();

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

            // Kubidm: a dynamic group can be a member of another one, but not of itself. Upstream
            // left it out here, so it never followed a change.
            let matches: Vec<_> = pre_cand
                .iter()
                .zip(cand.iter())
                .filter(|(_, post)| post.get_uuid() != *dg_uuid)
                .filter_map(|(pre, post)| {
                    // Kubidm: a recycled entry is in no group, so a revive adds it again.
                    let matches = |entry: &EntrySealedCommitted| {
                        entry.mask_recycled_ts().is_some()
                            && entry.entry_match_no_index(&dg_filter_valid)
                    };
                    let pre_t = matches(pre);
                    let post_t = matches(post);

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

        // Kubidm: a rename, a revive or a replicated change can decide what a rule refers to.
        let resolves_anew = qs.is_replication_apply()
            || pre_cand.iter().zip(cand.iter()).any(|(pre, post)| {
                pre.mask_recycled_ts().is_some() != post.mask_recycled_ts().is_some()
                    || pre.get_ava_set(Attribute::Name) != post.get_ava_set(Attribute::Name)
                    || pre.get_ava_set(Attribute::Spn) != post.get_ava_set(Attribute::Spn)
            });
        if resolves_anew {
            Self::follow_references(qs, &mut affected_uuids, &ident_internal, dyn_groups)?;
        }

        trace!(?affected_uuids);

        Ok(affected_uuids)
    }

    /// Kubidm: refint takes the deleted entries out of the groups for us. What is left are the
    /// rules that refer to a deleted entry. Returns the entries whose memberof must be
    /// recomputed.
    #[instrument(level = "debug", name = "dyngroup::post_delete", skip_all)]
    pub(super) fn post_delete(
        qs: &mut QueryServerWriteTransaction,
    ) -> Result<BTreeSet<Uuid>, OperationError> {
        let mut affected_uuids = BTreeSet::new();
        if qs.get_phase() < ServerPhase::SchemaReady
            || qs.get_dyngroup_cache().references.is_empty()
        {
            return Ok(affected_uuids);
        }
        // Nothing below reads the cache of the transaction.
        let mut dyn_groups = std::mem::take(qs.get_dyngroup_cache());
        let followed = Self::follow_references(
            qs,
            &mut affected_uuids,
            &Identity::from_internal(),
            &mut dyn_groups,
        );
        *qs.get_dyngroup_cache() = dyn_groups;
        followed.map(|()| affected_uuids)
    }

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

        // By deleting the nested group.
        add_member(&mut server_txn, UUID_FOLLOW_NESTED, UUID_FOLLOW_PERSON);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        server_txn
            .internal_delete_uuid(UUID_FOLLOW_NESTED)
            .expect("delete");
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, false);
        server_txn.commit().expect("commit");
    }

    /// Kubidm: no one is in the dynamic groups that name `follow_a`, or build on one that does.
    #[track_caller]
    fn assert_no_followers(server_txn: &mut QueryServerWriteTransaction) {
        for group in [UUID_FOLLOW_DYN, UUID_FOLLOW_CHAIN, UUID_FOLLOW_WITHOUT] {
            for member in [UUID_FOLLOW_PERSON, UUID_FOLLOW_OTHER] {
                assert!(!is_in(server_txn, member, group), "{member} {group}");
            }
            assert!(server_txn
                .internal_search_uuid(group)
                .expect("group")
                .get_ava_refer(Attribute::DynMember)
                .is_none());
        }
    }

    /// Kubidm: a rule that names a deleted group matches nobody, also where it excludes the
    /// group, and also for who was in the group through nesting.
    #[qs_test]
    async fn test_dyngroup_follows_delete(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let mut server_txn = server.write(ct).await.unwrap();
        follow_setup(&mut server_txn);
        add_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_NESTED);
        add_member(&mut server_txn, UUID_FOLLOW_NESTED, UUID_FOLLOW_PERSON);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        assert_follows(&mut server_txn, UUID_FOLLOW_OTHER, false);
        server_txn.commit().expect("commit");

        let mut server_txn = server.write(ct).await.unwrap();
        server_txn
            .internal_delete_uuid(UUID_FOLLOW_A)
            .expect("delete");
        assert_no_followers(&mut server_txn);

        // Nor does anyone join later.
        let late = Uuid::new_v4();
        server_txn
            .internal_create(vec![rule_person("follow_late", late)])
            .expect("create");
        assert!(!is_in(&mut server_txn, late, UUID_FOLLOW_WITHOUT));
        server_txn.commit().expect("commit");

        // A revive brings the group back, with the members that it still lists.
        let mut server_txn = server.write(ct).await.unwrap();
        server_txn
            .internal_revive_uuid(UUID_FOLLOW_A)
            .expect("revive");
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        assert_follows(&mut server_txn, UUID_FOLLOW_OTHER, false);
        server_txn.commit().expect("commit");
    }

    /// Kubidm: a rule with a reference that doesn't resolve matches nobody, in particular not
    /// the people whom it excludes.
    #[qs_test]
    async fn test_dyngroup_unresolved_reference(server: &QueryServer) {
        let ct = duration_from_epoch_now();
        let rename =
            |name: &str| ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname(name));
        let by_uuid = Uuid::new_v4();
        let either = Uuid::new_v4();

        let mut server_txn = server.write(ct).await.unwrap();
        follow_setup(&mut server_txn);
        add_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_PERSON);
        server_txn
            .internal_create(vec![
                follow_dyngroup(
                    "follow_by_uuid",
                    by_uuid,
                    &format!(
                        r#"{{"and":[{{"eq":["class","person"]}},{{"andnot":{{"eq":["memberof","{UUID_FOLLOW_A}"]}}}}]}}"#
                    ),
                ),
                follow_dyngroup(
                    "follow_either",
                    either,
                    r#"{"or":[{"eq":["name","follow_other"]},{"eq":["memberof","follow_a"]}]}"#,
                ),
            ])
            .expect("create");
        server_txn.commit().expect("commit");

        // The rename takes effect in its own transaction, and a start doesn't change that. The
        // rule that names the group by its UUID is not concerned.
        let mut server_txn = server.write(ct).await.unwrap();
        server_txn
            .internal_modify_uuid(UUID_FOLLOW_A, &rename("follow_renamed"))
            .expect("rename");
        for start in [false, true] {
            if start {
                server_txn.set_phase_bootstrap();
                server_txn.commit().expect("commit");
                server
                    .initialise_helper(ct, DOMAIN_TGT_LEVEL)
                    .await
                    .expect("start");
                server_txn = server.write(ct).await.unwrap();
            }
            assert_no_followers(&mut server_txn);
            for member in [UUID_FOLLOW_PERSON, UUID_FOLLOW_OTHER] {
                assert!(!is_in(&mut server_txn, member, either));
            }
            assert!(!is_in(&mut server_txn, UUID_FOLLOW_PERSON, by_uuid));
            assert!(is_in(&mut server_txn, UUID_FOLLOW_OTHER, by_uuid));
        }

        // The rules work again once the name resolves.
        server_txn
            .internal_modify_uuid(UUID_FOLLOW_A, &rename("follow_a"))
            .expect("rename");
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        assert_follows(&mut server_txn, UUID_FOLLOW_OTHER, false);
        for member in [UUID_FOLLOW_PERSON, UUID_FOLLOW_OTHER] {
            assert!(is_in(&mut server_txn, member, either));
        }

        // A literal UUID has to exist too.
        server_txn
            .internal_delete_uuid(UUID_FOLLOW_A)
            .expect("delete");
        assert!(!is_in(&mut server_txn, UUID_FOLLOW_PERSON, by_uuid));
        assert!(!is_in(&mut server_txn, UUID_FOLLOW_OTHER, by_uuid));

        // A rule can be written before the group that it names.
        let early = Uuid::new_v4();
        server_txn
            .internal_create(vec![follow_dyngroup(
                "follow_early",
                early,
                r#"{"and":[{"eq":["class","person"]},{"andnot":{"eq":["memberof","follow_late"]}}]}"#,
            )])
            .expect("create");
        assert!(!is_in(&mut server_txn, UUID_FOLLOW_OTHER, early));
        let mut late = follow_group("follow_late", Uuid::new_v4());
        late.add_ava(Attribute::Member, Value::ReferN(UUID_FOLLOW_PERSON));
        server_txn.internal_create(vec![late]).expect("create");
        assert!(!is_in(&mut server_txn, UUID_FOLLOW_PERSON, early));
        assert!(is_in(&mut server_txn, UUID_FOLLOW_OTHER, early));
        server_txn.commit().expect("commit");
    }

    /// Kubidm: a revived person is in the dynamic groups that they match, built-in ones too,
    /// through the rule only. Before, a static member kept them there for good.
    #[qs_test]
    async fn test_dyngroup_revive_restores_no_static_member(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        follow_setup(&mut server_txn);
        add_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_PERSON);
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);

        server_txn
            .internal_delete_uuid(UUID_FOLLOW_PERSON)
            .expect("delete");
        server_txn
            .internal_revive_uuid(UUID_FOLLOW_PERSON)
            .expect("revive");
        assert_follows(&mut server_txn, UUID_FOLLOW_PERSON, true);
        for group in [
            UUID_FOLLOW_DYN,
            UUID_FOLLOW_CHAIN,
            UUID_IDM_ALL_PERSONS,
            UUID_IDM_ALL_ACCOUNTS,
        ] {
            assert!(is_in(&mut server_txn, UUID_FOLLOW_PERSON, group), "{group}");
            assert!(!server_txn
                .internal_search_uuid(group)
                .expect("group")
                .attribute_equality(Attribute::Member, &PartialValue::Refer(UUID_FOLLOW_PERSON)));
        }

        // So the access still ends.
        remove_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_PERSON);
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
        *server_txn.get_dyngroup_cache() = Default::default();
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

    /// Kubidm: older versions could search the wrong members for a rule with a "not". The first
    /// start of a version that does not corrects them, also if no rule refers to membership.
    #[qs_test]
    async fn test_dyngroup_start_corrects_searched_members(server: &QueryServer) {
        const NOT_NOT: Uuid = uuid::uuid!("7b0dca3f-0a4e-4a5c-9a43-6f2f6b0c51d1");
        const NO_NOT: Uuid = uuid::uuid!("7b0dca3f-0a4e-4a5c-9a43-6f2f6b0c51d2");
        let ct = duration_from_epoch_now();
        let mut server_txn = server.write(ct).await.unwrap();
        follow_setup(&mut server_txn);
        let named = r#"{"eq":["name","follow_person"]}"#;
        let not_not =
            format!(r#"{{"and":[{{"eq":["class","person"]}},{{"andnot":{{"andnot":{named}}}}}]}}"#);
        server_txn
            .internal_create(vec![
                follow_dyngroup("not_not", NOT_NOT, &not_not),
                follow_dyngroup("no_not", NO_NOT, named),
            ])
            .expect("create");
        for group in [NOT_NOT, NO_NOT] {
            assert!(is_in(&mut server_txn, UUID_FOLLOW_PERSON, group));
            assert!(!is_in(&mut server_txn, UUID_FOLLOW_OTHER, group));
        }
        server_txn.commit().expect("commit");

        // What an older version could have searched: everybody but who matches.
        let mut server_txn = server.write(ct).await.unwrap();
        let mut groups = server_txn
            .internal_search_writeable(&filter!(f_or!([
                f_eq(Attribute::Uuid, PartialValue::Uuid(NOT_NOT)),
                f_eq(Attribute::Uuid, PartialValue::Uuid(NO_NOT))
            ])))
            .expect("search");
        for (_, group) in groups.iter_mut() {
            group.purge_ava(Attribute::DynMember);
            group.add_ava(Attribute::DynMember, Value::ReferN(UUID_FOLLOW_OTHER));
        }
        server_txn.internal_apply_writable(groups).expect("apply");
        crate::plugins::memberof::apply_memberof(
            &mut server_txn,
            std::collections::BTreeSet::from([UUID_FOLLOW_PERSON, UUID_FOLLOW_OTHER]),
        )
        .expect("memberof");
        for group in [NOT_NOT, NO_NOT] {
            assert!(!is_in(&mut server_txn, UUID_FOLLOW_PERSON, group));
            assert!(is_in(&mut server_txn, UUID_FOLLOW_OTHER, group));
        }
        // The next start begins here.
        server_txn.set_phase_bootstrap();
        server_txn.commit().expect("commit");

        server
            .initialise_helper(ct, DOMAIN_TGT_LEVEL)
            .await
            .expect("start");
        let mut server_txn = server.write(ct).await.unwrap();
        assert!(is_in(&mut server_txn, UUID_FOLLOW_PERSON, NOT_NOT));
        assert!(!is_in(&mut server_txn, UUID_FOLLOW_OTHER, NOT_NOT));
        // A rule without a "not" was always searched right, so a start doesn't spend time on it.
        assert!(is_in(&mut server_txn, UUID_FOLLOW_OTHER, NO_NOT));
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

    /// Kubidm: two rules that contradict each other end after a few rounds too, whatever the
    /// number of other rules on membership.
    #[qs_test]
    async fn test_dyngroup_contradicting_rules_end(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        follow_setup(&mut server_txn);
        // A chain of rules, each on the one before it, is followed to its end.
        let mut previous = "follow_a".to_string();
        let mut last = UUID_FOLLOW_A;
        for i in 0..10 {
            let name = format!("follow_depth_{i}");
            last = Uuid::new_v4();
            server_txn
                .internal_create(vec![follow_dyngroup(
                    &name,
                    last,
                    &format!(r#"{{"eq":["memberof","{previous}"]}}"#),
                )])
                .expect("create");
            previous = name;
        }
        add_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_PERSON);
        assert!(is_in(&mut server_txn, UUID_FOLLOW_PERSON, last));

        // `follow_chain` has the persons in `follow_dyn`, which now has those not in it.
        server_txn
            .internal_modify_uuid(
                UUID_FOLLOW_DYN,
                &ModifyList::new_purge_and_set(
                    Attribute::DynGroupFilter,
                    Value::new_json_filter_s(
                        r#"{"and":[{"eq":["class","person"]},{"andnot":{"eq":["memberof","follow_chain"]}}]}"#,
                    )
                    .expect("rule"),
                ),
            )
            .expect("an internal rule change was refused");
        for group in [UUID_FOLLOW_DYN, UUID_FOLLOW_CHAIN] {
            assert!(!is_in(&mut server_txn, UUID_FOLLOW_OTHER, group));
        }

        // The rules that are not part of it are not affected.
        remove_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_PERSON);
        assert!(!is_in(&mut server_txn, UUID_FOLLOW_PERSON, last));
        add_member(&mut server_txn, UUID_FOLLOW_A, UUID_FOLLOW_PERSON);
        assert!(is_in(&mut server_txn, UUID_FOLLOW_PERSON, last));
        server_txn.commit().expect("commit");
    }
}
