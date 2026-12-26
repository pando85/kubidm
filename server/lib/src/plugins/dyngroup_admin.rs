//! Kubidm: safety rules for administrator-managed rule-based (dynamic) groups, see
//! `server::access::protected::is_admin_dyngroup`. These rules apply to changes made by a
//! user (or a sync account): internal operations, such as migrations, are trusted.
//!
//! - A rule may only refer to directory attributes that do not hold secrets or credentials,
//!   or to administrator-defined schema attributes. The rule is evaluated with internal
//!   rights, so an unrestricted rule would let its author probe attributes they can't read.
//! - The author of a rule must be able to read every attribute it refers to, checked with
//!   the search access controls, on every entry the rule matches and on every account and
//!   group the author can look up that holds one of those attributes. Otherwise the membership the rule produces would reveal values of attributes
//!   the author can't read. This is checked when a rule is written: stored rules keep
//!   working when the author later loses read access.
//! - Members come from the rule only: `member` can't be set on these groups.
//! - At most [MAX_ADMIN_DYNGROUPS] of them may exist, because every change re-evaluates
//!   every rule.
//! - A rule has at most [MAX_RULE_TERMS] terms, for the same reason.
//! - They may never be members (directly or through nesting) of a built-in group, so a
//!   rule can never grant a built-in privilege.
//! - A rule can't depend on the membership that it produces: it may not refer, through
//!   `memberof` or `directmemberof`, to its own group, to a group that contains it, or to
//!   another dynamic group that depends on it. The members of such a group would depend on
//!   the order of past changes, and could stay after they no longer qualify.
//! - A group that a rule refers to by name can't be renamed, and a group that a rule refers
//!   to can't be deleted. Whoever took the freed name would decide the members of the
//!   dynamic group.
//! - For the same reason a new rule can refer by name only to a group that exists. People can
//!   rename themselves, so a rule refers to anything else by UUID.
//!
//! The rules on built-in groups and on self-dependence are about how groups relate, so they
//! are checked on the change that relates them: a change is refused when it adds such a relation. A relation that is already
//! stored (written by an earlier version, or received by replication) never blocks changes that
//! have nothing to do with it. Such a group has no members until the relation ends, see
//! `plugins::dyngroup_blocked`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::filter::FilterValid;
use crate::plugins::dyngroup_blocked::{explain_steps, steps_groups, Reason};
use crate::plugins::{dyngroup::DynGroup, Plugin};
use crate::prelude::*;
use crate::schema::SchemaTransaction;
use crate::server::access::protected::is_admin_dyngroup;
use crate::server::access::AccessControlsTransaction;

/// The most administrator-managed dynamic groups a domain may hold.
pub(crate) const MAX_ADMIN_DYNGROUPS: usize = 100;

/// The most terms (comparisons and the operators that combine them) one rule may have. Every
/// changed entry is compared with every rule, so this and [MAX_ADMIN_DYNGROUPS] bound the
/// work that rules add to a write. It is 4 times what a search by a user may have
/// (`DEFAULT_LIMIT_FILTER_MAX_ELEMENTS`), enough to list more than 100 names in a rule.
pub(crate) const MAX_RULE_TERMS: usize = 128;

/// The most dynamic groups that the refusal of a rename or a delete names.
const MAX_NAMED_RULES: usize = 10;

/// The directory attributes a rule may refer to, besides administrator-defined schema
/// attributes.
const RULE_ATTRIBUTES: &[Attribute] = &[
    Attribute::Class,
    Attribute::Name,
    Attribute::Spn,
    Attribute::Uuid,
    Attribute::DisplayName,
    Attribute::Description,
    Attribute::Mail,
    Attribute::MemberOf,
    Attribute::DirectMemberOf,
    Attribute::GidNumber,
    Attribute::LoginShell,
    Attribute::AccountExpire,
    Attribute::AccountValidFrom,
    Attribute::EntryManagedBy,
];

pub struct DynGroupAdmin {}

pub(super) fn entry_is_admin_dyngroup<VALID, STATE>(
    entry: &Entry<VALID, STATE>,
    uuid: Option<Uuid>,
) -> bool {
    entry
        .get_ava_as_iutf8(Attribute::Class)
        .is_some_and(|classes| is_admin_dyngroup(classes, uuid))
}

fn rule_error(message: String) -> OperationError {
    admin_warn!(%message, "refusing a dynamic group change");
    OperationError::InvalidAttribute(message)
}

fn rule_terms(filter: &ProtoFilter) -> usize {
    match filter {
        ProtoFilter::Eq(..)
        | ProtoFilter::Cnt(..)
        | ProtoFilter::Pres(_)
        | ProtoFilter::SelfUuid => 1,
        ProtoFilter::Or(filters) | ProtoFilter::And(filters) => {
            1 + filters.iter().map(rule_terms).sum::<usize>()
        }
        ProtoFilter::AndNot(filter) => 1 + rule_terms(filter),
    }
}

/// Check that a rule refers only to attributes a rule may use.
fn validate_rule(
    qs: &mut QueryServerWriteTransaction,
    filter: &ProtoFilter,
) -> Result<(), OperationError> {
    match filter {
        // Being in any group includes the group of this rule: it would depend on itself.
        ProtoFilter::Pres(attr)
            if matches!(
                Attribute::from(attr.as_str()),
                Attribute::MemberOf | Attribute::DirectMemberOf
            ) =>
        {
            Err(rule_error(format!(
                "a dynamic group rule can't test whether {attr} is present: name the group"
            )))
        }
        ProtoFilter::Eq(attr, _) | ProtoFilter::Cnt(attr, _) | ProtoFilter::Pres(attr) => {
            let attr = Attribute::from(attr.as_str());
            let allowed = RULE_ATTRIBUTES.contains(&attr)
                || qs
                    .get_schema()
                    .get_attributes()
                    .get(&attr)
                    .is_some_and(|schema| schema.uuid >= DYNAMIC_RANGE_MINIMUM_UUID);
            if allowed {
                Ok(())
            } else {
                Err(rule_error(format!(
                    "a dynamic group rule can't refer to the attribute {attr}"
                )))
            }
        }
        ProtoFilter::Or(filters) | ProtoFilter::And(filters) => filters
            .iter()
            .try_for_each(|filter| validate_rule(qs, filter)),
        ProtoFilter::AndNot(filter) => validate_rule(qs, filter),
        ProtoFilter::SelfUuid => Ok(()),
    }
}

/// Refuse a rule that refers to an attribute its author can't read.
///
/// The rule is evaluated with internal rights, and its membership is visible to its author,
/// so the author must be able to search with the rule themselves: the search access
/// controls, applied to a search with the rule as its filter, must release every entry the
/// rule matches now, and every account and group the author can look up (by `uuid`) that
/// holds a value for an attribute the rule refers to (other than `class`), since those can
/// come to match the rule later and their membership would show the result.
fn validate_rule_readable(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
    rule: &ProtoFilter,
) -> Result<(), OperationError> {
    let schema_error = |e: SchemaError| {
        admin_warn!(?e, "invalid dynamic group rule");
        OperationError::SchemaViolation(e)
    };
    // The same conversion the dyngroup plugin uses to evaluate the rule.
    let ident_internal = Identity::from_internal();
    let rule_valid: Filter<FilterValid> = Filter::from_rw(&ident_internal, rule, qs)?
        .validate(qs.get_schema())
        .map_err(schema_error)?;

    let uuid_valid: Filter<FilterValid> = filter!(f_pres(Attribute::Uuid))
        .validate(qs.get_schema())
        .map_err(schema_error)?;

    // The entries the rule matches now.
    let rule_f = Filter::from_rw(&ident_internal, rule, qs)?;
    let mut candidates = qs.internal_search(rule_f)?;
    let matched: BTreeSet<Uuid> = candidates.iter().map(|entry| entry.get_uuid()).collect();
    // The accounts and groups the author can look up and that hold a value the rule could
    // reveal: they can come to match it later. Every entry has a class, so it alone
    // doesn't make an entry a candidate.
    let held: Vec<_> = rule_valid
        .get_attr_set()
        .into_iter()
        .filter(|attr| *attr != Attribute::Class)
        .map(f_pres)
        .collect();
    let accounts_and_groups = if held.is_empty() {
        Vec::new()
    } else {
        qs.internal_search(filter!(f_and!([
            f_or!([
                f_eq(Attribute::Class, EntryClass::Account.into()),
                f_eq(Attribute::Class, EntryClass::Group.into()),
            ]),
            f_or(held)
        ])))?
        .into_iter()
        .filter(|entry| !matched.contains(&entry.get_uuid()))
        .collect()
    };
    candidates.extend(qs.get_accesscontrols().filter_entries(
        ident,
        &uuid_valid,
        accounts_and_groups,
    )?);
    let candidates_len = candidates.len();

    let released =
        qs.get_accesscontrols()
            .filter_entries(ident, &rule_valid, candidates.clone())?;
    if released.len() == candidates_len {
        return Ok(());
    }

    // Name the attributes, never the entries: the author may not be allowed to see them.
    let released: BTreeSet<Uuid> = released.iter().map(|entry| entry.get_uuid()).collect();
    let refused: Vec<_> = candidates
        .into_iter()
        .filter(|entry| !released.contains(&entry.get_uuid()))
        .collect();
    let mut unreadable = Vec::new();
    for attr in rule_valid.get_attr_set() {
        let attr_f = filter!(f_pres(attr.clone()))
            .validate(qs.get_schema())
            .map_err(schema_error)?;
        let readable = qs
            .get_accesscontrols()
            .filter_entries(ident, &attr_f, refused.clone())?;
        if readable.len() != refused.len() {
            unreadable.push(attr.to_string());
        }
    }
    let attributes = if unreadable.is_empty() {
        // The entries themselves are hidden from the author.
        "the attributes it refers to".to_string()
    } else {
        format!("the attribute(s) {}", unreadable.join(", "))
    };
    Err(rule_error(format!(
        "a dynamic group rule can only refer to attributes you can read on every entry it may match: you can't read {attributes} on {} entries",
        refused.len()
    )))
}

/// Validate an administrator-managed dynamic group as a user leaves it. `before` is the
/// entry before a modification, `None` on create: values it already held stay valid.
fn validate_entry<VALID, STATE>(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
    entry: &Entry<VALID, STATE>,
    before: Option<&EntrySealedCommitted>,
) -> Result<(), OperationError> {
    let empty = BTreeSet::new();
    let members = entry.get_ava_refer(Attribute::Member).unwrap_or(&empty);
    let members_before = before
        .and_then(|before| before.get_ava_refer(Attribute::Member))
        .unwrap_or(&empty);
    if !members.is_subset(members_before) {
        return Err(rule_error(
            "the members of a dynamic group come from its rule: member can't be set".to_string(),
        ));
    }

    let rule = entry.get_ava_single_protofilter(Attribute::DynGroupFilter);
    let rule_before =
        before.and_then(|before| before.get_ava_single_protofilter(Attribute::DynGroupFilter));
    match rule {
        Some(rule) if Some(rule) != rule_before => {
            let terms = rule_terms(rule);
            if terms > MAX_RULE_TERMS {
                return Err(rule_error(format!(
                    "a dynamic group rule can have at most {MAX_RULE_TERMS} terms: this one has {terms}"
                )));
            }
            validate_rule(qs, rule)?;
            validate_rule_readable(qs, ident, rule)
        }
        _ => Ok(()),
    }
}

fn count_admin_dyngroups(qs: &mut QueryServerWriteTransaction) -> Result<usize, OperationError> {
    let filter = filter!(f_eq(Attribute::Class, EntryClass::DynGroup.into()));
    Ok(qs
        .internal_search(filter)?
        .iter()
        .filter(|entry| entry_is_admin_dyngroup(entry.as_ref(), Some(entry.get_uuid())))
        .count())
}

/// An administrator-managed dynamic group, as far as its relations to other groups matter.
#[derive(Clone)]
pub(crate) struct AdminDynGroup {
    pub(super) uuid: Uuid,
    pub(super) display_id: String,
    /// The groups it is in, directly or through nesting.
    pub(super) memberof: BTreeSet<Uuid>,
    /// The groups its rule refers to with `memberof`.
    pub(super) refers: BTreeSet<Uuid>,
    /// The groups its rule refers to with `directmemberof`.
    pub(super) refers_direct: BTreeSet<Uuid>,
}

impl AdminDynGroup {
    /// Whether the members of `other` can decide the members of this group.
    pub(super) fn depends_on(&self, other: &AdminDynGroup) -> bool {
        self.refers.contains(&other.uuid)
            || self.refers_direct.contains(&other.uuid)
            || !self.refers.is_disjoint(&other.memberof)
    }

    /// The built-in group that this group is in, if any.
    fn builtin_parent(&self) -> Option<Uuid> {
        self.memberof
            .iter()
            .copied()
            .find(|group| *group < DYNAMIC_RANGE_MINIMUM_UUID)
    }
}

/// Collect the groups that a rule refers to by membership.
fn collect_references<'a>(
    qs: &mut impl QueryServerTransaction<'a>,
    rule: &ProtoFilter,
    group: &mut AdminDynGroup,
) -> Result<(), OperationError> {
    match rule {
        ProtoFilter::Eq(attr, value) | ProtoFilter::Cnt(attr, value) => {
            let attr = Attribute::from(attr.as_str());
            if matches!(attr, Attribute::MemberOf | Attribute::DirectMemberOf) {
                if let PartialValue::Refer(uuid) = qs.clone_partialvalue(&attr, value)? {
                    if attr == Attribute::MemberOf {
                        group.refers.insert(uuid);
                    } else {
                        group.refers_direct.insert(uuid);
                    }
                }
            }
            Ok(())
        }
        ProtoFilter::Or(filters) | ProtoFilter::And(filters) => filters
            .iter()
            .try_for_each(|filter| collect_references(qs, filter, group)),
        ProtoFilter::AndNot(filter) => collect_references(qs, filter, group),
        ProtoFilter::Pres(_) | ProtoFilter::SelfUuid => Ok(()),
    }
}

pub(crate) fn load_admin_dyngroups<'a>(
    qs: &mut impl QueryServerTransaction<'a>,
) -> Result<Vec<AdminDynGroup>, OperationError> {
    let filter = filter!(f_eq(Attribute::Class, EntryClass::DynGroup.into()));
    let mut groups = Vec::new();
    for entry in qs.internal_search(filter)?.iter() {
        if !entry_is_admin_dyngroup(entry.as_ref(), Some(entry.get_uuid())) {
            continue;
        }
        let mut group = AdminDynGroup {
            uuid: entry.get_uuid(),
            display_id: entry.get_display_id(),
            memberof: entry
                .get_ava_refer(Attribute::MemberOf)
                .cloned()
                .unwrap_or_default(),
            refers: BTreeSet::new(),
            refers_direct: BTreeSet::new(),
        };
        if let Some(rule) = entry.get_ava_single_protofilter(Attribute::DynGroupFilter) {
            collect_references(qs, rule, &mut group)?;
        }
        groups.push(group);
    }
    Ok(groups)
}

/// Whether the rule of `start` depends, directly or through others of `groups`, on the
/// membership that it produces.
fn is_self_dependent(groups: &[AdminDynGroup], start: &AdminDynGroup) -> bool {
    let mut seen = BTreeSet::new();
    let mut stack = vec![start];
    while let Some(group) = stack.pop() {
        for next in groups.iter().filter(|next| group.depends_on(next)) {
            if next.uuid == start.uuid {
                return true;
            }
            if seen.insert(next.uuid) {
                stack.push(next);
            }
        }
    }
    false
}

/// The groups for which [is_self_dependent] holds.
pub(crate) fn self_dependent(groups: &[AdminDynGroup]) -> BTreeSet<Uuid> {
    groups
        .iter()
        .filter(|group| is_self_dependent(groups, group))
        .map(|group| group.uuid)
        .collect()
}

fn builtin_error(group: &AdminDynGroup, builtin: Uuid) -> OperationError {
    rule_error(format!(
        "the dynamic group {} can't be a member of the built-in group {builtin}",
        group.display_id
    ))
}

fn self_dependent_error() -> OperationError {
    rule_error(
        "the rule of a dynamic group can't depend on its own membership, directly or through other groups"
            .to_string(),
    )
}

/// Refuse a change after which the rules `looped` depend on themselves. The error says why, because
/// whoever changes a description doesn't expect this. If `ident` can't read one of the groups and
/// rules on the way, only the log has that.
fn refuse_loops(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
    looped: &BTreeMap<Uuid, Reason>,
) -> Result<(), OperationError> {
    let Some(steps) = looped.values().find_map(|reason| match reason {
        Reason::SelfDependent(steps) => Some(steps),
        Reason::Builtin(_) | Reason::Excludes(_) => None,
    }) else {
        return Ok(());
    };
    let terms: Vec<_> = steps_groups(steps)
        .into_iter()
        .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)))
        .collect();
    if terms.is_empty() {
        return Err(self_dependent_error());
    }
    let (rules, lists): (Vec<_>, Vec<_>) = qs
        .internal_search(filter!(f_or(terms)))?
        .into_iter()
        .partition(|group| {
            group.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into())
        });
    let all: BTreeMap<Uuid, String> = rules
        .iter()
        .chain(&lists)
        .map(|group| (group.get_uuid(), group.get_display_id()))
        .collect();
    let mut readable = BTreeSet::new();
    for (groups, attr) in [
        (rules, Attribute::DynGroupFilter),
        (lists, Attribute::Member),
    ] {
        let read_f = filter!(f_and(vec![f_pres(Attribute::Name), f_pres(attr)]))
            .validate(qs.get_schema())
            .map_err(OperationError::SchemaViolation)?;
        for group in qs
            .get_accesscontrols()
            .filter_entries(ident, &read_f, groups)?
        {
            readable.insert(group.get_uuid());
        }
    }
    let why = explain_steps(steps, &|uuid| {
        all.get(&uuid).cloned().unwrap_or_else(|| uuid.to_string())
    });
    if !steps_groups(steps)
        .iter()
        .all(|uuid| readable.contains(uuid))
    {
        admin_warn!(%ident, %why, "refusing a change after which the rule of a dynamic group would depend on its own membership");
        return Err(rule_error(
            "after this change, the rule of a dynamic group would depend on its own membership. Ask an administrator: the log of the server says why"
                .to_string(),
        ));
    }
    Err(rule_error(format!(
        "after this change, the rule of a dynamic group would depend on its own membership: {why}. Change one of these first"
    )))
}

fn members_of(entry: &EntrySealedCommitted) -> BTreeSet<Uuid> {
    entry
        .get_ava_refer(Attribute::Member)
        .cloned()
        .unwrap_or_default()
}

/// Refuse a change that puts an administrator-managed dynamic group in a built-in group, or
/// that makes a rule depend on the membership it produces. Called after the membership
/// plugin has updated `memberof`. `changes` holds the changed groups, before (`None` when
/// created) and after the change.
fn check_relations(
    qs: &mut QueryServerWriteTransaction,
    changes: &[(Option<&EntrySealedCommitted>, &EntrySealedCommitted)],
) -> Result<(), OperationError> {
    let groups = load_admin_dyngroups(qs)?;
    if groups.is_empty() {
        return Ok(());
    }
    let self_dependent = self_dependent(&groups);

    for (before, after) in changes {
        let uuid = after.get_uuid();

        // A new rule, for a group that is already in such a relation.
        let rule = after.get_ava_single_protofilter(Attribute::DynGroupFilter);
        let rule_before =
            before.and_then(|before| before.get_ava_single_protofilter(Attribute::DynGroupFilter));
        if rule != rule_before {
            if let Some(group) = groups.iter().find(|group| group.uuid == uuid) {
                if let Some(builtin) = group.builtin_parent() {
                    return Err(builtin_error(group, builtin));
                }
                if self_dependent.contains(&uuid) {
                    return Err(self_dependent_error());
                }
            }
        }

        // The dynamic groups that the new members of this group bring into it, and every
        // group they are now in because of that.
        let mut added = members_of(after);
        if let Some(before) = before {
            for member in members_of(before) {
                added.remove(&member);
            }
        }
        let mut within = after
            .get_ava_refer(Attribute::MemberOf)
            .cloned()
            .unwrap_or_default();
        within.insert(uuid);
        for group in groups
            .iter()
            .filter(|group| added.contains(&group.uuid) || !group.memberof.is_disjoint(&added))
        {
            if let Some(builtin) = within
                .iter()
                .find(|group| **group < DYNAMIC_RANGE_MINIMUM_UUID)
            {
                return Err(builtin_error(group, *builtin));
            }
            if self_dependent.contains(&group.uuid)
                && groups.iter().any(|other| {
                    self_dependent.contains(&other.uuid) && !other.refers.is_disjoint(&within)
                })
            {
                return Err(self_dependent_error());
            }
        }

        // Rules refer to groups by name: a rename can change what they refer to.
        let renamed = before.is_some_and(|before| {
            before.get_ava_single_iname(Attribute::Name)
                != after.get_ava_single_iname(Attribute::Name)
        });
        if renamed
            && groups.iter().any(|group| {
                self_dependent.contains(&group.uuid)
                    && (group.refers.contains(&uuid) || group.refers_direct.contains(&uuid))
            })
        {
            return Err(self_dependent_error());
        }
    }

    // Whatever remains was there before this change.
    for group in &groups {
        if let Some(builtin) = group.builtin_parent() {
            admin_warn!(
                group = %group.display_id, %builtin,
                "a dynamic group is a member of a built-in group: remove it from that group"
            );
        }
        if self_dependent.contains(&group.uuid) {
            admin_warn!(
                group = %group.display_id,
                "the rule of a dynamic group depends on its own membership: correct the rule"
            );
        }
    }
    Ok(())
}

/// Refuse a time-bounded grant of `member` on `group` that would create one of the relations
/// that [check_relations] refuses: grants are written with the internal identity.
pub(crate) fn check_time_bounded_grant(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
    group: &EntrySealedCommitted,
    member: Uuid,
) -> Result<(), OperationError> {
    let mut within = group
        .get_ava_refer(Attribute::MemberOf)
        .cloned()
        .unwrap_or_default();
    within.insert(group.get_uuid());

    // The relations as they are while the grant is active.
    let mut groups = load_admin_dyngroups(qs)?;
    let mut brought = BTreeSet::new();
    for dyngroup in groups
        .iter_mut()
        .filter(|dyngroup| dyngroup.uuid == member || dyngroup.memberof.contains(&member))
    {
        if let Some(builtin) = within
            .iter()
            .find(|group| **group < DYNAMIC_RANGE_MINIMUM_UUID)
        {
            return Err(builtin_error(dyngroup, *builtin));
        }
        dyngroup.memberof.extend(within.iter().copied());
        brought.insert(dyngroup.uuid);
    }
    if !brought.is_empty() && !brought.is_disjoint(&self_dependent(&groups)) {
        return Err(self_dependent_error());
    }
    // The same through a group that matches a rule because of the grant.
    let looped = DynGroup::loops_with(qs, member, group.get_uuid())?;
    refuse_loops(qs, ident, &looped)
}

/// Refuse a rule with a reference that doesn't resolve, or with the name of anything but a
/// group: [check_named_groups] keeps only the names of groups. The error is the same for
/// both, so that it doesn't tell whether a name exists.
fn validate_references(
    qs: &mut QueryServerWriteTransaction,
    rule: &ProtoFilter,
) -> Result<(), OperationError> {
    match rule {
        ProtoFilter::Eq(attr, value) | ProtoFilter::Cnt(attr, value) => {
            let attr = Attribute::from(attr.as_str());
            let Some(target) = DynGroup::resolve_reference(qs, &attr, value)? else {
                // Not a reference.
                return Ok(());
            };
            let valid = match target {
                Some(_) if Uuid::parse_str(value).is_ok() => true,
                Some(target) => qs.internal_exists(&filter!(f_and!([
                    f_eq(Attribute::Uuid, PartialValue::Uuid(target)),
                    f_eq(Attribute::Class, EntryClass::Group.into())
                ])))?,
                None => false,
            };
            if valid {
                Ok(())
            } else {
                Err(rule_error(format!(
                    "the dynamic group rule refers to \"{value}\" with {attr}, which is not an existing group: create the group first, or use the UUID to refer to an entry that is not a group"
                )))
            }
        }
        ProtoFilter::Or(rules) | ProtoFilter::And(rules) => rules
            .iter()
            .try_for_each(|rule| validate_references(qs, rule)),
        ProtoFilter::AndNot(rule) => validate_references(qs, rule),
        ProtoFilter::Pres(_) | ProtoFilter::SelfUuid => Ok(()),
    }
}

/// Whether `rule` refers to one of the groups `deleted`, or by name to one of `renamed`.
fn rule_names_group(
    qs: &mut QueryServerWriteTransaction,
    rule: &ProtoFilter,
    renamed: &BTreeSet<Uuid>,
    deleted: &BTreeSet<Uuid>,
) -> bool {
    match rule {
        ProtoFilter::Eq(attr, value) | ProtoFilter::Cnt(attr, value) => {
            let attr = Attribute::from(attr.as_str());
            // A term that can't be evaluated refers to nothing.
            let target = DynGroup::resolve_reference(qs, &attr, value)
                .ok()
                .flatten()
                .flatten();
            target.is_some_and(|target| {
                deleted.contains(&target)
                    || (renamed.contains(&target) && Uuid::parse_str(value).is_err())
            })
        }
        ProtoFilter::Or(rules) | ProtoFilter::And(rules) => rules
            .iter()
            .any(|rule| rule_names_group(qs, rule, renamed, deleted)),
        ProtoFilter::AndNot(rule) => rule_names_group(qs, rule, renamed, deleted),
        ProtoFilter::Pres(_) | ProtoFilter::SelfUuid => false,
    }
}

/// Refuse to rename the groups `renamed` or to delete the groups `deleted` while the rule of an
/// administrator-managed dynamic group, that is not deleted too, refers to them.
fn check_named_groups(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
    renamed: &BTreeSet<Uuid>,
    deleted: &BTreeSet<Uuid>,
) -> Result<(), OperationError> {
    if renamed.is_empty() && deleted.is_empty() {
        return Ok(());
    }
    let mut naming = Vec::new();
    for group in qs.internal_search(filter!(f_eq(Attribute::Class, EntryClass::DynGroup.into())))? {
        if deleted.contains(&group.get_uuid())
            || !entry_is_admin_dyngroup(group.as_ref(), Some(group.get_uuid()))
        {
            continue;
        }
        let names = group
            .get_ava_single_protofilter(Attribute::DynGroupFilter)
            .is_some_and(|rule| rule_names_group(qs, rule, renamed, deleted));
        if names {
            naming.push(group);
        }
    }
    if naming.is_empty() {
        return Ok(());
    }

    // Tell which rules only as far as the caller can read them.
    let rule_f = filter!(f_and!([
        f_pres(Attribute::Name),
        f_pres(Attribute::DynGroupFilter)
    ]))
    .validate(qs.get_schema())
    .map_err(OperationError::SchemaViolation)?;
    let readable = qs
        .get_accesscontrols()
        .filter_entries(ident, &rule_f, naming)?;
    let which = if readable.is_empty() {
        "a dynamic group that you can't read".to_string()
    } else {
        let names: Vec<_> = readable
            .iter()
            .take(MAX_NAMED_RULES)
            .map(|group| group.get_display_id())
            .collect();
        format!("the dynamic group(s) {}", names.join(", "))
    };
    Err(rule_error(format!(
        "this group can't be renamed or deleted while a dynamic group rule refers to it: first change the rule of {which}"
    )))
}

fn modify_pre(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
    pre_cand: &[Arc<EntrySealedCommitted>],
    cand: &[EntryInvalidCommitted],
) -> Result<(), OperationError> {
    if ident.is_internal() {
        return Ok(());
    }
    DynGroup::note_blocked(qs);
    let mut renamed = BTreeSet::new();
    for (before, entry) in pre_cand.iter().zip(cand.iter()) {
        if entry_is_admin_dyngroup(entry, entry.get_uuid()) {
            validate_entry(qs, ident, entry, Some(before.as_ref()))?;
        }
        if before.attribute_equality(Attribute::Class, &EntryClass::Group.into())
            && before.get_ava_single_iname(Attribute::Name)
                != entry.get_ava_single_iname(Attribute::Name)
        {
            renamed.insert(before.get_uuid());
        }
    }
    check_named_groups(qs, ident, &renamed, &BTreeSet::new())
}

fn post(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
    pre_cand: Option<&[Arc<EntrySealedCommitted>]>,
    cand: &[EntrySealedCommitted],
) -> Result<(), OperationError> {
    if ident.is_internal() {
        return Ok(());
    }
    let changes: Vec<_> = cand
        .iter()
        .enumerate()
        .filter(|(_, after)| after.attribute_equality(Attribute::Class, &EntryClass::Group.into()))
        .map(|(i, after)| {
            let before = pre_cand
                .and_then(|pre_cand| pre_cand.get(i))
                .map(|before| before.as_ref());
            (before, after)
        })
        .collect();
    if changes.is_empty() {
        return Ok(());
    }
    // After the write, so that a rule that names its own new group is refused as a loop.
    for (before, after) in &changes {
        let rule = after.get_ava_single_protofilter(Attribute::DynGroupFilter);
        let rule_before =
            before.and_then(|before| before.get_ava_single_protofilter(Attribute::DynGroupFilter));
        if let Some(rule) = rule.filter(|rule| Some(*rule) != rule_before) {
            validate_references(qs, rule)?;
        }
    }
    let looped = DynGroup::closed_loops(qs);
    refuse_loops(qs, ident, &looped)?;
    check_relations(qs, &changes)
}

impl Plugin for DynGroupAdmin {
    fn id() -> &'static str {
        "plugin_dyngroup_admin"
    }

    #[instrument(
        level = "debug",
        name = "dyngroup_admin_pre_create_transform",
        skip_all
    )]
    fn pre_create_transform(
        qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<EntryInvalidNew>,
        ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        if ce.ident.is_internal() {
            return Ok(());
        }
        DynGroup::note_blocked(qs);
        let mut created = 0;
        for entry in cand.iter() {
            if entry_is_admin_dyngroup(entry, entry.get_uuid()) {
                validate_entry(qs, &ce.ident, entry, None)?;
                created += 1;
            }
        }
        if created > 0 && count_admin_dyngroups(qs)? + created > MAX_ADMIN_DYNGROUPS {
            return Err(rule_error(format!(
                "a domain can hold at most {MAX_ADMIN_DYNGROUPS} dynamic groups"
            )));
        }
        Ok(())
    }

    #[instrument(level = "debug", name = "dyngroup_admin_pre_modify", skip_all)]
    fn pre_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        modify_pre(qs, &me.ident, pre_cand, cand)
    }

    #[instrument(level = "debug", name = "dyngroup_admin_pre_batch_modify", skip_all)]
    fn pre_batch_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        modify_pre(qs, &me.ident, pre_cand, cand)
    }

    #[instrument(level = "debug", name = "dyngroup_admin_pre_delete", skip_all)]
    fn pre_delete(
        qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<EntryInvalidCommitted>,
        de: &DeleteEvent,
    ) -> Result<(), OperationError> {
        if de.ident.is_internal() {
            return Ok(());
        }
        // Only a rule that names the group could match more after a delete, and such a group can't be
        // deleted. If the group kept another one blocked, its delete can still reveal a loop that is
        // stored already. Correcting something must not be refused for that: the loop is blocked.
        let deleted = cand
            .iter()
            .filter(|entry| entry.attribute_equality(Attribute::Class, &EntryClass::Group.into()))
            .filter_map(|entry| entry.get_uuid())
            .collect();
        check_named_groups(qs, &de.ident, &BTreeSet::new(), &deleted)
    }

    #[instrument(level = "debug", name = "dyngroup_admin_post_create", skip_all)]
    fn post_create(
        qs: &mut QueryServerWriteTransaction,
        cand: &[EntrySealedCommitted],
        ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        post(qs, &ce.ident, None, cand)
    }

    #[instrument(level = "debug", name = "dyngroup_admin_post_modify", skip_all)]
    fn post_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
        me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        post(qs, &me.ident, Some(pre_cand), cand)
    }

    #[instrument(level = "debug", name = "dyngroup_admin_post_batch_modify", skip_all)]
    fn post_batch_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
        me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        post(qs, &me.ident, Some(pre_cand), cand)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        self_dependent, validate_references, AdminDynGroup, MAX_ADMIN_DYNGROUPS, MAX_RULE_TERMS,
    };
    use crate::prelude::*;
    use std::collections::BTreeSet;

    const ADMIN_UUID: Uuid = uuid!("b5f4a9a6-2d8c-4cd7-9a50-0d9e9a1f7c01");
    const PERSON_UUID: Uuid = uuid!("b5f4a9a6-2d8c-4cd7-9a50-0d9e9a1f7c02");
    const DYNGROUP_UUID: Uuid = uuid!("b5f4a9a6-2d8c-4cd7-9a50-0d9e9a1f7c03");
    const GROUP_UUID: Uuid = uuid!("b5f4a9a6-2d8c-4cd7-9a50-0d9e9a1f7c04");

    fn person(name: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::DisplayName, Value::new_utf8s(name))
        )
    }

    fn dyngroup(name: &str, uuid: Option<Uuid>, rule: &str) -> EntryInitNew {
        let mut entry = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Class, EntryClass::DynGroup.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (
                Attribute::DynGroupFilter,
                Value::new_json_filter_s(rule).expect("invalid rule")
            )
        );
        if let Some(uuid) = uuid {
            entry.add_ava(Attribute::Uuid, Value::Uuid(uuid));
        }
        entry
    }

    /// Create a person, add them to `groups`, and return their identity.
    fn setup_admin(server_txn: &mut QueryServerWriteTransaction, groups: &[Uuid]) -> Identity {
        server_txn
            .internal_create(vec![
                person("dyn_admin", ADMIN_UUID),
                person("dyn_person", PERSON_UUID),
            ])
            .expect("create failed");
        for group in groups {
            server_txn
                .internal_modify_uuid(
                    *group,
                    &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN_UUID)),
                )
                .expect("membership failed");
        }
        identity(server_txn)
    }

    fn identity(server_txn: &mut QueryServerWriteTransaction) -> Identity {
        let entry = server_txn
            .internal_search_uuid(ADMIN_UUID)
            .expect("admin missing");
        Identity::from_impersonate_entry_readwrite(entry)
    }

    fn create(
        server_txn: &mut QueryServerWriteTransaction,
        ident: &Identity,
        entry: EntryInitNew,
    ) -> Result<(), OperationError> {
        server_txn
            .create(&CreateEvent::new_impersonate_identity(
                ident.clone(),
                vec![entry],
            ))
            .map(|_| ())
    }

    fn modify(
        server_txn: &mut QueryServerWriteTransaction,
        ident: &Identity,
        uuid: Uuid,
        modlist: ModifyList<ModifyInvalid>,
    ) -> Result<(), OperationError> {
        server_txn.modify(&ModifyEvent::new_impersonate_identity(
            ident.clone(),
            filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid))),
            modlist,
        ))
    }

    fn delete(
        server_txn: &mut QueryServerWriteTransaction,
        ident: &Identity,
        uuid: Uuid,
    ) -> Result<(), OperationError> {
        server_txn.delete(&DeleteEvent::new_impersonate_identity(
            ident.clone(),
            filter!(f_eq(Attribute::Uuid, PartialValue::Uuid(uuid))),
        ))
    }

    fn set_rule(rule: &str) -> ModifyList<ModifyInvalid> {
        ModifyList::new_purge_and_set(
            Attribute::DynGroupFilter,
            Value::new_json_filter_s(rule).expect("invalid rule"),
        )
    }

    #[qs_test]
    async fn test_dyngroup_admin_lifecycle(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        // The service desk reads the people a rule refers to.
        let ident = setup_admin(
            &mut server_txn,
            &[UUID_IDM_DYNGROUP_ADMINS, UUID_IDM_SERVICE_DESK],
        );

        create(
            &mut server_txn,
            &ident,
            dyngroup(
                "dyn_people",
                Some(DYNGROUP_UUID),
                r#"{"eq":["name","dyn_person"]}"#,
            ),
        )
        .expect("a dynamic group administrator can create a dynamic group");
        let group = server_txn.internal_search_uuid(DYNGROUP_UUID).unwrap();
        assert!(group.attribute_equality(Attribute::DynMember, &PartialValue::Refer(PERSON_UUID)));

        // Without a UUID, the server picks one in the dynamic range.
        create(
            &mut server_txn,
            &ident,
            dyngroup("dyn_nobody", None, r#"{"eq":["name","nobody"]}"#),
        )
        .expect("create without a uuid failed");

        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("people")),
        )
        .expect("description change failed");
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            set_rule(r#"{"eq":["class","person"]}"#),
        )
        .expect("rule change failed");

        // The class of a dynamic group is fixed.
        assert!(modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            ModifyList::new_remove(Attribute::Class, EntryClass::DynGroup.into()),
        )
        .is_err());

        delete(&mut server_txn, &ident, DYNGROUP_UUID).expect("delete failed");
    }

    #[qs_test]
    async fn test_dyngroup_admin_builtin_protected(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(
            &mut server_txn,
            &[UUID_IDM_DYNGROUP_ADMINS, UUID_IDM_GROUP_ADMINS],
        );

        // Built-in dynamic groups stay protected.
        assert_eq!(
            modify(
                &mut server_txn,
                &ident,
                UUID_IDM_ALL_PERSONS,
                set_rule(r#"{"eq":["name","dyn_person"]}"#),
            ),
            Err(OperationError::AccessDenied)
        );
        assert_eq!(
            delete(&mut server_txn, &ident, UUID_IDM_ALL_PERSONS),
            Err(OperationError::AccessDenied)
        );
        // A UUID below the dynamic range is refused.
        assert_eq!(
            create(
                &mut server_txn,
                &ident,
                dyngroup(
                    "dyn_low",
                    Some(uuid!("00000000-0000-0000-0000-0000000fffff")),
                    r#"{"eq":["name","nobody"]}"#
                ),
            ),
            Err(OperationError::AccessDenied)
        );
        // An ordinary group can't become dynamic.
        server_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("plain")),
                (Attribute::Uuid, Value::Uuid(GROUP_UUID))
            )])
            .unwrap();
        assert!(modify(
            &mut server_txn,
            &ident,
            GROUP_UUID,
            ModifyList::new_list(vec![
                Modify::Present(Attribute::Class, EntryClass::DynGroup.into()),
                Modify::Present(
                    Attribute::DynGroupFilter,
                    Value::new_json_filter_s(r#"{"eq":["name","nobody"]}"#).unwrap()
                ),
            ]),
        )
        .is_err());
    }

    #[qs_test]
    async fn test_dyngroup_admin_group_admin_cant_set_rule(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(&mut server_txn, &[UUID_IDM_GROUP_ADMINS]);

        assert_eq!(
            create(
                &mut server_txn,
                &ident,
                dyngroup("dyn_people", None, r#"{"eq":["class","person"]}"#),
            ),
            Err(OperationError::AccessDenied)
        );

        server_txn
            .internal_create(vec![dyngroup(
                "dyn_people",
                Some(DYNGROUP_UUID),
                r#"{"eq":["name","nobody"]}"#,
            )])
            .unwrap();
        assert_eq!(
            modify(
                &mut server_txn,
                &ident,
                DYNGROUP_UUID,
                set_rule(r#"{"eq":["class","person"]}"#),
            ),
            Err(OperationError::AccessDenied)
        );
        // A group administrator may manage it like any group, but not add members.
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("people")),
        )
        .expect("description change failed");
        assert!(matches!(
            modify(
                &mut server_txn,
                &ident,
                DYNGROUP_UUID,
                ModifyList::new_append(Attribute::Member, Value::ReferN(PERSON_UUID)),
            ),
            Err(OperationError::InvalidAttribute(_))
        ));
    }

    #[qs_test]
    async fn test_dyngroup_admin_rule_validation(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        // People PII read covers the memberof and mail the valid rule refers to.
        let ident = setup_admin(
            &mut server_txn,
            &[UUID_IDM_DYNGROUP_ADMINS, UUID_IDM_PEOPLE_PII_READ],
        );

        for rule in [
            r#"{"pres":"primary_credential"}"#,
            r#"{"and":[{"eq":["class","person"]},{"eq":["password_import","x"]}]}"#,
            r#"{"andnot":{"pres":"oauth2_rs_basic_secret"}}"#,
            r#"{"pres":"memberof"}"#,
            r#"{"and":[{"eq":["class","person"]},{"pres":"directmemberof"}]}"#,
        ] {
            assert!(
                matches!(
                    create(&mut server_txn, &ident, dyngroup("dyn_bad", None, rule)),
                    Err(OperationError::InvalidAttribute(_))
                ),
                "{rule} was accepted"
            );
        }

        let mut with_member = dyngroup("dyn_member", None, r#"{"eq":["name","nobody"]}"#);
        with_member.add_ava(Attribute::Member, Value::ReferN(PERSON_UUID));
        // The access control profile doesn't grant member on create either.
        assert!(create(&mut server_txn, &ident, with_member).is_err());

        create(
            &mut server_txn,
            &ident,
            dyngroup(
                "dyn_people",
                Some(DYNGROUP_UUID),
                r#"{"or":[{"eq":["memberof","idm_all_persons"]},{"pres":"mail"}]}"#,
            ),
        )
        .expect("a valid rule was refused");
        assert!(matches!(
            modify(
                &mut server_txn,
                &ident,
                DYNGROUP_UUID,
                set_rule(r#"{"pres":"primary_credential"}"#),
            ),
            Err(OperationError::InvalidAttribute(_))
        ));
    }

    #[qs_test]
    async fn test_dyngroup_admin_builtin_membership_refused(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(
            &mut server_txn,
            &[UUID_IDM_DYNGROUP_ADMINS, UUID_IDM_SERVICE_DESK],
        );

        create(
            &mut server_txn,
            &ident,
            dyngroup(
                "dyn_people",
                Some(DYNGROUP_UUID),
                r#"{"eq":["name","dyn_person"]}"#,
            ),
        )
        .unwrap();

        // Nested into an ordinary group: allowed.
        server_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("plain")),
                (Attribute::Uuid, Value::Uuid(GROUP_UUID)),
                (Attribute::Member, Value::ReferN(DYNGROUP_UUID))
            )])
            .unwrap();
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("people")),
        )
        .expect("nesting into an ordinary group was refused");

        server_txn.commit().unwrap();

        // Nested (through the ordinary group) into a built-in group: refused.
        let nest = ModifyList::new_append(Attribute::Member, Value::ReferN(GROUP_UUID));
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        server_txn
            .internal_modify_uuid(
                UUID_IDM_GROUP_ADMINS,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN_UUID)),
            )
            .unwrap();
        server_txn.commit().unwrap();
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = identity(&mut server_txn);
        assert!(matches!(
            modify(
                &mut server_txn,
                &ident,
                UUID_IDM_PEOPLE_SELF_NAME_WRITE,
                nest.clone(),
            ),
            Err(OperationError::InvalidAttribute(msg)) if msg.contains("built-in")
        ));
        drop(server_txn);

        // Such a membership that is already stored blocks no other change to a group ...
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        server_txn
            .internal_modify_uuid(UUID_IDM_PEOPLE_SELF_NAME_WRITE, &nest)
            .unwrap();
        let ident = identity(&mut server_txn);
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("again")),
        )
        .expect("an unrelated change was refused");
        modify(
            &mut server_txn,
            &ident,
            GROUP_UUID,
            ModifyList::new_append(Attribute::Member, Value::ReferN(PERSON_UUID)),
        )
        .expect("an unrelated member was refused");
        // ... but the rule, which decides who gets the built-in group, can't change.
        assert!(matches!(
            modify(
                &mut server_txn,
                &ident,
                DYNGROUP_UUID,
                set_rule(r#"{"eq":["class","person"]}"#),
            ),
            Err(OperationError::InvalidAttribute(msg)) if msg.contains("built-in")
        ));
    }

    #[qs_test]
    async fn test_dyngroup_admin_rule_terms(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(
            &mut server_txn,
            &[UUID_IDM_DYNGROUP_ADMINS, UUID_IDM_SERVICE_DESK],
        );
        // The `or` is a term too.
        let rule = |terms: usize| {
            let names: Vec<_> = (1..terms)
                .map(|i| format!(r#"{{"eq":["name","nobody_{i}"]}}"#))
                .collect();
            format!(r#"{{"or":[{}]}}"#, names.join(","))
        };

        assert!(matches!(
            create(
                &mut server_txn,
                &ident,
                dyngroup("dyn_large", None, &rule(MAX_RULE_TERMS + 1)),
            ),
            Err(OperationError::InvalidAttribute(msg)) if msg.contains("at most")
        ));
        create(
            &mut server_txn,
            &ident,
            dyngroup("dyn_large", None, &rule(MAX_RULE_TERMS)),
        )
        .expect("a rule at the limit was refused");
    }

    const LOOP: &str = "depend on its own membership";

    fn is_loop_error(res: &Result<(), OperationError>) -> bool {
        matches!(res, Err(OperationError::InvalidAttribute(msg)) if msg.contains(LOOP))
    }

    #[test]
    fn test_self_dependent() {
        let [a, b, c, group] = [(); 4].map(|()| Uuid::new_v4());
        let node = |uuid: Uuid, memberof: &[Uuid], refers: &[Uuid], refers_direct: &[Uuid]| {
            AdminDynGroup {
                uuid,
                display_id: uuid.to_string(),
                memberof: memberof.iter().copied().collect(),
                refers: refers.iter().copied().collect(),
                refers_direct: refers_direct.iter().copied().collect(),
            }
        };
        let check = |groups: &[AdminDynGroup], expected: &[Uuid]| {
            assert_eq!(
                self_dependent(groups),
                expected.iter().copied().collect::<BTreeSet<_>>()
            );
        };
        // Itself, with either attribute, or through the group it is in.
        check(&[node(a, &[], &[a], &[])], &[a]);
        check(&[node(a, &[], &[], &[a])], &[a]);
        check(&[node(a, &[group], &[group], &[])], &[a]);
        // The members of `a` are not direct members of `group`.
        check(&[node(a, &[group], &[], &[group])], &[]);
        // A chain is fine until it closes. `c` only depends on the loop.
        check(&[node(a, &[], &[b], &[]), node(b, &[], &[], &[])], &[]);
        check(
            &[
                node(a, &[], &[b], &[]),
                node(b, &[], &[], &[a]),
                node(c, &[], &[a], &[]),
            ],
            &[a, b],
        );
    }

    /// Kubidm: a rule can't depend on the membership it produces.
    #[qs_test]
    async fn test_dyngroup_admin_self_dependent_rule(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        setup_admin(
            &mut server_txn,
            &[UUID_IDM_DYNGROUP_ADMINS, UUID_IDM_PEOPLE_PII_READ],
        );
        server_txn
            .internal_create(vec![
                entry_init!(
                    (Attribute::Class, EntryClass::Object.to_value()),
                    (Attribute::Class, EntryClass::Group.to_value()),
                    (Attribute::Name, Value::new_iname("plain")),
                    (Attribute::Uuid, Value::Uuid(GROUP_UUID))
                ),
                dyngroup(
                    "dyn_plain",
                    Some(DYNGROUP_UUID),
                    r#"{"eq":["memberof","plain"]}"#,
                ),
            ])
            .unwrap();
        server_txn.commit().unwrap();

        // By its own name, on create, and on change by name, UUID and in a negation.
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = identity(&mut server_txn);
        let res = create(
            &mut server_txn,
            &ident,
            dyngroup("dyn_self", None, r#"{"eq":["memberof","dyn_self"]}"#),
        );
        assert!(is_loop_error(&res), "{res:?}");
        drop(server_txn);
        for rule in [
            r#"{"eq":["memberof","dyn_plain"]}"#.to_string(),
            format!(r#"{{"eq":["memberof","{DYNGROUP_UUID}"]}}"#),
            r#"{"and":[{"eq":["class","person"]},{"andnot":{"eq":["memberof","dyn_plain"]}}]}"#
                .to_string(),
        ] {
            let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
            let res = modify(&mut server_txn, &ident, DYNGROUP_UUID, set_rule(&rule));
            assert!(is_loop_error(&res), "{rule}: {res:?}");
        }

        // Through another dynamic group.
        let second = uuid!("b5f4a9a6-2d8c-4cd7-9a50-0d9e9a1f7c05");
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        create(
            &mut server_txn,
            &ident,
            dyngroup(
                "dyn_second",
                Some(second),
                r#"{"eq":["memberof","dyn_plain"]}"#,
            ),
        )
        .expect("a rule can depend on another dynamic group");
        server_txn.commit().unwrap();
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let res = modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            set_rule(r#"{"eq":["memberof","dyn_second"]}"#),
        );
        assert!(is_loop_error(&res), "{res:?}");
        drop(server_txn);

        // By making it a member of the group that the rule refers to.
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        server_txn
            .internal_modify_uuid(
                UUID_IDM_GROUP_ADMINS,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN_UUID)),
            )
            .unwrap();
        let ident = identity(&mut server_txn);
        server_txn.commit().unwrap();
        for member in [DYNGROUP_UUID, second] {
            let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
            let res = modify(
                &mut server_txn,
                &ident,
                GROUP_UUID,
                ModifyList::new_append(Attribute::Member, Value::ReferN(member)),
            );
            assert!(is_loop_error(&res), "{member}: {res:?}");
        }
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        modify(
            &mut server_txn,
            &ident,
            GROUP_UUID,
            ModifyList::new_append(Attribute::Member, Value::ReferN(PERSON_UUID)),
        )
        .expect("a person was refused");

        // A stored rule of this kind has no members, and blocks no other change.
        server_txn
            .internal_modify_uuid(
                DYNGROUP_UUID,
                &set_rule(
                    r#"{"or":[{"eq":["memberof","dyn_plain"]},{"eq":["name","dyn_person"]}]}"#,
                ),
            )
            .unwrap();
        for uuid in [DYNGROUP_UUID, GROUP_UUID] {
            modify(
                &mut server_txn,
                &ident,
                uuid,
                ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("kept")),
            )
            .expect("an unrelated change was refused");
        }
        let has_person = |txn: &mut QueryServerWriteTransaction<'_>| {
            txn.internal_search_uuid(DYNGROUP_UUID)
                .unwrap()
                .attribute_equality(Attribute::DynMember, &PartialValue::Refer(PERSON_UUID))
        };
        assert!(!has_person(&mut server_txn));
        // It has them again once the rule is corrected.
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            set_rule(r#"{"eq":["name","dyn_person"]}"#),
        )
        .expect("the correction was refused");
        assert!(has_person(&mut server_txn));
    }

    /// Kubidm: a rule that a user writes can only name groups that exist. Anyone can take a
    /// name that is free, and people can give up theirs.
    #[qs_test]
    async fn test_dyngroup_admin_rule_references(server: &QueryServer) {
        let refused = |res: &Result<(), OperationError>, reference: &str| {
            assert!(
                matches!(res, Err(OperationError::InvalidAttribute(msg))
                    if msg.contains("not an existing group") && msg.contains(reference)),
                "{reference}: {res:?}"
            );
        };
        let missing = Uuid::new_v4();
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(
            &mut server_txn,
            &[UUID_IDM_DYNGROUP_ADMINS, UUID_IDM_PEOPLE_PII_READ],
        );
        server_txn
            .internal_create(vec![dyngroup(
                "dyn_stored",
                Some(DYNGROUP_UUID),
                r#"{"eq":["uuid","dyn_person"]}"#,
            )])
            .unwrap();

        // In any attribute that holds a reference, and anywhere in the rule.
        for (rule, reference) in [
            (
                r#"{"or":[{"eq":["name","x"]},{"eq":["entry_managed_by","dyn_person"]}]}"#
                    .to_string(),
                "dyn_person".to_string(),
            ),
            (
                r#"{"andnot":{"eq":["memberof","dyn_missing"]}}"#.to_string(),
                "dyn_missing".to_string(),
            ),
            (
                format!(r#"{{"and":[{{"eq":["directmemberof","{missing}"]}}]}}"#),
                missing.to_string(),
            ),
        ] {
            let rule = serde_json::from_str(&rule).unwrap();
            refused(&validate_references(&mut server_txn, &rule), &reference);
        }
        for rule in [
            r#"{"eq":["entry_managed_by","idm_admins"]}"#.to_string(),
            format!(r#"{{"eq":["entry_managed_by","{PERSON_UUID}"]}}"#),
            r#"{"eq":["name","dyn_missing"]}"#.to_string(),
        ] {
            let rule = serde_json::from_str(&rule).unwrap();
            validate_references(&mut server_txn, &rule).expect("a valid reference was refused");
        }
        server_txn.commit().unwrap();

        // On create and on change.
        for (rule, reference) in [
            (r#"{"eq":["uuid","dyn_person"]}"#, "dyn_person"),
            (r#"{"eq":["memberof","dyn_missing"]}"#, "dyn_missing"),
        ] {
            let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
            let res = create(&mut server_txn, &ident, dyngroup("dyn_new", None, rule));
            refused(&res, reference);
        }
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let res = modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            set_rule(r#"{"eq":["memberof","dyn_missing"]}"#),
        );
        refused(&res, "dyn_missing");
        drop(server_txn);

        // A stored rule with the name of a person is loaded, works, and blocks no other change.
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        server_txn.reload_schema().expect("reload");
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("kept")),
        )
        .expect("an unrelated change was refused");
        let group = server_txn.internal_search_uuid(DYNGROUP_UUID).unwrap();
        assert!(group.attribute_equality(Attribute::DynMember, &PartialValue::Refer(PERSON_UUID)));

        // The person by UUID, and the group once it exists.
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            set_rule(&format!(r#"{{"eq":["uuid","{PERSON_UUID}"]}}"#)),
        )
        .expect("a UUID was refused");
        server_txn
            .internal_create(vec![entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("dyn_missing")),
                (Attribute::Uuid, Value::Uuid(missing))
            )])
            .unwrap();
        create(
            &mut server_txn,
            &ident,
            dyngroup("dyn_new", None, r#"{"eq":["memberof","dyn_missing"]}"#),
        )
        .expect("the name of a group was refused");
        server_txn.commit().unwrap();
    }

    /// Kubidm: a group that a rule names can't be renamed or deleted, because whoever takes the
    /// name would decide who is in the dynamic group.
    #[qs_test]
    async fn test_dyngroup_admin_named_group_kept(server: &QueryServer) {
        const REFUSED: &str = "can't be renamed or deleted";
        let refused = |res: &Result<(), OperationError>, which: &str| {
            assert!(
                matches!(res, Err(OperationError::InvalidAttribute(msg))
                    if msg.contains(REFUSED) && msg.contains(which)),
                "{which}: {res:?}"
            );
        };
        let rename =
            |name: &str| ModifyList::new_purge_and_set(Attribute::Name, Value::new_iname(name));
        let without = |group: &str| {
            format!(
                r#"{{"and":[{{"eq":["class","person"]}},{{"andnot":{{"eq":["memberof","{group}"]}}}}]}}"#
            )
        };

        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        // May rename and delete groups, but not read their rules.
        let ident = setup_admin(&mut server_txn, &[UUID_IDM_GROUP_ADMINS]);
        let other = Uuid::new_v4();
        server_txn
            .internal_create(
                [("plain", GROUP_UUID), ("other", other)]
                    .into_iter()
                    .map(|(name, uuid)| {
                        entry_init!(
                            (Attribute::Class, EntryClass::Object.to_value()),
                            (Attribute::Class, EntryClass::Group.to_value()),
                            (Attribute::Name, Value::new_iname(name)),
                            (Attribute::Uuid, Value::Uuid(uuid))
                        )
                    })
                    .collect(),
            )
            .unwrap();

        // No rule names a group.
        modify(&mut server_txn, &ident, GROUP_UUID, rename("plain_b")).expect("rename");
        modify(&mut server_txn, &ident, GROUP_UUID, rename("plain")).expect("rename");

        server_txn
            .internal_create(vec![dyngroup(
                "dyn_without",
                Some(DYNGROUP_UUID),
                &without("plain"),
            )])
            .unwrap();
        server_txn.commit().unwrap();

        // The refusal does not tell the rule to who can't read it.
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let res = modify(&mut server_txn, &ident, GROUP_UUID, rename("plain_b"));
        refused(&res, "a dynamic group that you can't read");
        drop(server_txn);
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let res = delete(&mut server_txn, &ident, GROUP_UUID);
        refused(&res, "a dynamic group that you can't read");
        drop(server_txn);

        // Other changes and other groups are not concerned.
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        modify(
            &mut server_txn,
            &ident,
            GROUP_UUID,
            ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("changed")),
        )
        .expect("an unrelated change was refused");
        modify(&mut server_txn, &ident, other, rename("other_b")).expect("rename");
        delete(&mut server_txn, &ident, other).expect("delete");

        // Who can read the rule learns which one it is.
        server_txn
            .internal_modify_uuid(
                UUID_IDM_DYNGROUP_ADMINS,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN_UUID)),
            )
            .unwrap();
        let ident = identity(&mut server_txn);
        server_txn.commit().unwrap();
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let res = modify(&mut server_txn, &ident, GROUP_UUID, rename("plain_b"));
        refused(&res, "dyn_without");
        drop(server_txn);

        // A rule with the UUID allows the rename, not the delete.
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        server_txn
            .internal_modify_uuid(DYNGROUP_UUID, &set_rule(&without(&GROUP_UUID.to_string())))
            .unwrap();
        modify(&mut server_txn, &ident, GROUP_UUID, rename("plain_b")).expect("rename");
        server_txn.commit().unwrap();
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let res = delete(&mut server_txn, &ident, GROUP_UUID);
        refused(&res, "dyn_without");
        drop(server_txn);

        // Without the rule the group can go.
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        delete(&mut server_txn, &ident, DYNGROUP_UUID).expect("delete");
        delete(&mut server_txn, &ident, GROUP_UUID).expect("delete");
        server_txn.commit().unwrap();
    }

    #[qs_test]
    async fn test_dyngroup_admin_limit(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(&mut server_txn, &[UUID_IDM_DYNGROUP_ADMINS]);

        let existing = (0..MAX_ADMIN_DYNGROUPS)
            .map(|i| dyngroup(&format!("dyn_{i}"), None, r#"{"eq":["name","nobody"]}"#))
            .collect();
        server_txn.internal_create(existing).unwrap();

        assert!(matches!(
            create(
                &mut server_txn,
                &ident,
                dyngroup("dyn_over", None, r#"{"eq":["name","nobody"]}"#),
            ),
            Err(OperationError::InvalidAttribute(_))
        ));
    }

    /// Kubidm: a rule may only refer to attributes its author can read on the entries it
    /// may match, because its membership would otherwise reveal their values.
    #[qs_test]
    async fn test_dyngroup_admin_rule_needs_read_access(server: &QueryServer) {
        let mut server_txn = server.write(duration_from_epoch_now()).await.unwrap();
        let ident = setup_admin(&mut server_txn, &[UUID_IDM_DYNGROUP_ADMINS]);
        server_txn
            .internal_modify_uuid(
                PERSON_UUID,
                &ModifyList::new_append(
                    Attribute::Mail,
                    Value::new_email_address_s("dyn_person@example.com").unwrap(),
                ),
            )
            .unwrap();

        // Without read access to people, a rule that matches a person is refused.
        let refused = create(
            &mut server_txn,
            &ident,
            dyngroup(
                "dyn_people",
                Some(DYNGROUP_UUID),
                r#"{"eq":["name","dyn_person"]}"#,
            ),
        );
        assert!(
            matches!(&refused, Err(OperationError::InvalidAttribute(msg)) if msg.contains("name")),
            "{refused:?}"
        );

        // The service desk reads names but not mail.
        server_txn
            .internal_modify_uuid(
                UUID_IDM_SERVICE_DESK,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN_UUID)),
            )
            .unwrap();
        let ident = identity(&mut server_txn);
        create(
            &mut server_txn,
            &ident,
            dyngroup(
                "dyn_people",
                Some(DYNGROUP_UUID),
                r#"{"eq":["name","dyn_person"]}"#,
            ),
        )
        .expect("a rule on a readable attribute was refused");

        // A rule on mail, on create or on modify, and even when it matches no one now
        // (every person the author can look up could come to match it).
        for rule in [
            r#"{"pres":"mail"}"#,
            r#"{"eq":["mail","nobody@example.com"]}"#,
        ] {
            let refused = modify(&mut server_txn, &ident, DYNGROUP_UUID, set_rule(rule));
            assert!(
                matches!(&refused, Err(OperationError::InvalidAttribute(msg)) if msg.contains("mail")),
                "{rule}: {refused:?}"
            );
        }
        assert!(matches!(
            create(
                &mut server_txn,
                &ident,
                dyngroup("dyn_mail", None, r#"{"pres":"mail"}"#),
            ),
            Err(OperationError::InvalidAttribute(_))
        ));

        // Internal writes, such as migrations and replication, are trusted.
        server_txn
            .internal_modify_uuid(DYNGROUP_UUID, &set_rule(r#"{"pres":"mail"}"#))
            .expect("an internal rule change was refused");
        let group = server_txn.internal_search_uuid(DYNGROUP_UUID).unwrap();
        assert!(group.attribute_equality(Attribute::DynMember, &PartialValue::Refer(PERSON_UUID)));

        // A stored rule keeps working: other changes to the group are not refused.
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            ModifyList::new_purge_and_set(Attribute::Description, Value::new_utf8s("mail")),
        )
        .expect("a change that keeps the stored rule was refused");

        // With read access to mail, the rule is accepted.
        server_txn
            .internal_modify_uuid(
                UUID_IDM_PEOPLE_PII_READ,
                &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN_UUID)),
            )
            .unwrap();
        let ident = identity(&mut server_txn);
        modify(
            &mut server_txn,
            &ident,
            DYNGROUP_UUID,
            set_rule(r#"{"eq":["mail","dyn_person@example.com"]}"#),
        )
        .expect("a rule on a readable attribute was refused");
    }
}
