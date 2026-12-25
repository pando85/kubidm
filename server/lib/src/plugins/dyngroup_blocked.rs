//! Kubidm: administrator-managed dynamic groups that have no members for now.
//!
//! `plugins::dyngroup_admin` refuses a change that puts such a group in a built-in group, or that
//! makes its rule depend on the membership that it produces. Two servers can each accept one half
//! of such a change before they hear of each other, and earlier versions accepted both. In the
//! first case whoever comes to match the rule gets the privileges of the built-in group. In the
//! second one the members depend on the order of past changes, and can differ between servers.
//!
//! So a group has no members from its rule while it is in one of these relations:
//!
//! - it is in a built-in group, directly or through other groups;
//! - its rule depends on its own membership, directly or through other dynamic groups;
//! - its rule is about entries that are *not* in a group that lacks members because of this. That
//!   rule would let in those that the group shuts out.
//!
//! # How this is decided
//!
//! Each server decides it from what is replicated: the `member` lists of the groups, and the
//! rules. So all servers that have the same changes come to the same result, in whatever order
//! they got them, and nothing is stored. `memberof` is not used, because it follows from the
//! members that this takes away: the group would get them back, and lose them again.
//!
//! A group that is in another one only because it matches its rule counts too, see
//! `plugins::dyngroup_graph`. A rule can depend on another one that depends on itself. Only the
//! second group is blocked then: it has no members, so the first rule may be no loop any more.
//!
//! It is decided again before each update of `memberof`, and at a start. When the relation ends,
//! the group gets the members of its rule back in the same transaction.
//!
//! # Nobody is left out of this
//!
//! A group is emptied even if only its members could sign in with a high privilege. To keep them
//! would depend on what a server heard first, so servers with the same data could stay different,
//! and nothing tells who was a member before. `kubidmd recover-account idm_admin` gives access to
//! an account that can correct it.

use std::collections::{BTreeMap, BTreeSet};

use kubidm_proto::internal::Filter as ProtoFilter;

use crate::plugins::dyngroup::{DynGroup, References};
use crate::plugins::dyngroup_admin::{entry_is_admin_dyngroup, AdminDynGroup};
use crate::plugins::dyngroup_graph::{climb, path, Graph, Parents};
use crate::prelude::*;

/// The most members that one line of the log names.
const MAX_LOGGED_MEMBERS: usize = 50;

/// Why a dynamic group has no members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reason {
    /// It is in built-in groups. Each one with the member of it that is, or leads to, this group.
    Builtin(BTreeSet<(Uuid, Uuid)>),
    /// The way from the rule back to the rule. Empty if it tests for being in any group.
    SelfDependent(Vec<Step>),
    /// The rule is about entries that are not in these groups, which lack members for now.
    Excludes(BTreeSet<Uuid>),
}

/// A rule on the way from a rule back to itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Step {
    /// The dynamic group with the rule.
    group: Uuid,
    /// The group that the rule names.
    names: Uuid,
    /// How the dynamic group of the next step, or of the first one after the last, is in that
    /// group. Each group on the way up, and whether it is only there because of its rule. Empty if
    /// the rule names the dynamic group.
    way: Vec<(Uuid, bool)>,
}

/// What happened to a dynamic group, to be logged when the transaction is committed.
#[derive(Debug, Clone)]
pub(super) enum Report {
    Emptied {
        group: String,
        why: String,
        members: Vec<String>,
    },
    Refilled {
        group: String,
    },
}

impl Report {
    pub(super) fn log(&self) {
        match self {
            Report::Emptied {
                group,
                why,
                members,
            } => {
                error!(
                    dyngroup_id = %group,
                    "A dynamic group has no members until this is corrected: {why}"
                );
                for members in members.chunks(MAX_LOGGED_MEMBERS) {
                    error!(
                        dyngroup_id = %group,
                        ?members,
                        "These were members of the dynamic group until now, and lost what they had through it."
                    );
                }
            }
            Report::Refilled { group } => info!(
                dyngroup_id = %group,
                "A dynamic group has the members of its rule again."
            ),
        }
    }
}

/// Whether `rule` tests that an entry is in any group. That includes the group of the rule.
fn tests_any_membership(rule: &ProtoFilter) -> bool {
    match rule {
        ProtoFilter::Pres(attr) => matches!(
            Attribute::from(attr.as_str()),
            Attribute::MemberOf | Attribute::DirectMemberOf
        ),
        ProtoFilter::Or(rules) | ProtoFilter::And(rules) => rules.iter().any(tests_any_membership),
        ProtoFilter::AndNot(rule) => tests_any_membership(rule),
        ProtoFilter::Eq(..) | ProtoFilter::Cnt(..) | ProtoFilter::SelfUuid => false,
    }
}

/// The values that `rule` compares `memberof` and `directmemberof` with under an `andnot`.
fn excluded<'a>(rule: &'a ProtoFilter, negated: bool, found: &mut BTreeSet<(Attribute, &'a str)>) {
    match rule {
        ProtoFilter::Eq(attr, value) | ProtoFilter::Cnt(attr, value) if negated => {
            let attr = Attribute::from(attr.as_str());
            if matches!(attr, Attribute::MemberOf | Attribute::DirectMemberOf) {
                found.insert((attr, value.as_str()));
            }
        }
        ProtoFilter::Or(rules) | ProtoFilter::And(rules) => {
            for rule in rules {
                excluded(rule, negated, found);
            }
        }
        // A double negation counts as one too.
        ProtoFilter::AndNot(rule) => excluded(rule, true, found),
        ProtoFilter::Eq(..)
        | ProtoFilter::Cnt(..)
        | ProtoFilter::Pres(_)
        | ProtoFilter::SelfUuid => {}
    }
}

/// A rule that refers to membership.
struct Rule {
    group: AdminDynGroup,
    /// Those of the groups it refers to with `memberof` and `directmemberof` that it excludes.
    excludes: BTreeSet<Uuid>,
    excludes_direct: BTreeSet<Uuid>,
}

/// The dynamic groups that should have no members. `references` are those of all rules. `extra` is
/// a member and a group, as if the group listed it.
pub(super) fn find_blocked<'a>(
    qs: &mut impl QueryServerTransaction<'a>,
    references: &BTreeMap<Uuid, References>,
    extra: Option<(Uuid, Uuid)>,
) -> Result<BTreeMap<Uuid, Reason>, OperationError> {
    let mut blocked = BTreeMap::new();
    let dynamic =
        qs.internal_search(filter!(f_eq(Attribute::Class, EntryClass::DynGroup.into())))?;
    let admin: BTreeSet<Uuid> = dynamic
        .iter()
        .filter(|entry| entry_is_admin_dyngroup(entry.as_ref(), Some(entry.get_uuid())))
        .map(|entry| entry.get_uuid())
        .collect();
    if admin.is_empty() {
        return Ok(blocked);
    }

    let graph = Graph::new(qs, &dynamic, &admin, references, extra)?;
    let parents = &graph.listed;
    let is_builtin = |group: &Uuid| *group < DYNAMIC_RANGE_MINIMUM_UUID;
    for group in &admin {
        let mut chain = climb(parents, *group);
        chain.insert(*group);
        let links: BTreeSet<(Uuid, Uuid)> = chain
            .iter()
            .filter(|member| !is_builtin(member))
            .flat_map(|member| {
                parents
                    .get(member)
                    .into_iter()
                    .flat_map(BTreeMap::keys)
                    .filter(|parent| is_builtin(parent))
                    .map(|parent| (*parent, *member))
            })
            .collect();
        if !links.is_empty() {
            blocked.insert(*group, Reason::Builtin(links));
        }
    }

    let mut rules = Vec::new();
    for entry in &dynamic {
        let uuid = entry.get_uuid();
        let filter = entry.get_ava_single_protofilter(Attribute::DynGroupFilter);
        if filter.is_some_and(tests_any_membership) {
            if admin.contains(&uuid) {
                blocked
                    .entry(uuid)
                    .or_insert(Reason::SelfDependent(Vec::new()));
            }
            continue;
        }
        let mut negated = BTreeSet::new();
        if let Some(filter) = filter {
            excluded(filter, false, &mut negated);
        }
        let mut rule = Rule {
            group: AdminDynGroup {
                uuid,
                display_id: entry.get_display_id(),
                memberof: BTreeSet::new(),
                refers: BTreeSet::new(),
                refers_direct: BTreeSet::new(),
            },
            excludes: BTreeSet::new(),
            excludes_direct: BTreeSet::new(),
        };
        for ((attr, value), target) in references.get(&uuid).into_iter().flatten() {
            let (refers, excludes) = match attr {
                Attribute::MemberOf => (&mut rule.group.refers, &mut rule.excludes),
                Attribute::DirectMemberOf => {
                    (&mut rule.group.refers_direct, &mut rule.excludes_direct)
                }
                _ => continue,
            };
            refers.extend(target);
            if negated.contains(&(attr.clone(), value.as_str())) {
                excludes.extend(target);
            }
        }
        if !rule.group.refers.is_empty() || !rule.group.refers_direct.is_empty() {
            rules.push(rule);
        }
    }

    // A group that is blocked here stays so, because nothing that is blocked after it has a part
    // in the reason. What it blocks can end the loop of another one, so that is looked at again.
    loop {
        rules.retain(|rule| !blocked.contains_key(&rule.group.uuid));
        if rules.is_empty() {
            return Ok(blocked);
        }
        let parents = graph.parents(&blocked.keys().copied().collect());
        let mut more = find_excluding(&rules, &admin, &parents, &blocked);
        if more.is_empty() {
            for rule in &mut rules {
                rule.group.memberof = climb(&parents, rule.group.uuid);
            }
            more = find_self_dependent(&rules, &admin, &parents);
        }
        if more.is_empty() {
            return Ok(blocked);
        }
        blocked.extend(more);
    }
}

/// The rules that exclude a group that lacks members because of the `blocked` ones: one of these, one
/// whose rule follows one of them, or a group that these are in.
fn find_excluding(
    rules: &[Rule],
    admin: &BTreeSet<Uuid>,
    parents: &Parents,
    blocked: &BTreeMap<Uuid, Reason>,
) -> BTreeMap<Uuid, Reason> {
    let mut found = BTreeMap::new();
    let mut lacking: BTreeSet<Uuid> = blocked.keys().copied().collect();
    loop {
        let mut lacking_all = lacking.clone();
        for group in &lacking {
            lacking_all.extend(climb(parents, *group));
        }
        let mut more = BTreeSet::new();
        for rule in rules {
            let uuid = rule.group.uuid;
            if lacking.contains(&uuid) {
                continue;
            }
            let excludes: BTreeSet<Uuid> = rule
                .excludes
                .intersection(&lacking_all)
                .chain(rule.excludes_direct.intersection(&lacking))
                .copied()
                .collect();
            if !excludes.is_empty() && admin.contains(&uuid) {
                found.insert(uuid, Reason::Excludes(excludes));
                more.insert(uuid);
            } else if !rule.group.refers.is_disjoint(&lacking_all)
                || !rule.group.refers_direct.is_disjoint(&lacking)
            {
                more.insert(uuid);
            }
        }
        if more.is_empty() {
            return found;
        }
        lacking.extend(more);
    }
}

/// Why this dynamic group has no members now, for a transaction without the cache of the rules.
pub(crate) fn find_reason<'a>(
    qs: &mut impl QueryServerTransaction<'a>,
    group: Uuid,
) -> Result<Option<Reason>, OperationError> {
    let dynamic =
        qs.internal_search(filter!(f_eq(Attribute::Class, EntryClass::DynGroup.into())))?;
    let mut references = BTreeMap::new();
    for entry in &dynamic {
        let Some(rule) = entry.get_ava_single_protofilter(Attribute::DynGroupFilter) else {
            continue;
        };
        let mut found = References::new();
        // The cache has nothing about a rule that can't be evaluated either.
        if DynGroup::collect_references(qs, rule, &mut found).is_ok() {
            references.insert(entry.get_uuid(), found);
        }
    }
    Ok(find_blocked(qs, &references, None)?.remove(&group))
}

/// The rules that depend on themselves, without those that also depend on another such rule that
/// doesn't depend on them.
fn find_self_dependent(
    rules: &[Rule],
    admin: &BTreeSet<Uuid>,
    parents: &Parents,
) -> BTreeMap<Uuid, Reason> {
    let direct: BTreeMap<Uuid, Vec<&AdminDynGroup>> = rules
        .iter()
        .map(|rule| {
            let on = rules
                .iter()
                .map(|other| &other.group)
                .filter(|other| rule.group.depends_on(other))
                .collect();
            (rule.group.uuid, on)
        })
        .collect();
    let reach = |from: Uuid| -> BTreeSet<Uuid> {
        let mut seen = BTreeSet::new();
        let mut todo = vec![from];
        while let Some(group) = todo.pop() {
            for next in direct.get(&group).into_iter().flatten() {
                if seen.insert(next.uuid) {
                    todo.push(next.uuid);
                }
            }
        }
        seen
    };
    let looped: BTreeMap<Uuid, BTreeSet<Uuid>> = rules
        .iter()
        .map(|rule| (rule.group.uuid, reach(rule.group.uuid)))
        .filter(|(group, on)| admin.contains(group) && on.contains(group))
        .collect();
    looped
        .iter()
        .filter(|(group, on)| {
            on.iter()
                .filter_map(|other| looped.get(other))
                .all(|other_on| other_on.contains(group))
        })
        .map(|(group, _)| {
            (
                *group,
                Reason::SelfDependent(find_steps(*group, &direct, parents)),
            )
        })
        .collect()
}

/// A shortest way from the rule of `start` back to it. `direct` are the groups that can decide the
/// members of each one.
fn find_steps(
    start: Uuid,
    direct: &BTreeMap<Uuid, Vec<&AdminDynGroup>>,
    parents: &Parents,
) -> Vec<Step> {
    let mut from: BTreeMap<Uuid, Uuid> = BTreeMap::new();
    let mut level = vec![start];
    while !level.is_empty() && !from.contains_key(&start) {
        let mut next = Vec::new();
        for group in level {
            for on in direct.get(&group).into_iter().flatten() {
                from.entry(on.uuid).or_insert_with(|| {
                    next.push(on.uuid);
                    group
                });
            }
        }
        level = next;
    }

    let mut steps = Vec::new();
    let mut at = start;
    while let Some(group) = from.get(&at).copied() {
        let own = direct.values().flatten().find(|other| other.uuid == group);
        let next = direct
            .get(&group)
            .into_iter()
            .flatten()
            .find(|other| other.uuid == at);
        if let (Some(own), Some(next)) = (own, next) {
            let names_it = own.refers.contains(&at) || own.refers_direct.contains(&at);
            let names = if names_it {
                Some(at)
            } else {
                // The nearest one is the easiest to understand.
                own.refers
                    .intersection(&next.memberof)
                    .copied()
                    .min_by_key(|names| path(parents, at, *names).len())
            };
            if let Some(names) = names {
                steps.push(Step {
                    group,
                    names,
                    way: path(parents, at, names),
                });
            }
        }
        at = group;
        if at == start {
            break;
        }
    }
    steps.reverse();
    steps
}

/// Say how a rule depends on itself. `name` gives the name of a group, if it can be told.
pub(super) fn explain_steps(steps: &[Step], name: &dyn Fn(Uuid) -> Option<String>) -> String {
    let group =
        |uuid: Uuid| name(uuid).unwrap_or_else(|| "a group that you can't read".to_string());
    let mut parts = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        parts.push(format!(
            "the rule of {} names {}",
            group(step.group),
            group(step.names)
        ));
        let mut below = steps.get(i + 1).or(steps.first()).map(|next| next.group);
        for (above, by_rule) in &step.way {
            if let Some(below) = below {
                parts.push(if *by_rule {
                    format!("{} matches the rule of {}", group(below), group(*above))
                } else {
                    format!("{} is a member of {}", group(below), group(*above))
                });
            }
            below = Some(*above);
        }
    }
    if parts.is_empty() {
        return "the rule tests if an entry is in any group".to_string();
    }
    parts.join(", ")
}

/// The groups that [explain_steps] names.
pub(super) fn steps_groups(steps: &[Step]) -> BTreeSet<Uuid> {
    steps
        .iter()
        .flat_map(|step| {
            [step.group, step.names]
                .into_iter()
                .chain(step.way.iter().map(|(group, _)| *group))
        })
        .collect()
}

/// The groups that are blocked `now` because their rule depends on itself, and were not `before`.
/// None if another block ended, or is no longer because of a built-in group.
pub(super) fn new_loops(
    before: &BTreeMap<Uuid, Reason>,
    now: &BTreeMap<Uuid, Reason>,
) -> BTreeMap<Uuid, Reason> {
    let corrects = before.iter().any(|(group, reason)| {
        now.get(group).is_none_or(|now| {
            matches!(reason, Reason::Builtin(_)) && !matches!(now, Reason::Builtin(_))
        })
    });
    if corrects {
        return BTreeMap::new();
    }
    now.iter()
        .filter(|(group, reason)| {
            matches!(reason, Reason::SelfDependent(_)) && !before.contains_key(group)
        })
        .map(|(group, reason)| (*group, reason.clone()))
        .collect()
}

fn names(
    qs: &mut QueryServerWriteTransaction,
    uuids: impl Iterator<Item = Uuid>,
) -> Result<Vec<String>, OperationError> {
    let terms: Vec<_> = uuids
        .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)))
        .collect();
    if terms.is_empty() {
        return Ok(Vec::new());
    }
    Ok(qs
        .internal_search(filter!(f_or(terms)))?
        .iter()
        .map(|entry| format!("{} ({})", entry.get_display_id(), entry.get_uuid()))
        .collect())
}

/// Say what is wrong and how to correct it.
fn explain(
    qs: &mut QueryServerWriteTransaction,
    group: Uuid,
    reason: &Reason,
) -> Result<String, OperationError> {
    let mut name = |uuid: Uuid| -> Result<String, OperationError> {
        Ok(names(qs, std::iter::once(uuid))?.join(", "))
    };
    Ok(match reason {
        Reason::Builtin(links) => {
            let mut what = Vec::with_capacity(links.len());
            let mut commands = Vec::with_capacity(links.len());
            for (builtin, member) in links {
                what.push(if *member == group {
                    format!("the built-in group {}", name(*builtin)?)
                } else {
                    format!(
                        "the built-in group {}, through {}",
                        name(*builtin)?,
                        name(*member)?
                    )
                });
                commands.push(format!("kubidm group remove-members {builtin} {member}"));
            }
            format!(
                "it is in {}. A rule must not give the rights of a built-in group. Correct it as idm_admin, or as admin if that is refused, with: {}. If it is a temporary member there, use: kubidm group revoke-temporary <group> <member>",
                what.join(", and in "),
                commands.join(" ; ")
            )
        }
        Reason::SelfDependent(steps) => {
            let mut known = BTreeMap::new();
            for uuid in steps_groups(steps) {
                known.insert(uuid, name(uuid)?);
            }
            format!(
                "its rule depends on its own membership, so nothing decides who its members are: {}. Correct one of these: a rule with: kubidm group set-rule <dynamic group> <rule>, or a member with: kubidm group remove-members <group> <member>",
                explain_steps(steps, &|uuid| known.get(&uuid).cloned())
            )
        }
        Reason::Excludes(groups) => {
            let mut excluded = Vec::with_capacity(groups.len());
            for uuid in groups {
                excluded.push(name(*uuid)?);
            }
            format!(
                "its rule is about entries that are not in {}, and that group lacks members for now, because a dynamic group has none. The log says which one. Correct that one, or the rule with: kubidm group set-rule {group} <rule>",
                excluded.join(", ")
            )
        }
    })
}

/// The report about `group`, which has the members that it loses.
pub(super) fn report(
    qs: &mut QueryServerWriteTransaction,
    group: &EntrySealedCommitted,
    reason: &Reason,
) -> Result<Report, OperationError> {
    let members = group
        .get_ava_refer(Attribute::DynMember)
        .cloned()
        .unwrap_or_default();
    Ok(Report::Emptied {
        group: format!("{} ({})", group.get_display_id(), group.get_uuid()),
        why: explain(qs, group.get_uuid(), reason)?,
        members: names(qs, members.into_iter())?,
    })
}
