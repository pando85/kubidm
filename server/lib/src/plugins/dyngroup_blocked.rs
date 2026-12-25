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
//! What a rule makes a member also counts if that rule doesn't refer to membership, because then
//! its result doesn't depend on any of this. A loop through a group that is a member only because
//! of a rule that does is not found here. `DynGroup::post_memberof` ends such a loop.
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
use crate::plugins::dyngroup_admin::{entry_is_admin_dyngroup, self_dependent, AdminDynGroup};
use crate::prelude::*;
use crate::schema::SchemaTransaction;
use crate::server::access::AccessControlsTransaction;

/// The most members that one line of the log names.
const MAX_LOGGED_MEMBERS: usize = 50;

/// Why a dynamic group has no members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Reason {
    /// It is in built-in groups. Each one with the member of it that is, or leads to, this group.
    Builtin(BTreeSet<(Uuid, Uuid)>),
    SelfDependent,
    /// The rule is about entries that are not in these groups, which lack members for now.
    Excludes(BTreeSet<Uuid>),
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

/// The groups that list each group in `member`, as a temporary member now, or in the `dynmember` of
/// one of `by_rule`.
type Parents = BTreeMap<Uuid, BTreeSet<Uuid>>;

/// All groups above `from`.
fn climb(parents: &Parents, from: Uuid) -> BTreeSet<Uuid> {
    let mut found = BTreeSet::new();
    let mut todo = vec![from];
    while let Some(member) = todo.pop() {
        for group in parents.get(&member).into_iter().flatten() {
            if found.insert(*group) {
                todo.push(*group);
            }
        }
    }
    found
}

fn find_parents<'a>(
    qs: &mut impl QueryServerTransaction<'a>,
    from: BTreeSet<Uuid>,
    by_rule: &BTreeSet<Uuid>,
) -> Result<Parents, OperationError> {
    let now = qs.get_accesscontrols().get_curtime();
    let has_temporary = qs
        .get_schema()
        .get_attributes()
        .contains_key(&Attribute::TimeBoundedMemberAttr);
    let mut parents = Parents::new();
    let mut seen = from.clone();
    let mut level = from;
    while !level.is_empty() {
        let mut terms = Vec::with_capacity(level.len() * 3);
        for member in &level {
            terms.push(f_eq(Attribute::Member, PartialValue::Refer(*member)));
            if has_temporary {
                terms.push(f_eq(
                    Attribute::TimeBoundedMemberAttr,
                    PartialValue::TimeBoundedMember(*member),
                ));
            }
            if !by_rule.is_empty() {
                terms.push(f_eq(Attribute::DynMember, PartialValue::Refer(*member)));
            }
        }
        let groups = qs.internal_search(filter!(f_and(vec![
            f_eq(Attribute::Class, EntryClass::Group.into()),
            f_or(terms)
        ])))?;
        let mut next = BTreeSet::new();
        for group in &groups {
            let uuid = group.get_uuid();
            let lists = |attr: Attribute, member: &Uuid| {
                group
                    .get_ava_refer(attr)
                    .is_some_and(|members| members.contains(member))
            };
            let is_temporary = |member: &Uuid| {
                group
                    .get_ava_set(Attribute::TimeBoundedMemberAttr)
                    .and_then(|grants| grants.as_time_bounded_member_set())
                    .and_then(|grants| grants.get(member))
                    .is_some_and(|grant| grant.is_valid_at(now))
            };
            for member in &level {
                if is_temporary(member)
                    || lists(Attribute::Member, member)
                    || (by_rule.contains(&uuid) && lists(Attribute::DynMember, member))
                {
                    parents.entry(*member).or_default().insert(uuid);
                    if seen.insert(uuid) {
                        next.insert(uuid);
                    }
                }
            }
        }
        level = next;
    }
    Ok(parents)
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

/// The dynamic groups that should have no members. `references` are those of all rules.
pub(super) fn find_blocked<'a>(
    qs: &mut impl QueryServerTransaction<'a>,
    references: &BTreeMap<Uuid, References>,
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

    let parents = find_parents(qs, admin.clone(), &BTreeSet::new())?;
    let is_builtin = |group: &Uuid| *group < DYNAMIC_RANGE_MINIMUM_UUID;
    for group in &admin {
        let mut chain = climb(&parents, *group);
        chain.insert(*group);
        let links: BTreeSet<(Uuid, Uuid)> = chain
            .iter()
            .filter(|member| !is_builtin(member))
            .flat_map(|member| {
                parents
                    .get(member)
                    .into_iter()
                    .flatten()
                    .filter(|parent| is_builtin(parent))
                    .map(|parent| (*parent, *member))
            })
            .collect();
        if !links.is_empty() {
            blocked.insert(*group, Reason::Builtin(links));
        }
    }

    let mut rules = Vec::new();
    let mut by_rule = BTreeSet::new();
    for entry in &dynamic {
        let uuid = entry.get_uuid();
        let filter = entry.get_ava_single_protofilter(Attribute::DynGroupFilter);
        if filter.is_some_and(tests_any_membership) {
            if admin.contains(&uuid) {
                blocked.entry(uuid).or_insert(Reason::SelfDependent);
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
        let mut refers_to_membership = false;
        for ((attr, value), target) in references.get(&uuid).into_iter().flatten() {
            let (refers, excludes) = match attr {
                Attribute::MemberOf => (&mut rule.group.refers, &mut rule.excludes),
                Attribute::DirectMemberOf => {
                    (&mut rule.group.refers_direct, &mut rule.excludes_direct)
                }
                _ => continue,
            };
            refers_to_membership = true;
            refers.extend(target);
            if negated.contains(&(attr.clone(), value.as_str())) {
                excludes.extend(target);
            }
        }
        if refers_to_membership {
            rules.push(rule);
        } else if !blocked.contains_key(&uuid) {
            by_rule.insert(uuid);
        }
    }
    if rules.is_empty() {
        return Ok(blocked);
    }

    let parents = find_parents(qs, admin.clone(), &by_rule)?;
    for rule in &mut rules {
        rule.group.memberof = climb(&parents, rule.group.uuid);
    }
    let related: Vec<AdminDynGroup> = rules.iter().map(|rule| rule.group.clone()).collect();
    for group in self_dependent(&related) {
        if admin.contains(&group) {
            blocked.entry(group).or_insert(Reason::SelfDependent);
        }
    }

    // The groups that lack members because of this: the blocked ones, those whose rule follows one
    // of them, and the groups that these are in.
    let mut lacking: BTreeSet<Uuid> = blocked.keys().copied().collect();
    loop {
        let mut lacking_all = lacking.clone();
        for group in &lacking {
            lacking_all.extend(climb(&parents, *group));
        }
        let mut more = BTreeSet::new();
        for rule in &rules {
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
                blocked.insert(uuid, Reason::Excludes(excludes));
                more.insert(uuid);
            } else if !rule.group.refers.is_disjoint(&lacking_all)
                || !rule.group.refers_direct.is_disjoint(&lacking)
            {
                more.insert(uuid);
            }
        }
        if more.is_empty() {
            return Ok(blocked);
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
    Ok(find_blocked(qs, &references)?.remove(&group))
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
        Reason::SelfDependent => format!(
            "its rule depends on its own membership, directly or through other groups, so nothing decides who its members are. Correct the rule, or that of another dynamic group that it depends on, with: kubidm group set-rule {group} <rule>"
        ),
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
