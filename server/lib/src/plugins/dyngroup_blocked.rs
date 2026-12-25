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
//! - its rule depends on its own membership, directly or through other dynamic groups.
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
//! # The last administrators
//!
//! If nobody else could sign in with a high privilege, a group keeps its members and is logged as
//! an error. It loses them once someone else can. A group that has no members doesn't get them back
//! because of this.

use std::collections::{BTreeMap, BTreeSet};

use kubidm_proto::internal::Filter as ProtoFilter;

use crate::idm::account::Account;
use crate::plugins::dyngroup_admin::{entry_is_admin_dyngroup, self_dependent, AdminDynGroup};
use crate::prelude::*;

/// The most members that the log names for each group.
const MAX_LOGGED_MEMBERS: usize = 50;

/// Why a dynamic group has no members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Reason {
    /// It is in `builtin`, through its direct membership in `through`.
    Builtin {
        builtin: Uuid,
        through: BTreeSet<Uuid>,
        high_privilege: bool,
    },
    SelfDependent,
}

/// What happened to a dynamic group, to be logged when the transaction is committed.
#[derive(Debug, Clone)]
pub(super) enum Report {
    Emptied {
        group: String,
        why: String,
        count: usize,
        members: Vec<String>,
    },
    Kept {
        group: String,
        why: String,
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
                count,
                members,
            } => error!(
                dyngroup_id = %group, members_count = count, ?members,
                "A dynamic group has no members until this is corrected, and those that it had lost what it gives them: {why}. At most {MAX_LOGGED_MEMBERS} members are listed."
            ),
            Report::Kept { group, why } => error!(
                dyngroup_id = %group,
                "A dynamic group should have no members, but keeps them because nobody else could sign in with a high privilege: {why}. Add another administrator, who can then correct it."
            ),
            Report::Refilled { group } => info!(
                dyngroup_id = %group,
                "A dynamic group has the members of its rule again."
            ),
        }
    }
}

/// The groups that list each group in `member`, or in the `dynmember` of one of `by_rule`.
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

fn find_parents(
    qs: &mut QueryServerWriteTransaction,
    from: BTreeSet<Uuid>,
    by_rule: &BTreeSet<Uuid>,
) -> Result<Parents, OperationError> {
    let mut parents = Parents::new();
    let mut seen = from.clone();
    let mut level = from;
    while !level.is_empty() {
        let mut terms = Vec::with_capacity(level.len() * 2);
        for member in &level {
            terms.push(f_eq(Attribute::Member, PartialValue::Refer(*member)));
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
            for member in &level {
                if lists(Attribute::Member, member)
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

/// The dynamic groups that should have no members. `refers` are the groups that each rule refers
/// to with `memberof` and with `directmemberof`, for the rules that do.
pub(super) fn find_blocked(
    qs: &mut QueryServerWriteTransaction,
    refers: &BTreeMap<Uuid, (BTreeSet<Uuid>, BTreeSet<Uuid>)>,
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
        let above = climb(&parents, *group);
        let high_privilege = above.contains(&UUID_IDM_HIGH_PRIVILEGE);
        // The nearest one says most about what to correct.
        let through: BTreeSet<Uuid> = parents
            .get(group)
            .into_iter()
            .flatten()
            .filter(|parent| is_builtin(parent) || climb(&parents, **parent).iter().any(is_builtin))
            .copied()
            .collect();
        let builtin = through
            .iter()
            .find(|parent| is_builtin(parent))
            .or_else(|| above.iter().find(|parent| is_builtin(parent)));
        if let Some(builtin) = builtin.copied() {
            blocked.insert(
                *group,
                Reason::Builtin {
                    builtin,
                    through,
                    high_privilege,
                },
            );
        }
    }

    let mut related = Vec::new();
    let mut by_rule = BTreeSet::new();
    for entry in &dynamic {
        let uuid = entry.get_uuid();
        let any = entry
            .get_ava_single_protofilter(Attribute::DynGroupFilter)
            .is_some_and(tests_any_membership);
        if any {
            if admin.contains(&uuid) {
                blocked.entry(uuid).or_insert(Reason::SelfDependent);
            }
        } else if let Some((refers, refers_direct)) = refers.get(&uuid) {
            related.push(AdminDynGroup {
                uuid,
                display_id: entry.get_display_id(),
                memberof: BTreeSet::new(),
                refers: refers.clone(),
                refers_direct: refers_direct.clone(),
            });
        } else if !blocked.contains_key(&uuid) {
            by_rule.insert(uuid);
        }
    }
    if related.is_empty() {
        return Ok(blocked);
    }
    let from = related.iter().map(|group| group.uuid).collect();
    let parents = find_parents(qs, from, &by_rule)?;
    for group in &mut related {
        group.memberof = climb(&parents, group.uuid);
    }
    for group in self_dependent(&related) {
        if admin.contains(&group) {
            blocked.entry(group).or_insert(Reason::SelfDependent);
        }
    }
    Ok(blocked)
}

/// Whether someone could sign in with a high privilege that doesn't come from the rules of the
/// dynamic groups `without`.
pub(super) fn can_administrate(
    qs: &mut QueryServerWriteTransaction,
    without: &BTreeSet<Uuid>,
) -> Result<bool, OperationError> {
    let ct = qs.get_curtime();
    let mut seen = BTreeSet::from([UUID_IDM_HIGH_PRIVILEGE]);
    let mut level = seen.clone();
    while !level.is_empty() {
        let entries = qs.internal_search(filter!(f_or(
            level
                .iter()
                .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(*uuid)))
                .collect()
        )))?;
        level.clear();
        for entry in &entries {
            if entry.attribute_equality(Attribute::Class, &EntryClass::Group.into()) {
                let by_rule = (!without.contains(&entry.get_uuid()))
                    .then(|| entry.get_ava_refer(Attribute::DynMember))
                    .flatten();
                for member in entry
                    .get_ava_refer(Attribute::Member)
                    .into_iter()
                    .chain(by_rule)
                    .flatten()
                {
                    if seen.insert(*member) {
                        level.insert(*member);
                    }
                }
            } else if [
                Attribute::PrimaryCredential,
                Attribute::PassKeys,
                Attribute::AttestedPasskeys,
                Attribute::OAuth2AccountCredentialUuid,
            ]
            .into_iter()
            .any(|attr| entry.attribute_pres(attr))
                && Account::check_within_valid_time(
                    ct,
                    entry
                        .get_ava_single_datetime(Attribute::AccountValidFrom)
                        .as_ref(),
                    entry
                        .get_ava_single_datetime(Attribute::AccountExpire)
                        .as_ref(),
                )
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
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
    group: &EntrySealedCommitted,
    reason: &Reason,
) -> Result<String, OperationError> {
    Ok(match reason {
        Reason::Builtin {
            builtin, through, ..
        } => {
            let builtin = names(qs, std::iter::once(*builtin))?.join(", ");
            let through = names(qs, through.iter().copied())?.join(", ");
            format!("it is in the built-in group {builtin}, and only groups with a list of members may be. Remove it from the groups that lead there, or those from the built-in group. It is directly in {through}. To remove it: kubidm group remove-members <group> {}", group.get_uuid())
        }
        Reason::SelfDependent => format!("its rule depends on its own membership, directly or through other groups, so nothing decides who its members are. Correct the rule, or that of the other dynamic groups without members: kubidm group set-rule {} <rule>", group.get_uuid()),
    })
}

/// The report about `group`, which has the members that it loses or keeps.
pub(super) fn report(
    qs: &mut QueryServerWriteTransaction,
    group: &EntrySealedCommitted,
    reason: &Reason,
    kept: bool,
) -> Result<Report, OperationError> {
    let why = explain(qs, group, reason)?;
    let id = format!("{} ({})", group.get_display_id(), group.get_uuid());
    if kept {
        return Ok(Report::Kept { group: id, why });
    }
    let members = group
        .get_ava_refer(Attribute::DynMember)
        .cloned()
        .unwrap_or_default();
    let count = members.len();
    Ok(Report::Emptied {
        group: id,
        why,
        count,
        members: names(qs, members.into_iter().take(MAX_LOGGED_MEMBERS))?,
    })
}
