//! Kubidm: which groups are in which, as far as administrator-managed dynamic groups matter.
//!
//! `plugins::dyngroup_blocked` uses this to find the rules that depend on their own membership. A
//! group can be in another one because it is on its list, or because it matches its rule. A rule can
//! refer to membership, so whether a group matches can depend on the groups that it is in, which can
//! depend on other rules.
//!
//! # How this is decided
//!
//! Only from what is replicated: the lists, the rules, and the other attributes of the groups. The
//! `memberof` and `dynmember` of the groups are not used, because each server computes its own, and
//! what they say can depend on the order of past changes. So the result is the same on every server
//! that has the same changes.
//!
//! It starts with what doesn't depend on any membership, and adds the groups that match because of
//! what is known, until there are no more. "Not in this group" can become false on the way, so this
//! is done in turns: once with every such term that isn't known to be false, which finds too much,
//! and then with only those that are still true after that, which finds too little. Each turn is
//! closer than the last one. If they meet, that is the only possible answer.
//!
//! They don't meet only for "is in it if it is not in it", which goes through a rule that depends on
//! its own membership. Such a rule is always found from the memberships that are certain: follow
//! the uncertain ones from the last one on the way to a group that a rule names, whose rule is then
//! certainly in that group. Once that group is blocked, its rule has no part in this any more.
//! So a group is only ever blocked because of memberships that are certain.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kubidm_proto::internal::Filter as ProtoFilter;

use crate::filter::{FilterInvalid, FilterValidResolved};
use crate::plugins::dyngroup::{DynGroup, References};
use crate::prelude::*;
use crate::schema::SchemaTransaction;
use crate::server::access::AccessControlsTransaction;

/// The groups that each group is directly in, and whether that is only because of a rule.
pub(super) type Parents = BTreeMap<Uuid, BTreeMap<Uuid, bool>>;

/// All groups above `from`.
pub(super) fn climb(parents: &Parents, from: Uuid) -> BTreeSet<Uuid> {
    let mut found = BTreeSet::new();
    let mut todo = vec![from];
    while let Some(member) = todo.pop() {
        for group in parents.get(&member).into_iter().flat_map(BTreeMap::keys) {
            if found.insert(*group) {
                todo.push(*group);
            }
        }
    }
    found
}

/// A shortest way from `from` up to `to`, as each group on it and whether it is only there
/// because of its rule. Empty if there is none, or if both are the same.
pub(super) fn path(parents: &Parents, from: Uuid, to: Uuid) -> Vec<(Uuid, bool)> {
    let mut reached: BTreeMap<Uuid, (Uuid, bool)> = BTreeMap::new();
    let mut level = vec![from];
    while !level.is_empty() && !reached.contains_key(&to) {
        let mut next = Vec::new();
        for member in level {
            for (group, by_rule) in parents.get(&member).into_iter().flatten() {
                if *group != from && !reached.contains_key(group) {
                    reached.insert(*group, (member, *by_rule));
                    next.push(*group);
                }
            }
        }
        level = next;
    }
    let mut way = Vec::new();
    let mut at = to;
    while let Some((member, by_rule)) = reached.get(&at) {
        way.push((at, *by_rule));
        at = *member;
    }
    way.reverse();
    way
}

/// A rule, or what is left of it for one group once its attributes are compared.
#[derive(Debug, Clone)]
enum Term {
    Attribute(Filter<FilterValidResolved>),
    MemberOf(Uuid),
    DirectMemberOf(Uuid),
    And(Vec<Term>),
    Or(Vec<Term>),
    Not(Box<Term>),
    Known(bool),
}

/// The groups that a group is in.
struct Within<'a> {
    direct: Option<&'a BTreeMap<Uuid, bool>>,
    all: BTreeSet<Uuid>,
}

impl<'a> Within<'a> {
    fn new(parents: &'a Parents, group: Uuid) -> Self {
        Within {
            direct: parents.get(&group),
            all: climb(parents, group),
        }
    }
}

impl Term {
    /// Fails if a term can't be evaluated with the current schema.
    fn new<'a>(
        qs: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        rule: &ProtoFilter,
        references: Option<&References>,
    ) -> Result<Term, OperationError> {
        let mut all = |rules: &[ProtoFilter]| {
            rules
                .iter()
                .map(|rule| Term::new(qs, ident, rule, references))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(match rule {
            ProtoFilter::And(rules) => Term::And(all(rules)?),
            ProtoFilter::Or(rules) => Term::Or(all(rules)?),
            ProtoFilter::AndNot(rule) => {
                Term::Not(Box::new(Term::new(qs, ident, rule, references)?))
            }
            ProtoFilter::Eq(attr, value) | ProtoFilter::Cnt(attr, value)
                if matches!(
                    Attribute::from(attr.as_str()),
                    Attribute::MemberOf | Attribute::DirectMemberOf
                ) =>
            {
                let attr = Attribute::from(attr.as_str());
                let target = references
                    .and_then(|references| references.get(&(attr.clone(), value.clone())))
                    .copied()
                    .flatten();
                match (target, rule) {
                    // A reference has no text that could contain another one.
                    (None, _) | (_, ProtoFilter::Cnt(..)) => Term::Known(false),
                    (Some(target), _) if attr == Attribute::MemberOf => Term::MemberOf(target),
                    (Some(target), _) => Term::DirectMemberOf(target),
                }
            }
            ProtoFilter::Eq(attr, value) => {
                let attr = Attribute::from(attr.as_str());
                let value = qs.clone_partialvalue(&attr, value)?;
                Term::attribute(qs, ident, &filter!(f_eq(attr, value)))?
            }
            ProtoFilter::Cnt(attr, value) => {
                let attr = Attribute::from(attr.as_str());
                let value = qs.clone_partialvalue(&attr, value)?;
                Term::attribute(qs, ident, &filter!(f_sub(attr, value)))?
            }
            ProtoFilter::Pres(attr) => {
                Term::attribute(qs, ident, &filter!(f_pres(Attribute::from(attr.as_str()))))?
            }
            // Only a user has a UUID of their own.
            ProtoFilter::SelfUuid => return Err(OperationError::InvalidEntryState),
        })
    }

    fn attribute<'a>(
        qs: &mut impl QueryServerTransaction<'a>,
        ident: &Identity,
        filter: &Filter<FilterInvalid>,
    ) -> Result<Term, OperationError> {
        DynGroup::resolve_rule(qs, ident, filter).map(Term::Attribute)
    }

    /// What is left of this for `entry`.
    fn compare(&self, entry: &EntrySealedCommitted) -> Term {
        match self {
            Term::Attribute(filter) => Term::Known(entry.entry_match_no_index(filter)),
            Term::And(terms) => Self::join(terms, entry, false),
            Term::Or(terms) => Self::join(terms, entry, true),
            Term::Not(term) => match term.compare(entry) {
                Term::Known(matches) => Term::Known(!matches),
                term => Term::Not(Box::new(term)),
            },
            Term::MemberOf(_) | Term::DirectMemberOf(_) | Term::Known(_) => self.clone(),
        }
    }

    /// One of `terms` that is `decisive` decides an `or` (true) or an `and` (false).
    fn join(terms: &[Term], entry: &EntrySealedCommitted, decisive: bool) -> Term {
        let mut open = Vec::new();
        for term in terms {
            match term.compare(entry) {
                Term::Known(matches) if matches == decisive => return Term::Known(decisive),
                Term::Known(_) => {}
                term => open.push(term),
            }
        }
        match (open.is_empty(), decisive) {
            (true, _) => Term::Known(!decisive),
            (false, true) => Term::Or(open),
            (false, false) => Term::And(open),
        }
    }

    /// Whether a group that is `within` these matches, if those that it is not in are given by
    /// `without`.
    fn matches(&self, within: &Within, without: &Within) -> bool {
        match self {
            Term::MemberOf(group) => within.all.contains(group),
            Term::DirectMemberOf(group) => within
                .direct
                .is_some_and(|direct| direct.contains_key(group)),
            Term::And(terms) => terms.iter().all(|term| term.matches(within, without)),
            Term::Or(terms) => terms.iter().any(|term| term.matches(within, without)),
            Term::Not(term) => !term.matches(without, within),
            Term::Known(matches) => *matches,
            // `compare` has replaced these.
            Term::Attribute(_) => false,
        }
    }

    fn has_not(&self) -> bool {
        match self {
            Term::Not(_) => true,
            Term::And(terms) | Term::Or(terms) => terms.iter().any(Term::has_not),
            Term::Attribute(_) | Term::MemberOf(_) | Term::DirectMemberOf(_) | Term::Known(_) => {
                false
            }
        }
    }
}

/// The groups above the administrator-managed dynamic groups, and what can put them in others.
pub(super) struct Graph {
    /// The lists, with the temporary members of now.
    pub(super) listed: Parents,
    /// The groups that match a rule, whatever they are in.
    by_rule: BTreeMap<Uuid, BTreeSet<Uuid>>,
    /// The rules that a group matches or not depending on what it is in.
    open: BTreeMap<Uuid, Vec<(Uuid, Term)>>,
}

impl Graph {
    /// Start from the groups `from`. `dynamic` are all dynamic groups. `extra` is a member and a
    /// group, as if the group listed it.
    pub(super) fn new<'a>(
        qs: &mut impl QueryServerTransaction<'a>,
        dynamic: &[Arc<EntrySealedCommitted>],
        from: &BTreeSet<Uuid>,
        references: &BTreeMap<Uuid, References>,
        extra: Option<(Uuid, Uuid)>,
    ) -> Result<Self, OperationError> {
        let ident = Identity::from_internal();
        let mut rules = Vec::with_capacity(dynamic.len());
        let mut broken = Vec::new();
        for group in dynamic {
            let uuid = group.get_uuid();
            let Some(rule) = group.get_ava_single_protofilter(Attribute::DynGroupFilter) else {
                continue;
            };
            let references = references.get(&uuid);
            // Such a rule matches nobody.
            if references.is_some_and(|references| references.values().any(Option::is_none)) {
                continue;
            }
            match Term::new(qs, &ident, rule, references) {
                Ok(term) => rules.push((uuid, term)),
                // The group keeps the members that it has.
                Err(_) => broken.push(group),
            }
        }

        let now = qs.get_accesscontrols().get_curtime();
        let has_temporary = qs
            .get_schema()
            .get_attributes()
            .contains_key(&Attribute::TimeBoundedMemberAttr);
        let mut graph = Graph {
            listed: Parents::new(),
            by_rule: BTreeMap::new(),
            open: BTreeMap::new(),
        };
        let mut seen = from.clone();
        let mut level: Vec<Arc<EntrySealedCommitted>> = dynamic
            .iter()
            .filter(|group| from.contains(&group.get_uuid()))
            .cloned()
            .collect();
        while !level.is_empty() {
            let mut terms = Vec::with_capacity(level.len() * 2);
            let mut above = BTreeSet::new();
            for member in &level {
                let uuid = member.get_uuid();
                terms.push(f_eq(Attribute::Member, PartialValue::Refer(uuid)));
                if has_temporary {
                    terms.push(f_eq(
                        Attribute::TimeBoundedMemberAttr,
                        PartialValue::TimeBoundedMember(uuid),
                    ));
                }
                if let Some((_, group)) = extra.filter(|(member, _)| *member == uuid) {
                    graph.listed.entry(uuid).or_default().insert(group, false);
                    above.insert(group);
                    terms.push(f_eq(Attribute::Uuid, PartialValue::Uuid(group)));
                }
                for (group, rule) in rules.iter().filter(|(group, _)| *group != uuid) {
                    match rule.compare(member) {
                        Term::Known(false) => continue,
                        Term::Known(true) => {
                            graph.by_rule.entry(uuid).or_default().insert(*group);
                        }
                        term => graph.open.entry(uuid).or_default().push((*group, term)),
                    }
                    above.insert(*group);
                }
                for group in &broken {
                    let members = group.get_ava_refer(Attribute::DynMember);
                    if members.is_some_and(|members| members.contains(&uuid)) {
                        graph
                            .by_rule
                            .entry(uuid)
                            .or_default()
                            .insert(group.get_uuid());
                        above.insert(group.get_uuid());
                    }
                }
            }
            let groups = qs.internal_search(filter!(f_and(vec![
                f_eq(Attribute::Class, EntryClass::Group.into()),
                f_or(terms)
            ])))?;
            for group in &groups {
                let uuid = group.get_uuid();
                let list = group.get_ava_refer(Attribute::Member);
                let grants = group
                    .get_ava_set(Attribute::TimeBoundedMemberAttr)
                    .and_then(|grants| grants.as_time_bounded_member_set());
                for member in level.iter().map(|member| member.get_uuid()) {
                    if list.is_some_and(|list| list.contains(&member))
                        || grants
                            .and_then(|grants| grants.get(&member))
                            .is_some_and(|grant| grant.is_valid_at(now))
                    {
                        graph.listed.entry(member).or_default().insert(uuid, false);
                        above.insert(uuid);
                    }
                }
            }
            level = groups
                .into_iter()
                .chain(
                    dynamic
                        .iter()
                        .filter(|group| above.contains(&group.get_uuid()))
                        .cloned(),
                )
                .filter(|group| above.contains(&group.get_uuid()) && seen.insert(group.get_uuid()))
                .collect();
        }
        Ok(graph)
    }

    /// The groups that each group is certainly in, if the dynamic groups `empty` have no members
    /// from their rules.
    pub(super) fn parents(&self, empty: &BTreeSet<Uuid>) -> Parents {
        let mut known = self.listed.clone();
        for (member, groups) in &self.by_rule {
            for group in groups.difference(empty) {
                known
                    .entry(*member)
                    .or_default()
                    .entry(*group)
                    .or_insert(true);
            }
        }
        let open: Vec<(Uuid, Uuid, &Term)> = self
            .open
            .iter()
            .flat_map(|(member, rules)| rules.iter().map(|(group, term)| (*member, *group, term)))
            .filter(|(member, group, _)| {
                !empty.contains(group)
                    && !known
                        .get(member)
                        .is_some_and(|groups| groups.contains_key(group))
            })
            .collect();
        if open.is_empty() {
            return known;
        }
        let mut most = Self::add_matching(&known, &open, &known);
        if !open.iter().any(|(_, _, term)| term.has_not()) {
            return most;
        }
        loop {
            let least = Self::add_matching(&known, &open, &most);
            if least == most {
                return least;
            }
            let next = Self::add_matching(&known, &open, &least);
            if next == most {
                return least;
            }
            most = next;
        }
    }

    /// Add the groups that match one of the rules `open` to `known`, until there are no more. A
    /// group is not in another one if it isn't according to `without`.
    fn add_matching(known: &Parents, open: &[(Uuid, Uuid, &Term)], without: &Parents) -> Parents {
        let mut found = known.clone();
        loop {
            let mut more = Vec::new();
            for rules in open.chunk_by(|a, b| a.0 == b.0) {
                let Some((member, _, _)) = rules.first() else {
                    continue;
                };
                let within = Within::new(&found, *member);
                let outside = Within::new(without, *member);
                for (_, group, term) in rules {
                    let is_in = within
                        .direct
                        .is_some_and(|direct| direct.contains_key(group));
                    if !is_in && term.matches(&within, &outside) {
                        more.push((*member, *group));
                    }
                }
            }
            if more.is_empty() {
                return found;
            }
            for (member, group) in more {
                found.entry(member).or_default().insert(group, true);
            }
        }
    }
}
