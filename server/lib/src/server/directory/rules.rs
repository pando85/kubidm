//! Kubidm: the rule of a dynamic group as the page of the group shows it, and why such a group has
//! no members although its rule may match someone.

use super::*;
use crate::filter::f_and;
use crate::plugins::dyngroup_blocked::{find_reason, Reason};
use crate::server::access::protected::is_admin_dyngroup;

/// What the reader can see of the rule of a dynamic group. Built-in groups have no faults: nobody
/// can change them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryRule {
    /// `None` if the reader can't read it.
    pub filter: Option<ProtoFilter>,
    /// The entries that the rule refers to, by the name or UUID as the rule has it. `None` if there
    /// is no such entry: then the rule matches nobody, except for a UUID that is compared with the
    /// `uuid` of entries. That one is only a value.
    pub names: BTreeMap<String, Option<DirectoryRef>>,
    /// Also `None` if the reader can't read the rule, unless they can see the fault without it.
    pub fault: Option<DirectoryRuleFault>,
}

/// Why the server keeps a dynamic group empty, see `plugins::dyngroup_blocked`. The first two are
/// relations that can't be made here, but that an earlier version accepted, or that two servers
/// made at the same time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryRuleFault {
    /// It is in a built-in group. A rule must not give the rights of those.
    BuiltinParent {
        builtin: Vec<DirectoryRef>,
        /// The groups that it is a direct member of and that lead there, as far as the reader can
        /// see their members.
        through: Vec<DirectoryRef>,
    },
    /// The rule depends on the membership that it decides.
    SelfDependent,
    /// The rule is about entries that are not in some groups, and these lack members for now.
    Excludes {
        /// Those of the groups that the reader can see.
        groups: Vec<DirectoryRef>,
        /// There are others.
        hidden: bool,
    },
    /// It is in a built-in group, and the reader can't see that.
    Unseen,
}

/// Whether the values of this attribute are other entries, or the names of them.
fn is_reference(attr: &Attribute) -> bool {
    matches!(
        attr,
        Attribute::MemberOf
            | Attribute::DirectMemberOf
            | Attribute::EntryManagedBy
            | Attribute::Uuid
    )
}

fn collect_names(rule: &ProtoFilter, names: &mut BTreeSet<String>) {
    match rule {
        ProtoFilter::Eq(attr, value) | ProtoFilter::Cnt(attr, value) => {
            if is_reference(&Attribute::from(attr.as_str())) {
                names.insert(value.clone());
            }
        }
        ProtoFilter::Or(rules) | ProtoFilter::And(rules) => {
            rules.iter().for_each(|rule| collect_names(rule, names))
        }
        ProtoFilter::AndNot(rule) => collect_names(rule, names),
        ProtoFilter::Pres(_) | ProtoFilter::SelfUuid => {}
    }
}

fn is_builtin(uuid: &Uuid) -> bool {
    *uuid < DYNAMIC_RANGE_MINIMUM_UUID
}

impl QueryServerReadTransaction<'_> {
    /// The rule of this group, and `None` for a group without one. The same error as
    /// [`Self::directory_record`] if the reader can't see the group.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_rule(
        &mut self,
        ident: &Identity,
        uuid: Uuid,
    ) -> Result<Option<DirectoryRule>, OperationError> {
        let uuid_is = f_eq(Attribute::Uuid, PartialValue::Uuid(uuid));
        let found = self.directory_all(ident, DirectoryKind::Groups, Some(uuid_is))?;
        let attrs = [
            Attribute::Class,
            Attribute::DynGroupFilter,
            Attribute::MemberOf,
            Attribute::DirectMemberOf,
        ];
        let entry = self
            .directory_reduce(ident, &attrs, found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        if !entry.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into()) {
            return Ok(None);
        }

        let filter = entry
            .get_ava_single_protofilter(Attribute::DynGroupFilter)
            .cloned();
        let names = match &filter {
            Some(rule) => self.directory_rule_names(ident, rule)?,
            None => BTreeMap::new(),
        };

        let is_admin = entry
            .get_ava_as_iutf8(Attribute::Class)
            .is_some_and(|classes| is_admin_dyngroup(classes, Some(uuid)));
        let fault = if is_admin {
            self.directory_rule_fault(ident, &entry, filter.as_ref())?
        } else {
            None
        };
        Ok(Some(DirectoryRule {
            filter,
            names,
            fault,
        }))
    }

    /// See [`DirectoryRule::names`]. The reader can read `rule`.
    pub(super) fn directory_rule_names(
        &mut self,
        ident: &Identity,
        rule: &ProtoFilter,
    ) -> Result<BTreeMap<String, Option<DirectoryRef>>, OperationError> {
        let mut values = BTreeSet::new();
        collect_names(rule, &mut values);
        values
            .into_iter()
            .map(|value| {
                let target = self.directory_rule_target(ident, &value)?;
                Ok((value, target))
            })
            .collect()
    }

    /// The entry that a rule refers to. Its name is part of the rule, which the reader can read, or
    /// it is that of a group. If someone is there by their UUID or UNIX ID, a reader who can't see
    /// them does not learn their name.
    fn directory_rule_target(
        &mut self,
        ident: &Identity,
        value: &str,
    ) -> Result<Option<DirectoryRef>, OperationError> {
        let uuid = match self.name_to_uuid(value) {
            Err(OperationError::NoMatchingEntries | OperationError::InvalidValueState) => {
                return Ok(None)
            }
            uuid => uuid?,
        };
        // A UUID is not looked up.
        if !self.internal_exists_uuid(uuid)? {
            return Ok(None);
        }
        let mut target = self.directory_refs(ident, &BTreeSet::from([uuid]))?.pop();
        if let Some(hidden) = target.as_mut().filter(|target| target.entry.is_none()) {
            let name = value.split('@').next().unwrap_or_default();
            if !name.eq_ignore_ascii_case(&hidden.name) && !self.directory_is_group(uuid)? {
                hidden.name = value.to_string();
            }
        }
        Ok(target)
    }

    pub(super) fn directory_is_group(&mut self, uuid: Uuid) -> Result<bool, OperationError> {
        self.internal_exists(&filter!(f_and(vec![
            f_eq(Attribute::Uuid, PartialValue::Uuid(uuid)),
            f_eq(Attribute::Class, EntryClass::Group.into())
        ])))
    }

    fn directory_rule_fault(
        &mut self,
        ident: &Identity,
        entry: &EntryReducedCommitted,
        filter: Option<&ProtoFilter>,
    ) -> Result<Option<DirectoryRuleFault>, OperationError> {
        let builtin_of = |entry: &EntryReducedCommitted, attr: Attribute| -> BTreeSet<Uuid> {
            entry
                .get_ava_refer(attr)
                .into_iter()
                .flatten()
                .filter(|uuid| is_builtin(uuid))
                .copied()
                .collect()
        };
        let uuid = entry.get_uuid();
        let all = builtin_of(entry, Attribute::MemberOf);
        if !all.is_empty() {
            // The nearest ones say most about what to correct.
            let direct = builtin_of(entry, Attribute::DirectMemberOf);
            let nearest = if direct.is_empty() { &all } else { &direct };
            let member_is = f_eq(Attribute::Member, PartialValue::Refer(uuid));
            let parents = self.directory_all(ident, DirectoryKind::Groups, Some(member_is))?;
            let through = self
                .directory_reduce(ident, &[Attribute::MemberOf], parents)?
                .iter()
                .filter(|parent| {
                    !is_builtin(&parent.get_uuid())
                        && !builtin_of(parent, Attribute::MemberOf).is_empty()
                })
                .map(|parent| parent.get_uuid())
                .collect();
            return Ok(Some(DirectoryRuleFault::BuiltinParent {
                builtin: self.directory_refs(ident, nearest)?,
                through: self.directory_refs(ident, &through)?,
            }));
        }
        // Any other fault says something about the rule.
        if filter.is_none() {
            return Ok(None);
        }
        // The server says the same to everyone who writes such a rule, also if they can't read the
        // other groups that take part in it.
        Ok(match find_reason(self, uuid)? {
            Some(Reason::SelfDependent(_)) => Some(DirectoryRuleFault::SelfDependent),
            Some(Reason::Excludes(excluded)) => {
                let mut groups = self.directory_refs(ident, &excluded)?;
                groups.retain(|group| group.entry.is_some());
                Some(DirectoryRuleFault::Excludes {
                    hidden: groups.len() < excluded.len(),
                    groups,
                })
            }
            Some(Reason::Builtin(_)) => Some(DirectoryRuleFault::Unseen),
            None => None,
        })
    }

    /// Whether the reader may make some group with a rule. Creating it checks the rule too.
    pub fn directory_may_create_rule(&self, ident: &Identity) -> bool {
        self.get_accesscontrols()
            .create_class_permission_check(ident, &EntryClass::DynGroup)
    }

    /// The group with this name, SPN or UUID, for a rule. Who may make a group with a rule can name
    /// every group in it, also one that they can't see, and learns only that it is there. Others
    /// find the groups that they can see.
    ///
    /// [`OperationError::NoMatchingEntries`] if nothing has this name, or something else has.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_rule_group(
        &mut self,
        ident: &Identity,
        name: &str,
    ) -> Result<Uuid, OperationError> {
        let uuid = self.name_to_uuid(name).map_err(|err| match err {
            // Something that can't be a name.
            OperationError::InvalidValueState => OperationError::NoMatchingEntries,
            err => err,
        })?;
        let found = if self.directory_may_create_rule(ident) {
            self.directory_is_group(uuid)?
        } else {
            let uuid_is = f_eq(Attribute::Uuid, PartialValue::Uuid(uuid));
            !self
                .directory_all(ident, DirectoryKind::Groups, Some(uuid_is))?
                .is_empty()
        };
        found
            .then_some(uuid)
            .ok_or(OperationError::NoMatchingEntries)
    }
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
