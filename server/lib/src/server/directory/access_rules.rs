//! Kubidm: what the pages of the access rules (access control profiles) show.
//!
//! They are read with the access of the reader, in the same way as the command line tool does: a rule
//! of which the reader can't see every condition, receiver and right is left out, as it would look
//! like one that gives more, or to fewer people.
//!
//! The rules that belong to a delegation are not here. They have a page of their own, see
//! [`super::delegations`].

use super::{changes_id, replaces, DirectoryRef};
use crate::event::ModifyEvent;
use crate::prelude::*;
use crate::server::access::AccessControlsTransaction;
use kubidm_proto::access_rule::{AccessRule, AccessRuleUnreadable};
use kubidm_proto::internal::{Filter as ProtoFilter, ModifyRequest};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// What a reader must be able to read to see a rule.
pub(crate) static SHOWN: [Attribute; 15] = [
    Attribute::Class,
    Attribute::Name,
    Attribute::AcpEnable,
    Attribute::AcpReceiverGroup,
    Attribute::AcpTargetScope,
    Attribute::AcpSearchAttr,
    Attribute::AcpModifyPresentAttr,
    Attribute::AcpModifyRemovedAttr,
    Attribute::AcpModifyClass,
    Attribute::AcpCreateAttr,
    Attribute::AcpCreateClass,
    Attribute::AcpRequireReauth,
    Attribute::AcpReauthMaxAge,
    Attribute::AcpTimeRestrictionStart,
    Attribute::AcpTimeRestrictionEnd,
];

const CONDITIONS: [Attribute; 4] = [
    Attribute::AcpRequireReauth,
    Attribute::AcpReauthMaxAge,
    Attribute::AcpTimeRestrictionStart,
    Attribute::AcpTimeRestrictionEnd,
];

/// A rule, with the groups that it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryAccessRule {
    pub rule: AccessRule,
    pub receivers: Vec<DirectoryRef>,
}

/// The rules that a reader can see.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryAccessRuleList {
    /// By name.
    pub rules: Vec<DirectoryAccessRule>,
    /// The names of those with a value that can't be shown. One of these must not hide the others.
    pub unreadable: Vec<String>,
}

/// A rule with what the reader may do to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryAccessRuleDetail {
    pub shown: DirectoryAccessRule,
    /// Another value after every change of the rule.
    pub seen: String,
    /// The reader is in one of the groups that the rule is for.
    pub is_for_reader: bool,
    /// The reader may change the conditions, now or after confirming that it is them.
    pub may_change: bool,
    /// The same, without confirming first.
    pub change_now: bool,
}

#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessRuleChanged {
    Done,
    /// Someone changed the rule since the caller looked at it, so nothing was done.
    Conflict,
}

/// The rules that their reader can read all of.
fn whole_rule(uuid: Option<Uuid>) -> ProtoFilter {
    let mut terms = AccessRule::readable();
    terms.push(ProtoFilter::Pres(Attribute::Name.to_string()));
    terms.extend(uuid.map(|uuid| {
        ProtoFilter::Eq(
            Attribute::Uuid.to_string(),
            uuid.as_hyphenated().to_string(),
        )
    }));
    ProtoFilter::And(terms)
}

/// Whoever can see a rule can read its classes.
fn is_of_delegation(entry: &EntrySealedCommitted) -> bool {
    [
        EntryClass::AccessControlReceiverDelegated,
        EntryClass::AccessControlTargetDelegatedScope,
    ]
    .into_iter()
    .any(|class| entry.attribute_equality(Attribute::Class, &class.into()))
}

/// Another value after every change of the rule. The server has two lists of classes that the reader
/// can't see. A change of these counts too.
fn seen_id(entry: &EntrySealedCommitted) -> String {
    let whole: Vec<Attribute> = SHOWN
        .iter()
        .cloned()
        .chain([
            Attribute::Description,
            Attribute::AcpModifyPresentClass,
            Attribute::AcpModifyRemoveClass,
        ])
        .collect();
    changes_id(entry, &whole)
}

/// The rules by name, and the names of those that can't be shown.
fn sort_out(
    read: Vec<Result<DirectoryAccessRule, AccessRuleUnreadable>>,
) -> DirectoryAccessRuleList {
    let mut list = DirectoryAccessRuleList::default();
    for rule in read {
        match rule {
            Ok(rule) => list.rules.push(rule),
            Err(unreadable) => {
                error!(
                    rule = %unreadable.rule,
                    attribute = %unreadable.attribute,
                    "An access rule has a value that can't be shown"
                );
                list.unreadable.push(unreadable.rule);
            }
        }
    }
    list.rules.sort_by(|a, b| a.rule.name.cmp(&b.rule.name));
    list.unreadable.sort();
    list
}

impl QueryServerReadTransaction<'_> {
    /// The access rules that the reader can see.
    #[instrument(level = "debug", skip_all)]
    pub fn directory_access_rules(
        &mut self,
        ident: &Identity,
    ) -> Result<DirectoryAccessRuleList, OperationError> {
        let found = self.access_rule_entries(ident, None)?;
        self.access_rules_of(ident, found)
    }

    /// One access rule. One that the reader can't see is reported like one that does not exist, with
    /// [`OperationError::NoMatchingEntries`], and one with a value that can't be shown with
    /// [`OperationError::InvalidEntryState`].
    #[instrument(level = "debug", skip_all)]
    pub fn directory_access_rule(
        &mut self,
        ident: &Identity,
        uuid: Uuid,
    ) -> Result<DirectoryAccessRuleDetail, OperationError> {
        let found = self.access_rule_entries(ident, Some(uuid))?;
        let access = self.get_accesscontrols();
        let unlocked = ident.project_reauthenticated(access.get_curtime());
        let now = access
            .effective_permission_check(ident, None, &found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        let may = access
            .effective_permission_check(&unlocked, None, &found)?
            .pop()
            .ok_or(OperationError::NoMatchingEntries)?;
        let seen = found
            .first()
            .map(|stored| seen_id(stored))
            .ok_or(OperationError::NoMatchingEntries)?;
        let mut list = self.access_rules_of(ident, found)?;
        if !list.unreadable.is_empty() {
            return Err(OperationError::InvalidEntryState);
        }
        let shown = list.rules.pop().ok_or(OperationError::NoMatchingEntries)?;
        Ok(DirectoryAccessRuleDetail {
            seen,
            is_for_reader: shown
                .receivers
                .iter()
                .any(|group| ident.is_memberof(group.uuid)),
            may_change: CONDITIONS.iter().all(|attr| replaces(&may, attr)),
            change_now: CONDITIONS.iter().all(|attr| replaces(&now, attr)),
            shown,
        })
    }

    fn access_rule_entries(
        &mut self,
        ident: &Identity,
        uuid: Option<Uuid>,
    ) -> Result<Vec<Arc<EntrySealedCommitted>>, OperationError> {
        let filter = Filter::from_ro(ident, &whole_rule(uuid), self)?;
        let mut found = self.ident_search(ident, filter)?;
        found.retain(|entry| !is_of_delegation(entry));
        Ok(found)
    }

    fn access_rules_of(
        &mut self,
        ident: &Identity,
        found: Vec<Arc<EntrySealedCommitted>>,
    ) -> Result<DirectoryAccessRuleList, OperationError> {
        let attrs: Vec<Attribute> = SHOWN
            .iter()
            .cloned()
            .chain([Attribute::Uuid, Attribute::Description])
            .collect();
        let entries = self.directory_reduce(ident, &attrs, found)?;
        let receivers_of = |entry: &EntryReducedCommitted| {
            entry
                .get_ava_refer(Attribute::AcpReceiverGroup)
                .cloned()
                .unwrap_or_default()
        };
        let named: BTreeSet<Uuid> = entries.iter().flat_map(receivers_of).collect();
        let groups: BTreeMap<Uuid, DirectoryRef> = self
            .directory_refs(ident, &named)?
            .into_iter()
            .map(|group| (group.uuid, group))
            .collect();

        let read = entries
            .iter()
            .map(|entry| {
                let rule = AccessRule::try_from(&entry.to_pe(self)?);
                let mut receivers: Vec<_> = receivers_of(entry)
                    .iter()
                    .filter_map(|uuid| groups.get(uuid).cloned())
                    .collect();
                receivers.sort_by(|a, b| a.name.cmp(&b.name));
                Ok(rule.map(|rule| DirectoryAccessRule { rule, receivers }))
            })
            .collect::<Result<Vec<_>, OperationError>>()?;
        Ok(sort_out(read))
    }
}

impl QueryServerWriteTransaction<'_> {
    /// Change a rule as `ident`, if all of it still is as their page said. `seen` is the
    /// [id](DirectoryAccessRuleDetail::seen) that it had there.
    ///
    /// The caller must only commit after [`AccessRuleChanged::Done`].
    #[instrument(level = "debug", skip_all)]
    pub fn access_rule_change(
        &mut self,
        ident: &Identity,
        uuid: Uuid,
        seen: &str,
        change: &ModifyRequest,
    ) -> Result<AccessRuleChanged, OperationError> {
        // So only who can see the rule learns that it is there, or that it changed.
        let filter = Filter::from_rw(ident, &whole_rule(Some(uuid)), self)?;
        let before = self
            .ident_search(ident, filter)?
            .pop()
            .filter(|entry| !is_of_delegation(entry))
            .ok_or(OperationError::NoMatchingEntries)?;
        if seen_id(&before) != seen {
            return Ok(AccessRuleChanged::Conflict);
        }
        let event = ModifyEvent::from_message(ident.clone(), change, self)?;
        self.modify(&event)?;
        Ok(AccessRuleChanged::Done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubidm_proto::access_rule::AccessRuleConditions;
    use time::OffsetDateTime;

    const ADMIN: Uuid = Uuid::from_u128(0x2f34_0000_0000_4000_8000_0000_0000_0001);
    const READER: Uuid = Uuid::from_u128(0x2f34_0000_0000_4000_8000_0000_0000_0002);
    const TEAM: Uuid = Uuid::from_u128(0x2f34_0000_0000_4000_8000_0000_0000_0003);
    const RULE: Uuid = Uuid::from_u128(0x2f34_0000_0000_4000_8000_0000_0000_0004);

    fn person(name: &str, uuid: Uuid) -> EntryInitNew {
        entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::Person.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::DisplayName, Value::new_utf8s(name)),
            (Attribute::Uuid, Value::Uuid(uuid))
        )
    }

    /// For the members of TEAM, to read `reads` of `class`.
    fn rule(name: &str, uuid: Uuid, class: EntryClass, reads: &[Attribute]) -> EntryInitNew {
        let mut acp = entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (
                Attribute::Class,
                EntryClass::AccessControlProfile.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlTargetScope.to_value()
            ),
            (
                Attribute::Class,
                EntryClass::AccessControlReceiverGroup.to_value()
            ),
            (Attribute::Class, EntryClass::AccessControlSearch.to_value()),
            (Attribute::Name, Value::new_iname(name)),
            (Attribute::Uuid, Value::Uuid(uuid)),
            (Attribute::AcpReceiverGroup, Value::ReferN(TEAM)),
            (
                Attribute::AcpTargetScope,
                Value::JsonFilt(ProtoFilter::Eq(
                    Attribute::Class.to_string(),
                    class.to_string()
                ))
            )
        );
        for attr in reads {
            acp.add_ava(Attribute::AcpSearchAttr, Value::new_iutf8n(attr.as_str()));
        }
        acp
    }

    async fn setup(server: &QueryServer) {
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        txn.internal_create(vec![
            person("admin_of_rules", ADMIN),
            person("reader", READER),
            entry_init!(
                (Attribute::Class, EntryClass::Object.to_value()),
                (Attribute::Class, EntryClass::Group.to_value()),
                (Attribute::Name, Value::new_iname("team")),
                (Attribute::Uuid, Value::Uuid(TEAM)),
                (Attribute::Member, Value::ReferN(READER))
            ),
            rule(
                "team_sees_targets",
                RULE,
                EntryClass::ScimProvisioningTarget,
                &[Attribute::Class, Attribute::Name],
            ),
        ])
        .expect("create");
        txn.internal_modify_uuid(
            UUID_IDM_ACCESS_CONTROL_ADMINS,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(ADMIN)),
        )
        .expect("modify");
        txn.commit().expect("commit");
    }

    async fn session(server: &QueryServer, uuid: Uuid, unlocked: bool) -> Identity {
        let mut txn = server.read().await.expect("txn");
        let entry = txn.internal_search_uuid(uuid).expect("entry");
        if unlocked {
            Identity::from_impersonate_entry_readwrite(entry)
        } else {
            Identity::from_impersonate_entry_readonly(entry)
        }
    }

    async fn seen(server: &QueryServer) -> String {
        let admin = session(server, ADMIN, false).await;
        let mut txn = server.read().await.expect("txn");
        txn.directory_access_rule(&admin, RULE).expect("rule").seen
    }

    /// Otherwise a rule would be missing without a word, or be shown with a part of it.
    #[test]
    fn what_is_shown_is_what_must_be_readable() {
        fn named(filter: &ProtoFilter, attrs: &mut BTreeSet<String>) {
            match filter {
                ProtoFilter::Eq(attr, _) | ProtoFilter::Pres(attr) => {
                    attrs.insert(attr.clone());
                }
                ProtoFilter::Or(terms) | ProtoFilter::And(terms) => {
                    terms.iter().for_each(|term| named(term, attrs));
                }
                other => panic!("{other:?}"),
            }
        }
        let mut attrs = BTreeSet::from([Attribute::Name.to_string()]);
        for term in AccessRule::readable() {
            named(&term, &mut attrs);
        }
        let shown: BTreeSet<String> = SHOWN.iter().map(|attr| attr.to_string()).collect();
        assert_eq!(attrs, shown);
    }

    #[qs_test]
    async fn test_directory_access_rules_for_an_administrator(server: &QueryServer) {
        setup(server).await;
        let locked = session(server, ADMIN, false).await;
        let unlocked = session(server, ADMIN, true).await;
        let mut txn = server.read().await.expect("txn");

        let list = txn.directory_access_rules(&locked).expect("rules");
        assert_eq!(list.unreadable, Vec::<String>::new());
        let rules = list.rules;
        assert!(rules.len() > 50);
        assert!(rules.is_sorted_by(|a, b| a.rule.name <= b.rule.name));

        let found = txn.directory_access_rule(&locked, RULE).expect("rule");
        assert!(rules.contains(&found.shown));
        let AccessRule {
            name,
            enabled,
            conditions,
            grants,
            ..
        } = &found.shown.rule;
        assert_eq!(name, "team_sees_targets");
        assert!(enabled);
        assert_eq!(conditions, &AccessRuleConditions::default());
        assert_eq!(
            grants.read,
            Some(vec!["class".to_string(), "name".to_string()])
        );
        assert_eq!(found.shown.receivers.len(), 1);
        assert_eq!(found.shown.receivers[0].name, "team");
        // Every change takes an unlocked session.
        assert!(found.may_change && !found.change_now);
        assert!(!found.is_for_reader);
        let found = txn.directory_access_rule(&unlocked, RULE).expect("rule");
        assert!(found.may_change && found.change_now);

        // The one that gives them this right.
        let own = txn
            .directory_access_rule(&locked, UUID_IDM_ACP_ACP_MANAGE_V1)
            .expect("rule");
        assert!(own.is_for_reader && own.shown.rule.is_protected());

        // Another kind of entry is not a rule.
        for uuid in [TEAM, Uuid::new_v4()] {
            assert_eq!(
                txn.directory_access_rule(&unlocked, uuid).err(),
                Some(OperationError::NoMatchingEntries)
            );
        }
    }

    #[qs_test]
    async fn test_directory_access_rules_for_others(server: &QueryServer) {
        setup(server).await;
        let reader = session(server, READER, true).await;
        let mut txn = server.read().await.expect("txn");
        assert_eq!(
            txn.directory_access_rules(&reader),
            Ok(DirectoryAccessRuleList::default())
        );
        assert_eq!(
            txn.directory_access_rule(&reader, RULE).err(),
            Some(OperationError::NoMatchingEntries)
        );
        drop(txn);

        // They can read all but when a rule ends. So there is none, and not one without an end.
        let but_the_end: Vec<_> = SHOWN
            .iter()
            .filter(|attr| **attr != Attribute::AcpTimeRestrictionEnd)
            .cloned()
            .chain([Attribute::Uuid])
            .collect();
        let sees_rules = Uuid::new_v4();
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        txn.internal_create(vec![rule(
            "team_sees_rules",
            sees_rules,
            EntryClass::AccessControlProfile,
            &but_the_end,
        )])
        .expect("create");
        txn.commit().expect("commit");
        let mut txn = server.read().await.expect("txn");
        assert_eq!(
            txn.directory_access_rules(&reader),
            Ok(DirectoryAccessRuleList::default())
        );
        drop(txn);

        // With that too, they can look, and change nothing.
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        txn.internal_modify_uuid(
            sees_rules,
            &ModifyList::new_append(
                Attribute::AcpSearchAttr,
                Value::new_iutf8n(Attribute::AcpTimeRestrictionEnd.as_str()),
            ),
        )
        .expect("modify");
        txn.commit().expect("commit");
        let mut txn = server.read().await.expect("txn");
        let found = txn.directory_access_rule(&reader, RULE).expect("rule");
        assert!(found.is_for_reader);
        assert!(!found.may_change && !found.change_now);
    }

    #[qs_test]
    async fn test_directory_access_rule_has_another_id_after_a_change(server: &QueryServer) {
        setup(server).await;
        let first = seen(server).await;
        assert_eq!(seen(server).await, first);

        let mut before = first;
        let end = OffsetDateTime::UNIX_EPOCH + duration_from_epoch_now() + time::Duration::hours(1);
        for modify in [
            Modify::Present(Attribute::AcpTimeRestrictionEnd, Value::DateTime(end)),
            Modify::Purged(Attribute::AcpTimeRestrictionEnd),
            Modify::Present(
                Attribute::AcpSearchAttr,
                Value::new_iutf8n(Attribute::Description.as_str()),
            ),
            Modify::Present(Attribute::AcpEnable, Value::Bool(false)),
        ] {
            let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
            txn.internal_modify_uuid(RULE, &ModifyList::new_list(vec![modify]))
                .expect("modify");
            txn.commit().expect("commit");
            let after = seen(server).await;
            assert_ne!(after, before);
            before = after;
        }
    }

    /// A delegation is two entries in one, and has a page of its own.
    #[qs_test]
    async fn test_directory_access_rules_without_delegations(server: &QueryServer) {
        setup(server).await;
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        txn.internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("office"))
        )])
        .expect("create");
        txn.delegation_grant(
            &Identity::from_internal(),
            "helpdesk",
            "team",
            "office",
            None,
        )
        .expect("grant");
        txn.commit().expect("commit");

        let admin = session(server, ADMIN, true).await;
        let mut txn = server.read().await.expect("txn");
        let all = txn
            .internal_search(filter!(f_eq(
                Attribute::Class,
                EntryClass::AccessControlProfile.into()
            )))
            .expect("search");
        let of_delegations = all
            .iter()
            .filter(|entry| {
                entry.attribute_equality(
                    Attribute::Class,
                    &EntryClass::AccessControlTargetDelegatedScope.into(),
                )
            })
            .count();
        assert!(of_delegations > 0);
        let rules = txn.directory_access_rules(&admin).expect("rules").rules;
        assert_eq!(rules.len(), all.len() - of_delegations);
    }

    #[qs_test]
    async fn test_directory_access_rule_that_cant_be_shown(server: &QueryServer) {
        setup(server).await;
        let admin = session(server, ADMIN, false).await;
        let mut txn = server.read().await.expect("txn");
        let shown = txn.directory_access_rule(&admin, RULE).expect("rule").shown;
        let broken = |rule: &str| {
            Err(AccessRuleUnreadable {
                rule: rule.to_string(),
                attribute: "acp_enable",
            })
        };
        // The others stay in the list.
        assert_eq!(
            sort_out(vec![broken("b"), Ok(shown.clone()), broken("a")]),
            DirectoryAccessRuleList {
                rules: vec![shown],
                unreadable: vec!["a".to_string(), "b".to_string()],
            }
        );
    }

    #[qs_test]
    async fn test_access_rule_change(server: &QueryServer) {
        async fn change(
            server: &QueryServer,
            ident: &Identity,
            uuid: Uuid,
            seen: &str,
            request: &ModifyRequest,
        ) -> Result<AccessRuleChanged, OperationError> {
            let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
            let changed = txn.access_rule_change(ident, uuid, seen, request)?;
            if changed == AccessRuleChanged::Done {
                txn.commit().expect("commit");
            }
            Ok(changed)
        }

        setup(server).await;
        let locked = session(server, ADMIN, false).await;
        let unlocked = session(server, ADMIN, true).await;
        let reader = session(server, READER, true).await;
        let conditions = AccessRuleConditions {
            require_reauth: true,
            ..Default::default()
        };
        let mut txn = server.read().await.expect("txn");
        let old = txn.directory_access_rule(&locked, RULE).expect("rule");
        drop(txn);
        let (filter, modlist) = old
            .shown
            .rule
            .set_conditions(&conditions, OffsetDateTime::UNIX_EPOCH)
            .expect("valid")
            .expect("a change");
        let request = ModifyRequest::new(filter, modlist);

        // Someone lets the rule read more. Its conditions are still the same.
        let mut txn = server.write(duration_from_epoch_now()).await.expect("txn");
        txn.internal_modify_uuid(
            RULE,
            &ModifyList::new_append(
                Attribute::AcpSearchAttr,
                Value::new_iutf8n(Attribute::Description.as_str()),
            ),
        )
        .expect("modify");
        txn.commit().expect("commit");
        assert_eq!(
            change(server, &unlocked, RULE, &old.seen, &request).await,
            Ok(AccessRuleChanged::Conflict)
        );

        let now = seen(server).await;
        assert_ne!(now, old.seen);
        assert_eq!(
            change(server, &locked, RULE, &now, &request).await,
            Err(OperationError::AccessDenied)
        );
        // To who can't see the rule, it isn't there. A group is not a rule.
        for (ident, uuid) in [(&reader, RULE), (&unlocked, TEAM)] {
            assert_eq!(
                change(server, ident, uuid, &now, &request).await,
                Err(OperationError::NoMatchingEntries)
            );
        }
        assert_eq!(seen(server).await, now);

        assert_eq!(
            change(server, &unlocked, RULE, &now, &request).await,
            Ok(AccessRuleChanged::Done)
        );
        let mut txn = server.read().await.expect("txn");
        let new = txn.directory_access_rule(&locked, RULE).expect("rule");
        assert_eq!(new.shown.rule.conditions, conditions);
    }
}
