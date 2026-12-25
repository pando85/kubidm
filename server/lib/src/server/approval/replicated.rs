//! Kubidm: the approval gate on changes that meet by replication.
//!
//! An approved request puts a group in a high privilege group while the group holds exactly
//! the members that were approved. On another server, which has not heard of that yet, the
//! group is an ordinary one, and members can be added to it. The approval is not for those
//! members. So the server where the two changes meet takes them out again, in the same
//! transaction, as if the nesting had come first and the gate had refused them.
//!
//! # Who is not approved
//!
//! See [`unapproved_members`]. It only depends on replicated content: the requests that were
//! executed (they are never deleted), their policies and the groups.
//!
//! For this, a request that was executed stays executed: a server that had not heard of it can end
//! it later in another way, and the newest state would win.
//!
//! # Where the changes meet
//!
//! Members are also added in ways that rightly skip the gate, by the server itself, and are
//! then replicated. So a member is only taken out by a server that had one of the two changes,
//! received the other one now, and whose supplier did not know the first. Then neither was made
//! with knowledge of the other. Whichever way the changes travel, the first server that has
//! both of them is such a server, because its supplier had only one. In every other case, as in
//! a refresh, a server only reports.
//!
//! The nesting is as new as the newer one of its request and the member list that has it: a list
//! wins as a whole, so a nesting that was ended can come back.
//!
//! That the supplier knows a change follows from the change ranges that it sends. A change that
//! is too old to be in them counts as known.
//!
//! # What is never taken out
//!
//! - what a migration file of the operator may have added, see [`migration_may_have_added`];
//! - built-in entries, and the last member of a built-in group;
//! - anyone, if nobody else that is high privilege could sign in.

use super::{
    approval_group_membership_stored, approval_policy_covers, approval_policy_entry_enabled,
    approval_request_operation_details, approval_request_operation_type, approval_request_state,
};
use crate::idm::account::Account;
use crate::plugins::approval_gate::{approval_gate_enabled, is_high_privilege_group};
use crate::prelude::*;
use crate::repl::cid::Cid;
use kubidm_proto::v1::{ApprovalOperationType, ApprovalRequestState};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

/// How to add the member properly, for the log and the audit event.
const HOW_TO_ADD: &str = "To add the member, file an approval request for this group: kubidm system approval request create --operation group_membership_high_privilege";

/// The newest change of each server that the supplier of a pull has.
pub(crate) type SupplierRanges = BTreeMap<Uuid, Duration>;

/// An executed request to add `member` to the high privilege group `target`.
struct ExecutedRequest {
    entry: Arc<EntrySealedCommitted>,
    target: Uuid,
    member: Uuid,
    /// The nested members that a group `member` was approved with. `None` for another member, and
    /// for a request from before they were recorded.
    contents: Option<BTreeSet<Uuid>>,
}

impl ExecutedRequest {
    /// Whether this request approved `member` as a direct member of `group`.
    fn approves(&self, group: Uuid, member: Uuid) -> bool {
        (self.target == group && self.member == member)
            || self.contents.as_ref().is_some_and(|contents| {
                (self.member == group || contents.contains(&group)) && contents.contains(&member)
            })
    }
}

/// A direct member of a high privilege group that was put there by an approved request, that
/// neither this request nor another one approved.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct UnapprovedMember {
    pub(crate) group: Uuid,
    pub(crate) member: Uuid,
    pub(crate) request: Uuid,
    /// The high privilege group, and the group that the request put in it.
    pub(crate) target: Uuid,
    pub(crate) nested: Uuid,
}

/// The change that last wrote `attr`.
fn changed_at(entry: &EntrySealedCommitted, attr: &Attribute) -> Option<Cid> {
    entry.get_changestate().get_attr_cid(attr).copied()
}

fn members(entry: &EntrySealedCommitted) -> BTreeSet<Uuid> {
    entry
        .get_ava_refer(Attribute::Member)
        .cloned()
        .unwrap_or_default()
}

fn is_class(entry: &EntrySealedCommitted, class: EntryClass) -> bool {
    entry.attribute_equality(Attribute::Class, &class.into())
}

fn is_executed(entry: &EntrySealedCommitted) -> bool {
    is_class(entry, EntryClass::ApprovalRequest)
        && approval_request_operation_type(entry)
            .is_ok_and(|op| op == ApprovalOperationType::GroupMembershipHighPrivilege)
        && approval_request_state(entry).is_ok_and(|state| state == ApprovalRequestState::Consumed)
}

fn find_live(
    qs: &mut QueryServerWriteTransaction,
    uuid: Uuid,
) -> Result<Option<Arc<EntrySealedCommitted>>, OperationError> {
    match qs.internal_search_uuid(uuid) {
        Ok(entry) => Ok(Some(entry)),
        Err(OperationError::NoMatchingEntries) => Ok(None),
        Err(err) => Err(err),
    }
}

fn executed_requests(
    qs: &mut QueryServerWriteTransaction,
) -> Result<Vec<ExecutedRequest>, OperationError> {
    let entries = qs.internal_search(filter!(f_and!([
        f_eq(Attribute::Class, EntryClass::ApprovalRequest.into()),
        f_eq(
            Attribute::ApprovalState,
            PartialValue::new_iutf8(ApprovalRequestState::Consumed.as_str())
        )
    ])))?;
    Ok(entries
        .into_iter()
        .filter(|entry| is_executed(entry))
        .filter_map(|entry| {
            let target = entry.get_ava_single_refer(Attribute::ApprovalTarget)?;
            let details = approval_request_operation_details(&entry).ok()?;
            // A malformed request approves nobody, and nobody is taken out because of it.
            let (member, contents) = approval_group_membership_stored(&details).ok()?;
            Some(ExecutedRequest {
                entry,
                target,
                member,
                contents,
            })
        })
        .collect())
}

/// Whether the policy of `request` has gated high privilege memberships ever since the request
/// was filed. If it was disabled in between, members could be added without an approval, and
/// nothing tells who was.
fn gated_since_filed(
    qs: &mut QueryServerWriteTransaction,
    request: &EntrySealedCommitted,
) -> Result<bool, OperationError> {
    let Some(policy) = request.get_ava_single_refer(Attribute::ApprovalRequestPolicy) else {
        return Ok(false);
    };
    let Some(policy) = find_live(qs, policy)? else {
        return Ok(false);
    };
    let enabled_at = changed_at(&policy, &Attribute::ApprovalPolicyEnabled)
        .or_else(|| changed_at(&policy, &Attribute::Class));
    Ok(approval_policy_entry_enabled(&policy)
        && approval_policy_covers(
            &policy,
            &ApprovalOperationType::GroupMembershipHighPrivilege,
        )
        && enabled_at
            .zip(changed_at(request, &Attribute::Class))
            .is_some_and(|(enabled, filed)| enabled <= filed))
}

/// The members without an approval in the groups that an approved request put in a high
/// privilege group, and in the approved groups nested in them. Nothing is said about groups that
/// are high privilege for another reason: nothing tells who was in them before the gate.
fn unapproved_members(
    qs: &mut QueryServerWriteTransaction,
) -> Result<Vec<UnapprovedMember>, OperationError> {
    let requests = executed_requests(qs)?;
    let mut found = BTreeSet::new();
    for request in &requests {
        if request.contents.is_none() || !gated_since_filed(qs, &request.entry)? {
            continue;
        }
        // Only while the approved nesting is there.
        if !find_live(qs, request.target)?.is_some_and(|target| {
            is_high_privilege_group(target.as_ref()) && members(&target).contains(&request.member)
        }) {
            continue;
        }
        let mut seen = BTreeSet::new();
        let mut todo = vec![request.member];
        while let Some(uuid) = todo.pop() {
            if !seen.insert(uuid) {
                continue;
            }
            let Some(group) =
                find_live(qs, uuid)?.filter(|entry| is_class(entry, EntryClass::Group))
            else {
                continue;
            };
            for member in members(&group) {
                if requests.iter().any(|other| other.approves(uuid, member)) {
                    todo.push(member);
                } else if member != uuid && member >= DYNAMIC_RANGE_MINIMUM_UUID {
                    found.insert(UnapprovedMember {
                        group: uuid,
                        member,
                        request: request.entry.get_uuid(),
                        target: request.target,
                        nested: request.member,
                    });
                }
            }
        }
    }
    Ok(found.into_iter().collect())
}

/// Whether a migration file of the operator may have written the members of `group`: one was
/// applied after `request` was filed, on the server that wrote them last. Migration files rightly
/// skip the gate, and leave the time and server of their last run.
fn migration_may_have_added(
    qs: &mut QueryServerWriteTransaction,
    group: &EntrySealedCommitted,
    request: &EntrySealedCommitted,
) -> Result<bool, OperationError> {
    let Some((written, filed)) =
        changed_at(group, &Attribute::Member).zip(changed_at(request, &Attribute::Class))
    else {
        return Ok(true);
    };
    Ok(qs
        .internal_search(filter!(f_eq(
            Attribute::Class,
            EntryClass::AssertionNonce.into()
        )))?
        .iter()
        .filter_map(|run| changed_at(run, &Attribute::S256))
        .any(|run| run.s_uuid == written.s_uuid && run.ts >= filed.ts && run.ts <= written.ts))
}

/// Whether someone who is high privilege could still sign in without the entries `removed`,
/// and without the members of those that are groups.
fn others_can_administrate(
    qs: &mut QueryServerWriteTransaction,
    removed: &BTreeSet<Uuid>,
) -> Result<bool, OperationError> {
    let ct = qs.get_curtime();
    let accounts = qs.internal_search(filter!(f_and!([
        f_eq(Attribute::Class, EntryClass::Account.into()),
        f_eq(
            Attribute::MemberOf,
            PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE)
        )
    ])))?;
    Ok(accounts.iter().any(|account| {
        !removed.contains(&account.get_uuid())
            && account
                .get_ava_refer(Attribute::MemberOf)
                .is_none_or(|groups| groups.is_disjoint(removed))
            && [
                Attribute::PrimaryCredential,
                Attribute::PassKeys,
                Attribute::AttestedPasskeys,
            ]
            .into_iter()
            .any(|attr| account.attribute_pres(attr))
            && Account::check_within_valid_time(
                ct,
                account
                    .get_ava_single_datetime(Attribute::AccountValidFrom)
                    .as_ref(),
                account
                    .get_ava_single_datetime(Attribute::AccountExpire)
                    .as_ref(),
            )
    }))
}

/// Whether `change` is known to a supplier with `ranges`. One that is too old to be in the ranges
/// counts as known.
fn supplier_knows(ranges: &SupplierRanges, trim: &Cid, change: Option<Cid>) -> bool {
    change.is_none_or(|change| {
        change.ts <= trim.ts
            || ranges
                .get(&change.s_uuid)
                .is_some_and(|newest| *newest >= change.ts)
    })
}

impl QueryServerWriteTransaction<'_> {
    /// Kubidm: after a pull and the update of `memberof`, take out the members that became high
    /// privilege without an approval because two changes met here, and report the others. See
    /// the module documentation.
    #[instrument(level = "debug", skip_all)]
    pub(crate) fn approval_gate_replicated(
        &mut self,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
    ) -> Result<(), OperationError> {
        self.approval_gate_keep_executed(pre_cand, cand)?;
        // How the entries that this pull changed were before.
        let before: BTreeMap<Uuid, &Arc<EntrySealedCommitted>> = pre_cand
            .iter()
            .zip(cand)
            .filter(|(pre, post)| {
                ((is_executed(pre) || is_executed(post))
                    && changed_at(pre, &Attribute::ApprovalState)
                        != changed_at(post, &Attribute::ApprovalState))
                    || (is_class(post, EntryClass::Group) && members(pre) != members(post))
            })
            .map(|(pre, post)| (post.get_uuid(), pre))
            .collect();
        if before.is_empty() {
            return Ok(());
        }
        let ranges = self.replication_supplier.clone();
        let trim = *self.trim_cid();

        let unapproved = unapproved_members(self)?;
        let mut remove: BTreeMap<Uuid, BTreeMap<Uuid, Uuid>> = BTreeMap::new();
        let mut kept: BTreeMap<(Uuid, Uuid), (Uuid, &str)> = BTreeMap::new();
        let mut migrated: BTreeSet<(Uuid, Uuid)> = BTreeSet::new();
        for found in &unapproved {
            let (Some(group), Some(request), Some(target)) = (
                find_live(self, found.group)?,
                find_live(self, found.request)?,
                find_live(self, found.target)?,
            ) else {
                continue;
            };
            let group_before = before.get(&found.group).copied().unwrap_or(&group);
            let request_before = before.get(&found.request).copied().unwrap_or(&request);
            let target_before = before.get(&found.target).copied().unwrap_or(&target);
            let had_member = members(group_before).contains(&found.member);
            // The nesting can also have ended, and be back with a newer list of members.
            let had_nesting =
                is_executed(request_before) && members(target_before).contains(&found.nested);
            let knows = |change: Option<Cid>| supplier_knows(&ranges, &trim, change);
            let known = match (had_member, had_nesting) {
                // They met before.
                (true, true) => continue,
                (true, false) => knows(changed_at(group_before, &Attribute::Member)),
                (false, true) => {
                    knows(changed_at(request_before, &Attribute::ApprovalState))
                        && knows(changed_at(target_before, &Attribute::Member))
                }
                (false, false) => true,
            };
            let edge = (found.group, found.member);
            if known {
                kept.entry(edge).or_insert((
                    found.request,
                    "the server that sent the changes had both of them, or they are too old to tell",
                ));
            } else if migration_may_have_added(self, &group, &request)? {
                migrated.insert(edge);
                kept.insert(edge, (found.request, "a migration file may have added it"));
            } else {
                remove
                    .entry(found.group)
                    .or_default()
                    .insert(found.member, found.request);
            }
        }
        // A group can be under more than one request, as when it was approved again. The older
        // ones, that every server knows, don't make up for the one that met the member now.
        for (group, member) in &migrated {
            if let Some(removed) = remove.get_mut(group) {
                removed.remove(member);
            }
        }
        remove.retain(|_, removed| !removed.is_empty());
        kept.retain(|(group, member), _| {
            !remove
                .get(group)
                .is_some_and(|removed| removed.contains_key(member))
        });

        for ((group, member), (request, reason)) in &kept {
            security_error!(
                %group, %member, %request, reason,
                "a member of a high privilege group has no approval, and is kept. Check whether it should be there. {HOW_TO_ADD}"
            );
        }
        self.approval_gate_warn_replicated(&before, &unapproved)?;
        self.approval_gate_take_out(remove)
    }

    /// A request that was executed stays executed. A server that had not heard of it can end it
    /// later in another way, such as when its time is up or its policy is disabled, and the newest
    /// state wins. Every server that knows better writes it again.
    fn approval_gate_keep_executed(
        &mut self,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
    ) -> Result<(), OperationError> {
        for (pre, post) in pre_cand.iter().zip(cand) {
            if is_executed(pre)
                && !is_executed(post)
                && post.mask_recycled_ts().is_some()
                && is_class(post, EntryClass::ApprovalRequest)
            {
                warn!(
                    request = %post.get_uuid(),
                    "another server ended an approval request that was executed already. It stays executed"
                );
                self.approval_request_set_state(post.get_uuid(), ApprovalRequestState::Consumed)?;
            }
        }
        Ok(())
    }

    /// Take the members out of their groups: for each group, the members with the request that
    /// put the group in a high privilege group.
    fn approval_gate_take_out(
        &mut self,
        mut remove: BTreeMap<Uuid, BTreeMap<Uuid, Uuid>>,
    ) -> Result<(), OperationError> {
        // Never empty a built-in group.
        let mut emptied = Vec::new();
        for (group, removed) in &remove {
            if *group < DYNAMIC_RANGE_MINIMUM_UUID
                && find_live(self, *group)?
                    .is_none_or(|entry| members(&entry).iter().all(|m| removed.contains_key(m)))
            {
                emptied.push(*group);
            }
        }
        for group in emptied {
            security_error!(
                %group, members = ?remove.remove(&group),
                "members of a built-in high privilege group have no approval, and are kept because the group would be empty without them. Check whether they should be there. {HOW_TO_ADD}"
            );
        }
        if remove.is_empty() {
            return Ok(());
        }

        let removed: BTreeSet<Uuid> = remove.values().flat_map(BTreeMap::keys).copied().collect();
        if !others_can_administrate(self, &removed)? {
            security_error!(
                members = ?remove,
                "members of high privilege groups have no approval, and are kept because no other high privilege account could sign in. Check whether they should be there. {HOW_TO_ADD}"
            );
            return Ok(());
        }

        for (group, removed) in &remove {
            self.internal_modify_uuid(
                *group,
                &ModifyList::new_list(
                    removed
                        .keys()
                        .map(|member| {
                            Modify::Removed(Attribute::Member, PartialValue::Refer(*member))
                        })
                        .collect(),
                ),
            )?;
            for (member, request) in removed {
                security_error!(
                    %group, %member, %request,
                    "took a member out of a high privilege group: it was added on one server while an approved request made the group high privilege on another, and has no approval. {HOW_TO_ADD}"
                );
                self.audit_approval_member_rejected(*request, *group, *member, HOW_TO_ADD);
            }
        }
        Ok(())
    }

    /// Warn of what looks like a way around the gate, where the content doesn't tell it from a
    /// permitted change.
    fn approval_gate_warn_replicated(
        &mut self,
        before: &BTreeMap<Uuid, &Arc<EntrySealedCommitted>>,
        unapproved: &[UnapprovedMember],
    ) -> Result<(), OperationError> {
        if !approval_gate_enabled(self)? {
            return Ok(());
        }
        let requests = executed_requests(self)?;
        for (uuid, pre) in before {
            if is_executed(pre) {
                // Or restored on more than one, see approval_gate_keep_executed.
                security_error!(
                    request = %uuid,
                    "more than one server recorded that an approval request was executed. Check that its member should be in the group"
                );
                continue;
            }
            let Some(group) = find_live(self, *uuid)?.filter(|group| {
                is_class(group, EntryClass::Group)
                    && is_high_privilege_group(group.as_ref())
                    && is_high_privilege_group(pre.as_ref())
            }) else {
                continue;
            };
            for member in members(&group).difference(&members(pre)) {
                if !requests
                    .iter()
                    .any(|request| request.approves(*uuid, *member))
                    && !unapproved
                        .iter()
                        .any(|found| found.group == *uuid && found.member == *member)
                {
                    security_error!(
                        group = %uuid, %member,
                        "another server added a member to a high privilege group without an approval request. It may have come back because two servers changed the group at once, or have been added while the approval policy was off there. Check whether it should be there"
                    );
                }
            }
        }
        Ok(())
    }

    /// Kubidm: report the members of high privilege groups without an approval that are already
    /// here, such as from before servers took them out. They are kept. For a start or a refresh.
    pub(crate) fn approval_gate_report_unapproved(&mut self) -> Result<(), OperationError> {
        for UnapprovedMember {
            group,
            member,
            request,
            ..
        } in unapproved_members(self)?
        {
            security_error!(
                %group, %member, %request,
                "a member of a high privilege group has no approval, and is kept. Check whether it should be there. {HOW_TO_ADD}"
            );
        }
        Ok(())
    }
}
