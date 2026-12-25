//! Kubidm: the approval gate on changes that meet by replication.
//!
//! The gate applies on the server where a change is made, to what this server knows. After
//! replication, a high privilege group can have a member that no approval is for.
//!
//! # What a server does
//!
//! It reports such a member in the log and in the audit log, and changes nothing. An
//! administrator decides. Each server reports a member when it first has both changes, and
//! again at every start and refresh while the member is there without an approval.
//!
//! It does not take the member out. That would write the whole list of members again, and undo
//! what other servers changed in it at the same time.
//!
//! With each pull a supplier now also says what it has. When the approval and a change of the
//! members meet here, and the supplier had only one of them, neither was made with knowledge of
//! the other, and the report says so: [`Knowledge::Unaware`]. This holds because a server has
//! everything that the author of a change had when it made it. It is about the last change of the
//! list of members: an earlier one can have added the member.
//!
//! Still, a report is not a proof. A migration file or the recovery command may
//! have added the member, an older list of members may have come back, or this server may not
//! have the approval yet.
//!
//! # A request that was executed stays executed
//!
//! A server that had not heard of the execution can end the request later in another way, and the
//! newest state would win. The membership exists, so that state would be wrong, and the
//! report depends on it.

use super::{
    approval_enabled_policies, approval_group_membership_stored, approval_policy_covers,
    approval_policy_entry_enabled, approval_request_operation_details,
    approval_request_operation_type, approval_request_state,
};
use crate::audit::MemberWithoutApproval;
use crate::plugins::approval_gate::is_high_privilege_group;
use crate::prelude::*;
use crate::repl::cid::Cid;
use kubidm_proto::v1::{ApprovalOperationType, ApprovalRequestState};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

/// What to do about a reported member, for the log and the audit event.
const REMEDY: &str = "Check whether the member should be in the group. If not, remove it. If it should, file an approval request for this group and member, and execute it: kubidm system approval request create --operation group_membership_high_privilege";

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
    /// Whether this request approved `member` as a direct member of `group`, which is its target or
    /// a group in it.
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

/// Whether this server knows that the request ended without being executed.
fn has_ended(entry: &EntrySealedCommitted) -> bool {
    approval_request_state(entry).is_ok_and(|state| {
        !matches!(
            state,
            ApprovalRequestState::Pending
                | ApprovalRequestState::Escalated
                | ApprovalRequestState::Approved
                | ApprovalRequestState::Consumed
        )
    })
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
            // A malformed request approves nobody.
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

/// The change that turned the enabled `policy` on. This is not the last change of
/// `approval_policy_enabled`, because enabling it again writes that too: see
/// [`QueryServerWriteTransaction::approval_policy_enable`].
fn policy_enabled_at(policy: &EntrySealedCommitted) -> Option<Cid> {
    changed_at(policy, &Attribute::Class)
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
    Ok(approval_policy_entry_enabled(&policy)
        && approval_policy_covers(
            &policy,
            &ApprovalOperationType::GroupMembershipHighPrivilege,
        )
        && policy_enabled_at(&policy)
            .zip(changed_at(request, &Attribute::Class))
            .is_some_and(|(enabled, filed)| enabled <= filed))
}

/// The members without an approval in the groups that an approved request put in a high
/// privilege group, and in the approved groups nested in them. Nothing is said about groups that
/// are high privilege for another reason: nothing tells who was in them before the gate.
fn unapproved_members(
    qs: &mut QueryServerWriteTransaction,
    requests: &[ExecutedRequest],
) -> Result<Vec<UnapprovedMember>, OperationError> {
    let mut found = BTreeSet::new();
    for request in requests {
        if request.contents.is_none() || !gated_since_filed(qs, &request.entry)? {
            continue;
        }
        // Only while the approved nesting is there.
        if !find_live(qs, request.target)?.is_some_and(|target| {
            is_high_privilege_group(target.as_ref()) && members(&target).contains(&request.member)
        }) {
            continue;
        }
        // An approval counts for `target`, and for the approved groups in it: a group can be
        // approved into one of those later. One that is for another high privilege group doesn't.
        let mut reached = BTreeSet::from([request.target]);
        let mut unapproved = Vec::new();
        let mut todo = vec![request.member];
        while !todo.is_empty() {
            while let Some(uuid) = todo.pop() {
                if !reached.insert(uuid) {
                    continue;
                }
                if let Some(group) =
                    find_live(qs, uuid)?.filter(|entry| is_class(entry, EntryClass::Group))
                {
                    unapproved.extend(members(&group).into_iter().map(|member| (uuid, member)));
                }
            }
            // A group that was reached meanwhile can have the approval of an earlier member.
            unapproved.retain(|(group, member)| {
                let approved = requests.iter().any(|other| {
                    other.approves(*group, *member) && reached.contains(&other.target)
                });
                if approved {
                    todo.push(*member);
                }
                !approved
            });
        }
        found.extend(
            unapproved
                .into_iter()
                .filter(|(group, member)| member != group && *member >= DYNAMIC_RANGE_MINIMUM_UUID)
                .map(|(group, member)| UnapprovedMember {
                    group,
                    member,
                    request: request.entry.get_uuid(),
                    target: request.target,
                    nested: request.member,
                }),
        );
    }
    Ok(found.into_iter().collect())
}

/// The time since when the gate is on without a break, as far as the enabled policies tell.
fn gate_on_since(qs: &mut QueryServerWriteTransaction) -> Result<Option<Cid>, OperationError> {
    let policies =
        approval_enabled_policies(qs, &ApprovalOperationType::GroupMembershipHighPrivilege)?;
    Ok(policies
        .iter()
        .filter_map(|policy| policy_enabled_at(policy))
        .min())
}

/// What the server where an approval and a change of the members meet can tell about them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Knowledge {
    /// Neither was made with knowledge of the other.
    Unaware,
    /// Nothing can be told: another server had both before, the changes are too old, or the
    /// supplier doesn't say what it has.
    Unknown,
}

impl Knowledge {
    /// For the audit event.
    fn as_str(self) -> &'static str {
        match self {
            Self::Unaware => "unaware_of_each_other",
            Self::Unknown => "unknown",
        }
    }

    /// For the log.
    fn sentence(self) -> &'static str {
        match self {
            Self::Unaware => "The approval of the group and the last change of its members were made on servers that had not heard of each other.",
            Self::Unknown => "It may have been added on another server that did not have all changes yet, by a migration file, or while the approval policy was off, or be an older member that came back.",
        }
    }
}

/// Changes this close to being trimmed may be missing from what a supplier says it has, because
/// its clock and its last trim differ from ours.
const TRIM_MARGIN: Duration = Duration::from_secs(CHANGELOG_MAX_AGE / 7);

impl QueryServerWriteTransaction<'_> {
    /// Whether the supplier of the current pull does not have `change`. False if nobody can tell.
    fn supplier_lacks(&self, change: Cid) -> bool {
        change.ts > self.trim_cid().ts + TRIM_MARGIN
            && self
                .replication_supplier_known
                .as_ref()
                .is_some_and(|known| {
                    known
                        .get(&change.s_uuid)
                        .is_none_or(|newest| *newest < change.ts)
                })
    }

    /// Kubidm: after a pull and the update of `memberof`, report the members of high privilege
    /// groups that are new here and have no approval. See the module documentation.
    #[instrument(level = "debug", skip_all)]
    pub(crate) fn approval_gate_replicated(
        &mut self,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntrySealedCommitted],
    ) -> Result<(), OperationError> {
        self.approval_gate_keep_executed(pre_cand, cand)?;
        // How the groups and requests that matter were before this pull.
        let before: BTreeMap<Uuid, &Arc<EntrySealedCommitted>> = pre_cand
            .iter()
            .zip(cand)
            .filter(|(pre, post)| {
                (is_executed(post) && !is_executed(pre))
                    || (is_class(post, EntryClass::Group) && members(pre) != members(post))
            })
            .map(|(pre, post)| (post.get_uuid(), pre))
            .collect();
        if before.is_empty() {
            return Ok(());
        }

        let requests = executed_requests(self)?;
        // The group and member, with the request that put the group in a high privilege group.
        let mut report: BTreeMap<(Uuid, Uuid), (Option<Uuid>, Knowledge)> = BTreeMap::new();
        for found in unapproved_members(self, &requests)? {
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
            let had_execution = is_executed(request_before);
            let had_nesting = members(target_before).contains(&found.nested);
            // The execution wrote both in one change, unless one was written again later.
            let execution = changed_at(&request, &Attribute::ApprovalState)
                .filter(|change| changed_at(&target, &Attribute::Member) == Some(*change));
            let lacks = |change: Option<Cid>| change.is_some_and(|cid| self.supplier_lacks(cid));
            let unaware = match (had_member, had_execution, had_nesting) {
                // They met here before.
                (true, true, true) => continue,
                // We had the member and nothing of the execution.
                (true, false, false) => {
                    !has_ended(request_before)
                        && execution.is_some()
                        && lacks(changed_at(group_before, &Attribute::Member))
                }
                // We had the execution, and the list of members is new.
                (false, true, true) => lacks(execution),
                _ => false,
            };
            let knowledge = if unaware {
                Knowledge::Unaware
            } else {
                Knowledge::Unknown
            };
            // More than one request can have put the group there. One that is certain counts.
            let edge = report
                .entry((found.group, found.member))
                .or_insert((Some(found.request), knowledge));
            if unaware {
                *edge = (Some(found.request), knowledge);
            }
        }

        // Members added to groups that were high privilege here already. This includes those that
        // no request put there.
        if let Some(since) = gate_on_since(self)? {
            for (uuid, pre) in &before {
                let Some(group) = find_live(self, *uuid)?.filter(|group| {
                    is_class(group, EntryClass::Group)
                        && is_high_privilege_group(group.as_ref())
                        && is_high_privilege_group(pre.as_ref())
                        // An older change needed no approval.
                        && changed_at(group, &Attribute::Member)
                            .is_some_and(|changed| changed > since)
                }) else {
                    continue;
                };
                for member in members(&group).difference(&members(pre)) {
                    if *member >= DYNAMIC_RANGE_MINIMUM_UUID
                        && !requests
                            .iter()
                            .any(|request| request.approves(*uuid, *member))
                    {
                        report
                            .entry((*uuid, *member))
                            .or_insert((None, Knowledge::Unknown));
                    }
                }
            }
        }

        for ((group, member), (request, knowledge)) in report {
            self.approval_gate_report(group, member, request, knowledge)?;
        }
        Ok(())
    }

    /// A request that was executed stays executed, see the module documentation. Every server
    /// that knows better writes it again.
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

    /// Report `member` of `group`, which `request` put in a high privilege group, if it was one.
    fn approval_gate_report(
        &mut self,
        group: Uuid,
        member: Uuid,
        request: Option<Uuid>,
        knowledge: Knowledge,
    ) -> Result<(), OperationError> {
        let Some(group_entry) = find_live(self, group)? else {
            return Ok(());
        };
        let group_name = group_entry.get_display_id();
        let member_name = find_live(self, member)?
            .map(|entry| entry.get_display_id())
            .unwrap_or_else(|| member.to_string());
        // Who wrote the list last, which need not be who added the member.
        let changed_on = changed_at(&group_entry, &Attribute::Member).map(|cid| cid.s_uuid);
        security_error!(
            %group, group_name, %member, member_name, ?request, members_changed_on = ?changed_on,
            "this server knows of no approval for a member of a high privilege group. {} {REMEDY}",
            knowledge.sentence()
        );
        self.audit_approval_member_unapproved(MemberWithoutApproval {
            request,
            group,
            group_name,
            member,
            member_name,
            changed_on,
            knowledge: knowledge.as_str(),
            remedy: REMEDY,
        });
        Ok(())
    }

    /// Kubidm: report the members without an approval that are already here. For a start or a
    /// refresh.
    pub(crate) fn approval_gate_report_unapproved(&mut self) -> Result<(), OperationError> {
        let requests = executed_requests(self)?;
        let report: BTreeMap<(Uuid, Uuid), Uuid> = unapproved_members(self, &requests)?
            .into_iter()
            .map(|found| ((found.group, found.member), found.request))
            .collect();
        for ((group, member), request) in report {
            self.approval_gate_report(group, member, Some(request), Knowledge::Unknown)?;
        }
        Ok(())
    }
}
