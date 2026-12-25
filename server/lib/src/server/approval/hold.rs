//! Kubidm: the groups whose members are held while an approval is open.
//!
//! An approval to add a group to a high privilege group is for the members that the group had
//! when the request was filed. While the request is open, nobody else can be added to the group, nor
//! to the groups nested in it (`plugins::approval_gate` refuses it). A new member would make the
//! request useless anyway, because it can only be executed for the recorded members.
//!
//! # Which groups
//!
//! The group to add and the nested groups that were recorded with the request. Anyone who may add
//! members to a high privilege group can name any group in a request, so filing one must not
//! hold a group that is none of the requester's business. A group is held:
//!
//! - as soon as the request is filed, if the requester may add members to that group themselves;
//! - otherwise from the moment the request is approved.
//!
//! The hold ends with the request: when it is executed, rejected, cancelled or past its time, or
//! when its policy is disabled. A request whose target or requester was deleted can't be executed, so
//! it holds nothing. One whose members differ goes on holding: they can become the same again, and
//! removing a member must not open the group. Whoever filed it and approval admins can cancel it, also when it
//! is approved already.
//!
//! # What is not held
//!
//! - removing members;
//! - members that are recorded in the request, because the approval is for them: so a member who was
//!   removed by mistake can come back;
//! - writes by the server itself, such as migration files;
//! - a SCIM sync. It only writes the members of groups that it owns, and a request can't name a
//!   group that is, or contains, an entry of a sync agreement. So it never meets a hold;
//! - temporary memberships. They don't count in a group that is high privilege, and the request
//!   doesn't record them: so such a member can't be made a permanent one meanwhile;
//! - groups that are high privilege already. The gate refuses new members there anyway, and the
//!   execution of another approved request goes on.
//!
//! A dynamic group can't be in a request either. The gate treats turning a held group into a
//! dynamic one like a new member.

use super::*;

/// A group whose members are held, and the request that holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeldGroup {
    pub(crate) group: Uuid,
    pub(crate) request: Uuid,
    pub(crate) until: OffsetDateTime,
}

/// Whether `requester` may add members to `group`, as in a privileged session.
fn may_add_members(
    qs: &mut QueryServerWriteTransaction,
    requester: Uuid,
    group: Uuid,
) -> Result<bool, OperationError> {
    let requester = match qs.internal_search_uuid(requester) {
        Ok(entry) => Identity::from_impersonate_entry_readwrite(entry),
        Err(OperationError::NoMatchingEntries) => return Ok(false),
        Err(err) => return Err(err),
    };
    match group_member_rights(qs, &requester, group) {
        Ok((_, rights)) => Ok(rights.add),
        // They may not see it.
        Err(OperationError::NoMatchingEntries) => Ok(false),
        Err(err) => Err(err),
    }
}

/// What a write adds to a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NewMembers {
    These(BTreeSet<Uuid>),
    /// The group becomes a dynamic one, so its rule adds the members.
    ByRule,
}

/// Whether the entry that `uuid` names is there, and not in the recycle bin.
fn is_live(
    qs: &mut QueryServerWriteTransaction,
    uuid: Option<Uuid>,
) -> Result<bool, OperationError> {
    let Some(uuid) = uuid else {
        return Ok(false);
    };
    match qs.internal_search_uuid(uuid) {
        Ok(_) => Ok(true),
        Err(OperationError::NoMatchingEntries) => Ok(false),
        Err(err) => Err(err),
    }
}

/// The first of `groups` that is held and gets a member that the request is not for. If more than
/// one request holds it, the one that ends last.
pub(crate) fn approval_held_group(
    qs: &mut QueryServerWriteTransaction,
    groups: &BTreeMap<Uuid, NewMembers>,
) -> Result<Option<HeldGroup>, OperationError> {
    if groups.is_empty() {
        return Ok(None);
    }
    let policies: BTreeSet<Uuid> =
        approval_enabled_policies(qs, &ApprovalOperationType::GroupMembershipHighPrivilege)?
            .iter()
            .map(|policy| policy.get_uuid())
            .collect();
    if policies.is_empty() {
        return Ok(None);
    }
    let now = qs.get_curtime_odt();
    let open = qs.internal_search(filter!(f_and!([
        f_eq(Attribute::Class, EntryClass::ApprovalRequest.into()),
        f_or!([
            f_eq(
                Attribute::ApprovalState,
                PartialValue::new_iutf8(ApprovalRequestState::Pending.as_str())
            ),
            f_eq(
                Attribute::ApprovalState,
                PartialValue::new_iutf8(ApprovalRequestState::Escalated.as_str())
            ),
            f_eq(
                Attribute::ApprovalState,
                PartialValue::new_iutf8(ApprovalRequestState::Approved.as_str())
            )
        ])
    ])))?;

    let mut held: Option<HeldGroup> = None;
    for entry in open {
        if !approval_request_operation_type(&entry)
            .is_ok_and(|op| op == ApprovalOperationType::GroupMembershipHighPrivilege)
            || !entry
                .get_ava_single_refer(Attribute::ApprovalRequestPolicy)
                .is_some_and(|policy| policies.contains(&policy))
        {
            continue;
        }
        // A malformed request can't be executed, so it holds nothing.
        let (Ok(created_at), Ok(state), Ok((member, Some(contents)))) = (
            approval_request_created_at(&entry),
            approval_request_state(&entry),
            approval_request_operation_details(&entry)
                .and_then(|details| approval_group_membership_stored(&details)),
        ) else {
            continue;
        };
        let until = approval_request_expires_at(&entry, created_at);
        if until <= now {
            continue;
        }
        if !is_live(qs, entry.get_ava_single_refer(Attribute::ApprovalTarget))?
            || !is_live(qs, entry.get_ava_single_refer(Attribute::ApprovalRequestor))?
        {
            continue;
        }
        for (group, new) in groups {
            if *group != member && !contents.contains(group) {
                continue;
            }
            if matches!(new, NewMembers::These(new) if new.is_subset(&contents)) {
                continue;
            }
            // The first group, and for it the last request to end.
            if held.is_some_and(|held| {
                held.group < *group || (held.group == *group && held.until >= until)
            }) {
                continue;
            }
            let holds = state == ApprovalRequestState::Approved
                || match entry.get_ava_single_refer(Attribute::ApprovalRequestor) {
                    Some(requester) => may_add_members(qs, requester, *group)?,
                    None => false,
                };
            if holds {
                held = Some(HeldGroup {
                    group: *group,
                    request: entry.get_uuid(),
                    until,
                });
            }
        }
    }
    Ok(held)
}
