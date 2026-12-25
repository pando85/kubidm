//! Kubidm: the approval gate on high privilege group membership.
//!
//! While at least one enabled approval policy covers
//! `ApprovalOperationType::GroupMembershipHighPrivilege`, a create, modify or batch modify
//! that adds a `member` (or `dynmember`) value to a high privilege group is refused with
//! `AP0002ApprovalRequired`, even though the access controls allow it. A high privilege
//! group is `idm_high_privilege` itself or a group that is a (direct or nested) member of
//! it, as recorded by `memberof` before the change. The member is then added by filing an
//! approval request (target: the group, details: `{"member": "<uuid>"}`) and, once it is
//! approved, executing it (`QueryServerWriteTransaction::approval_request_execute`), which
//! consumes the approval and adds the member internally.
//!
//! Without such a policy nothing changes: the gate is opt-in. Disabling (or deleting) the
//! policy turns it off again. Managing approval policies is not gated, but approval admins
//! are members of high privilege groups, so the last of them can leave and no one can be
//! added back while the gate is on. The break-glass is therefore on the server:
//! `kubidmd approval-policy disable` disables policies through the admin socket as the
//! system (`approval_policy_disable_break_glass`).
//!
//! Not gated:
//!
//! - removing members;
//! - writes by internal identities (migrations, referential integrity, `memberof`, and
//!   `approval_request_execute` itself). Internal callers adding members on behalf of
//!   someone must therefore apply the gate themselves (see below); time-bounded grants are
//!   refused on high privilege groups for this reason (see `server::time_bounded`);
//! - replication, which does not run these hooks: the gate applies where the change is
//!   made. A member without an approval that arrives is reported, see
//!   `server::approval::replicated`.
//!
//! Paths that add members without these hooks apply the gate themselves:
//!
//! - reviving an entry from the recycle bin restores its direct memberships with internal
//!   writes; a non-internal reviver is refused if one of them is a high privilege group
//!   (`server::recycle`);
//! - a SCIM sync (`idm::scim`, phase 3) writes internally on behalf of the sync connector;
//!   it is refused if it adds a member to a high privilege group;
//! - an approval request can not add a dynamic group or a sync owned entry (or a group
//!   containing one), whose members are decided by a filter or by the connector.
//!
//! A dynamic group made by an administrator that already is in a high privilege group has no
//! members, see `plugins::dyngroup_blocked`. It keeps them only while nobody else could sign in
//! with a high privilege. A built-in one gains members as entries come to match its filter.
//!
//! While a request to add a group is open, nobody that it is not for can be added to that group
//! and the groups nested in it either, although they are not high privilege yet: this is refused with
//! `AP0005GroupMembersHeld`, see `server::approval::hold`. Turning such a group into a dynamic one
//! is refused too, because its rule would add members.
//!
//! `dynmember` is computed by `plugins::dyngroup` (internally), and dynamic groups can not
//! be modified by other identities, so in practice the gate concerns `member`. Checking
//! `dynmember` too keeps the gate closed should that ever change.
//!
//! The gate runs after the access controls, so a caller who may not add the member at all
//! still gets `AccessDenied`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kubidm_proto::v1::ApprovalOperationType;

use crate::event::{CreateEvent, ModifyEvent};
use crate::plugins::Plugin;
use crate::prelude::*;
use crate::server::approval::{
    approval_enabled_policies,
    hold::{approval_held_group, HeldGroup, NewMembers},
};

pub struct ApprovalGate {}

/// The attributes whose values make an entry a member of a group.
const MEMBER_ATTRS: [Attribute; 2] = [Attribute::Member, Attribute::DynMember];

/// Is `group` a high privilege group: `idm_high_privilege` itself, or a (nested) member
/// of it according to its `memberof`.
pub(crate) fn is_high_privilege_group<VALID, STATE>(group: &Entry<VALID, STATE>) -> bool {
    group.attribute_equality(
        Attribute::Uuid,
        &PartialValue::Uuid(UUID_IDM_HIGH_PRIVILEGE),
    ) || group.attribute_equality(
        Attribute::MemberOf,
        &PartialValue::Refer(UUID_IDM_HIGH_PRIVILEGE),
    )
}

/// Is the gate on: does an enabled approval policy cover
/// `group_membership_high_privilege`?
pub(crate) fn approval_gate_enabled(
    qs: &mut QueryServerWriteTransaction,
) -> Result<bool, OperationError> {
    approval_enabled_policies(qs, &ApprovalOperationType::GroupMembershipHighPrivilege)
        .map(|policies| !policies.is_empty())
}

/// Refuse a write by `ident` that adds direct members to `groups`, if one of them is a high
/// privilege group and the gate is on, or if its members are held. For write paths that add
/// members outside the plugin hooks, such as reviving an entry, which restores its direct
/// memberships with internal writes.
pub(crate) fn approval_gate_check_member_adds(
    qs: &mut QueryServerWriteTransaction,
    ident: &Identity,
    op: &str,
    groups: BTreeMap<Uuid, BTreeSet<Uuid>>,
) -> Result<(), OperationError> {
    if ident.is_internal() {
        return Ok(());
    }
    let mut gains = Gains::default();
    for (group, new) in groups {
        match qs.internal_search_uuid(group) {
            Ok(entry) => gains.insert(entry.as_ref(), group, new),
            Err(OperationError::NoMatchingEntries) => {}
            Err(err) => return Err(err),
        }
    }
    ApprovalGate::check(qs, ident, op, &gains)
}

/// Does `after` hold a member that `before` does not?
pub(crate) fn adds_member(before: Option<&BTreeSet<Uuid>>, after: Option<&BTreeSet<Uuid>>) -> bool {
    after.is_some_and(|after| {
        after
            .iter()
            .any(|member| before.is_none_or(|before| !before.contains(member)))
    })
}

/// The groups that a write adds members to.
#[derive(Default)]
struct Gains {
    high_privilege: BTreeSet<Uuid>,
    others: BTreeMap<Uuid, NewMembers>,
}

impl Gains {
    /// `entry` is the group before the write.
    fn insert<VALID, STATE>(
        &mut self,
        entry: &Entry<VALID, STATE>,
        uuid: Uuid,
        new: BTreeSet<Uuid>,
    ) {
        if is_high_privilege_group(entry) {
            self.high_privilege.insert(uuid);
        } else {
            self.others.insert(uuid, NewMembers::These(new));
        }
    }
}

fn is_dynamic<VALID, STATE>(entry: &Entry<VALID, STATE>) -> bool {
    entry.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into())
}

impl ApprovalGate {
    /// Refuse the write if the gate is enabled and it adds a member to a high privilege group, or
    /// to a group whose members are held.
    fn check(
        qs: &mut QueryServerWriteTransaction,
        ident: &Identity,
        op: &str,
        gains: &Gains,
    ) -> Result<(), OperationError> {
        if !gains.high_privilege.is_empty() && approval_gate_enabled(qs)? {
            security_access!(
                ident = %ident,
                op,
                groups = ?gains.high_privilege,
                "denied - adding a member to a high privilege group requires an approved approval request"
            );
            return Err(OperationError::AP0002ApprovalRequired);
        }
        if let Some(HeldGroup {
            group,
            request,
            until,
        }) = approval_held_group(qs, &gains.others)?
        {
            security_access!(
                ident = %ident,
                op,
                %group,
                %request,
                %until,
                "denied - an open approval request to add this group to a high privilege group holds its members"
            );
            return Err(OperationError::AP0005GroupMembersHeld(request));
        }
        Ok(())
    }

    pub(crate) fn check_modify(
        qs: &mut QueryServerWriteTransaction,
        ident: &Identity,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &[EntryInvalidCommitted],
    ) -> Result<(), OperationError> {
        if ident.is_internal() {
            return Ok(());
        }
        let mut gains = Gains::default();
        for (pre, post) in pre_cand.iter().zip(cand.iter()) {
            let uuid = pre.get_uuid();
            if MEMBER_ATTRS
                .iter()
                .any(|attr| adds_member(pre.get_ava_refer(attr), post.get_ava_refer(attr)))
            {
                let new = MEMBER_ATTRS
                    .iter()
                    .filter_map(|attr| Some((post.get_ava_refer(attr)?, pre.get_ava_refer(attr))))
                    .flat_map(|(post, pre)| {
                        post.iter()
                            .filter(move |member| !pre.is_some_and(|pre| pre.contains(member)))
                    })
                    .copied()
                    .collect();
                gains.insert(pre.as_ref(), uuid, new);
            }
            if is_dynamic(post) && !is_dynamic(pre.as_ref()) {
                // Not checked for a high privilege group.
                gains.others.insert(uuid, NewMembers::ByRule);
            }
        }
        Self::check(qs, ident, "modify", &gains)
    }
}

impl Plugin for ApprovalGate {
    fn id() -> &'static str {
        "plugin_approval_gate"
    }

    #[instrument(level = "debug", name = "approval_gate_pre_create_transform", skip_all)]
    fn pre_create_transform(
        qs: &mut QueryServerWriteTransaction,
        cand: &mut Vec<EntryInvalidNew>,
        ce: &CreateEvent,
    ) -> Result<(), OperationError> {
        if ce.ident.is_internal() {
            return Ok(());
        }
        // A new entry has no `memberof` yet, unless the caller supplied one, so this
        // rarely matches. It is checked anyway so that no write path skips the gate.
        let high_privilege: BTreeSet<Uuid> = cand
            .iter()
            .filter(|entry| {
                is_high_privilege_group(*entry)
                    && MEMBER_ATTRS
                        .iter()
                        .any(|attr| adds_member(None, entry.get_ava_refer(attr)))
            })
            .filter_map(|entry| entry.get_uuid())
            .collect();
        // No request can name a group that does not exist yet, so none is held.
        let gains = Gains {
            high_privilege,
            others: BTreeMap::new(),
        };
        Self::check(qs, &ce.ident, "create", &gains)
    }

    #[instrument(level = "debug", name = "approval_gate_pre_modify", skip_all)]
    fn pre_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        me: &ModifyEvent,
    ) -> Result<(), OperationError> {
        Self::check_modify(qs, &me.ident, pre_cand, cand)
    }

    #[instrument(level = "debug", name = "approval_gate_pre_batch_modify", skip_all)]
    fn pre_batch_modify(
        qs: &mut QueryServerWriteTransaction,
        pre_cand: &[Arc<EntrySealedCommitted>],
        cand: &mut Vec<EntryInvalidCommitted>,
        me: &BatchModifyEvent,
    ) -> Result<(), OperationError> {
        Self::check_modify(qs, &me.ident, pre_cand, cand)
    }
}
