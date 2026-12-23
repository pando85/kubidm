//! Kubidm: just-in-time privileged access: a temporary membership of a high privilege group,
//! which exists only as the outcome of an approved approval request.
//!
//! # The grant is the approved request
//!
//! There is no grant attribute on the group, nor anywhere else that an administrator could
//! write. A `group_membership_just_in_time` request asks for its requester to become a
//! member of its target for a duration, and `memberof` asks this module which requests make
//! someone a member now ([jit_memberships]). A request does so while all of this holds,
//! recomputed every time rather than trusted from a stored flag:
//!
//! - it was activated (`approval_grant_until` is set) and not ended (`approval_grant_ended`
//!   is not);
//! - its decision records reach the quorum of its snapshot, and its stored state is not a
//!   refusal (rejected, cancelled, expired before it was approved, ...);
//! - its policy still exists, is enabled and covers the operation;
//! - its requester, target and details are intact;
//! - the time is before the end: the earlier of `approval_grant_until` and the time of the
//!   deciding approval plus the approved duration.
//!
//! `plugins::approval` refuses every write to requests and decision records that is not
//! made by the operations here and in [super], whoever asks, so none of this can be forged
//! or extended by editing attributes. Direct time-bounded grants on high privilege groups
//! stay refused (`server::time_bounded`).
//!
//! # Policy
//!
//! The server picks the policy of a request, never the requester ([jit_policy_for]): the
//! only one that names the group in `approval_policy_target`, or else the only enabled one
//! that names no groups. If neither is a single, enabled policy the group can not be
//! requested. Approval admins decide this, not the managers of the group. A disabled policy
//! keeps the groups it names, and it can only be deleted once another one names them, so
//! that no group ever falls back to a policy that was not meant for it.
//!
//! # Nested groups
//!
//! A membership also brings the groups that the group is nested in ([jit_brought_groups]).
//! The high privilege ones must be requestable themselves and have the same policy, and the
//! shortest maximum applies. Only `idm_high_privilege` itself is left out: it marks all of
//! them, so requiring it to be requestable would rule out every group.
//!
//! # Approvers
//!
//! An approver must be independent of the requester, see [super::independence].
//!
//! # Duration
//!
//! A group is only requestable when it sets `max_grant_duration`. There is no default: a
//! high privilege group without it can not be requested. The requested duration is capped to
//! it, and to [HIGH_PRIVILEGE_MAX_GRANT_DURATION_SECS] whatever the group says, when the
//! request is created, so approvers see the duration they approve, and capped again when it
//! is activated. The window starts at the deciding approval.
//!
//! # Replication
//!
//! Each fact has its own attribute or entry, since replication keeps the last write of each
//! attribute. `approval_grant_ended` is only ever added, so a revocation wins over an
//! approval made concurrently on another replica, whichever was written last. The deciding
//! approval is found from the decision records in their total order, so every replica
//! computes the same end, and each enforces it from its own clock without hearing from the
//! others.

use super::*;
use crate::audit::AuditEventType;
use crate::plugins::max_grant_duration::HIGH_PRIVILEGE_MAX_GRANT_DURATION_SECS;
use crate::schema::SchemaTransaction;
use kubidm_proto::v1::{JitAccess, JitAccessRequestCreate, JitAccessStatus};

/// The operation details keys of a just-in-time request.
const JIT_DETAIL_DURATION: &str = "duration_seconds";
const JIT_DETAIL_JUSTIFICATION: &str = "justification";

/// The longest justification accepted, in characters.
const JIT_JUSTIFICATION_MAX: usize = 1024;

const JIT_OPERATION: ApprovalOperationType = ApprovalOperationType::GroupMembershipJustInTime;

/// A membership that a just-in-time request grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JitMembership {
    pub(crate) request: Uuid,
    pub(crate) group: Uuid,
    pub(crate) member: Uuid,
    /// When it ends (exclusive).
    pub(crate) until: OffsetDateTime,
}

/// Why an activated request no longer grants anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JitOver {
    /// Its time is up.
    Elapsed,
    /// Its decisions no longer approve it, after a replication merge.
    NotApproved,
    /// Its policy, target or requester is gone, its policy is disabled or no longer covers
    /// the operation, it was cancelled, or it is malformed.
    Invalid,
}

/// An activated request that was not ended.
struct JitLive {
    request: Uuid,
    /// The stored `approval_grant_until`.
    until: OffsetDateTime,
    /// As far as they are known, for reporting.
    group: Option<Uuid>,
    member: Option<Uuid>,
    /// The stored state is not `approved`, although the grant holds: another replica timed
    /// the request out before it heard of the approval.
    state_stale: bool,
    verdict: Result<JitMembership, JitOver>,
}

fn jit_schema_ready<'a, T: QueryServerTransactionPrivate<'a>>(qs: &T) -> bool {
    let attributes = qs.get_schema().get_attributes();
    attributes.contains_key(&Attribute::ApprovalGrantUntil)
        && attributes.contains_key(&Attribute::ApprovalGrantEnded)
}

/// The requests that were activated and not ended.
fn jit_live_entries<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
) -> Result<Vec<Arc<EntrySealedCommitted>>, OperationError> {
    if !jit_schema_ready(qs) {
        return Ok(Vec::with_capacity(0));
    }
    qs.internal_search(filter!(f_and!([
        f_pres(Attribute::ApprovalGrantUntil),
        f_eq(Attribute::Class, EntryClass::ApprovalRequest.into()),
        f_andnot(f_pres(Attribute::ApprovalGrantEnded))
    ])))
}

/// Is `err` caused by the content of the entries, rather than by the server?
fn jit_is_malformed(err: &OperationError) -> bool {
    matches!(
        err,
        OperationError::InvalidValueState
            | OperationError::InvalidAttribute(_)
            | OperationError::MissingAttribute(_)
            | OperationError::SerdeJsonError
    )
}

/// The duration and justification of a request, from its operation details. `canonical`
/// is for stored details, which only have the form [jit_details] gives them.
fn jit_details_parse(
    details: &BTreeMap<String, String>,
    canonical: bool,
) -> Result<(u32, String), OperationError> {
    let invalid = |reason: &str| {
        OperationError::InvalidAttribute(format!(
            "invalid details for a {JIT_OPERATION} request: {reason}"
        ))
    };
    let (Some(duration), Some(justification), 2) = (
        details.get(JIT_DETAIL_DURATION),
        details.get(JIT_DETAIL_JUSTIFICATION),
        details.len(),
    ) else {
        return Err(invalid(
            "expected exactly duration_seconds and justification",
        ));
    };
    let seconds: u32 = duration
        .trim()
        .parse()
        .map_err(|_| invalid("duration_seconds must be a number of seconds"))?;
    if seconds == 0 {
        return Err(invalid("duration_seconds must be positive"));
    }
    let trimmed = justification.trim();
    if trimmed.is_empty() {
        return Err(invalid("a justification is required"));
    }
    if trimmed.chars().count() > JIT_JUSTIFICATION_MAX {
        return Err(invalid("the justification is too long"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(invalid(
            "the justification must be one line, without control characters",
        ));
    }
    if canonical && (*duration != seconds.to_string() || trimmed != justification) {
        return Err(invalid("not in canonical form"));
    }
    Ok((seconds, trimmed.to_string()))
}

fn jit_details(seconds: u32, justification: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (JIT_DETAIL_DURATION.to_string(), seconds.to_string()),
        (
            JIT_DETAIL_JUSTIFICATION.to_string(),
            justification.to_string(),
        ),
    ])
}

/// When `decisions` approved a request created at `created_at`: the time of the first
/// decision, in their total order, that reached the quorum. `None` if they do not approve
/// it. Approvers disabled since are not left out, unlike when an approval is still to be
/// used: the approval was used when they gave it, and leaving them out would move the time
/// it was given.
fn jit_approved_at(
    snapshot: &ApprovalSnapshot,
    created_at: OffsetDateTime,
    parties: &BTreeSet<Uuid>,
    decisions: &[StoredApprovalDecision],
) -> Option<OffsetDateTime> {
    let inactive = BTreeSet::new();
    let ctx = ApprovalTallyContext {
        snapshot,
        escalation_at: snapshot.escalation_at(created_at),
        inactive: &inactive,
        parties,
    };
    let mut ordered = decisions.to_vec();
    ordered.sort_by_key(|d| d.order_key());
    if approval_tally(&ctx, &ordered).state() != ApprovalRequestState::Approved {
        return None;
    }
    (1..=ordered.len())
        .find(|count| {
            ordered.get(..*count).is_some_and(|prefix| {
                approval_tally(&ctx, prefix).state() == ApprovalRequestState::Approved
            })
        })
        .and_then(|count| ordered.get(count - 1))
        .map(|decision| decision.decided_at())
}

/// See the module documentation. `until` is the stored end.
fn jit_verdict(
    resolved: &ResolvedApprovalRequest,
    until: OffsetDateTime,
    now: OffsetDateTime,
) -> Result<JitMembership, JitOver> {
    let request = &resolved.request;
    let (Some(policy), Some(snapshot), Some(group), Some(member)) = (
        resolved.policy.as_ref(),
        resolved.snapshot.as_ref(),
        request.target_uuid,
        request.requestor_uuid,
    ) else {
        return Err(JitOver::Invalid);
    };
    if request.operation_type != JIT_OPERATION
        || member != snapshot.requester
        || snapshot.independent.is_none()
        || !policy.enabled
        || !policy.operation_types.contains(&JIT_OPERATION)
    {
        return Err(JitOver::Invalid);
    }
    match resolved.stored_state {
        // Pending, escalated and expired: written by a replica that had not heard of the
        // approval, which the decisions below prove.
        ApprovalRequestState::Approved
        | ApprovalRequestState::Pending
        | ApprovalRequestState::Escalated
        | ApprovalRequestState::Expired => {}
        ApprovalRequestState::Rejected => return Err(JitOver::NotApproved),
        ApprovalRequestState::Cancelled
        | ApprovalRequestState::Consumed
        | ApprovalRequestState::Invalid => return Err(JitOver::Invalid),
    }
    let (seconds, _) =
        jit_details_parse(&request.operation_details, true).map_err(|_| JitOver::Invalid)?;
    let approved_at = jit_approved_at(
        snapshot,
        request.created_at,
        &resolved.parties,
        &resolved.decisions,
    )
    .filter(|at| request.expires_at.is_none_or(|expires_at| *at < expires_at))
    .ok_or(JitOver::NotApproved)?;

    let seconds = seconds.min(HIGH_PRIVILEGE_MAX_GRANT_DURATION_SECS);
    let until = until.min(approved_at + Duration::from_secs(u64::from(seconds)));
    if until <= now {
        return Err(JitOver::Elapsed);
    }
    Ok(JitMembership {
        request: request.uuid,
        group,
        member,
        until,
    })
}

/// Every activated request that was not ended, with whether it grants anything at `now`.
/// A malformed one grants nothing; it is not an error, which would block every write.
fn jit_live<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    now: OffsetDateTime,
) -> Result<Vec<JitLive>, OperationError> {
    let entries = jit_live_entries(qs)?;
    if entries.is_empty() {
        return Ok(Vec::with_capacity(0));
    }
    let resolved = approval_request_resolve_each(qs, &entries, now)?;

    let mut live = Vec::with_capacity(entries.len());
    for (entry, resolved) in entries.iter().zip(resolved) {
        let Some(until) = entry.get_ava_single_datetime(Attribute::ApprovalGrantUntil) else {
            continue;
        };
        let (verdict, stored_state) = match resolved {
            Ok(resolved) => (
                jit_verdict(&resolved, until, now),
                Some(resolved.stored_state),
            ),
            Err((_, err)) if jit_is_malformed(&err) => (Err(JitOver::Invalid), None),
            Err((_, err)) => return Err(err),
        };
        live.push(JitLive {
            request: entry.get_uuid(),
            until,
            group: entry.get_ava_single_refer(Attribute::ApprovalTarget),
            member: entry.get_ava_single_refer(Attribute::ApprovalRequestor),
            state_stale: verdict.is_ok() && stored_state != Some(ApprovalRequestState::Approved),
            verdict,
        });
    }
    Ok(live)
}

/// The memberships that approved just-in-time requests grant at `now`. This is the only
/// source of just-in-time membership, for `memberof` and everything else.
pub(crate) fn jit_memberships<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    now: OffsetDateTime,
) -> Result<Vec<JitMembership>, OperationError> {
    Ok(jit_live(qs, now)?
        .into_iter()
        .filter_map(|live| live.verdict.ok())
        .collect())
}

/// [jit_memberships], as the members of each group.
pub(crate) fn jit_members_by_group<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    now: OffsetDateTime,
) -> Result<BTreeMap<Uuid, BTreeSet<Uuid>>, OperationError> {
    let mut members: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    for grant in jit_memberships(qs, now)? {
        members.entry(grant.group).or_default().insert(grant.member);
    }
    Ok(members)
}

/// Whether [QueryServerWriteTransaction::jit_finalise] has something to do at `now`.
pub(crate) fn jit_finalise_needed<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    now: OffsetDateTime,
) -> Result<bool, OperationError> {
    Ok(jit_live(qs, now)?
        .iter()
        .any(|live| live.verdict.is_err() || live.state_stale))
}

/// The group and member of the request `entry` if it ever became a grant, even one that
/// has ended.
pub(crate) fn jit_entry_grant(entry: &EntrySealedCommitted) -> Option<(Uuid, Uuid)> {
    entry.get_ava_single_datetime(Attribute::ApprovalGrantUntil)?;
    Some((
        entry.get_ava_single_refer(Attribute::ApprovalTarget)?,
        entry.get_ava_single_refer(Attribute::ApprovalRequestor)?,
    ))
}

/// Whether the request `entry` was ended.
pub(crate) fn jit_entry_ended(entry: &EntrySealedCommitted) -> bool {
    entry.attribute_pres(Attribute::ApprovalGrantEnded)
}

/// The groups that each of `members` was ever granted just in time.
pub(crate) fn jit_granted_groups<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    members: &BTreeSet<Uuid>,
) -> Result<BTreeMap<Uuid, BTreeSet<Uuid>>, OperationError> {
    let mut groups: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    if members.is_empty() || !jit_schema_ready(qs) {
        return Ok(groups);
    }
    let entries = qs.internal_search(filter!(f_and!([
        f_pres(Attribute::ApprovalGrantUntil),
        f_eq(Attribute::Class, EntryClass::ApprovalRequest.into())
    ])))?;
    for (group, member) in entries.iter().filter_map(|entry| jit_entry_grant(entry)) {
        if members.contains(&member) {
            groups.entry(member).or_default().insert(group);
        }
    }
    Ok(groups)
}

/// The groups that `member` was granted just in time, by requests whose grant had not ended
/// by `since`.
pub(super) fn jit_member_groups_since<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    member: Uuid,
    since: OffsetDateTime,
) -> Result<BTreeSet<Uuid>, OperationError> {
    if !jit_schema_ready(qs) {
        return Ok(BTreeSet::new());
    }
    let entries = qs.internal_search(filter!(f_and!([
        f_eq(Attribute::ApprovalRequestor, PartialValue::Refer(member)),
        f_pres(Attribute::ApprovalGrantUntil),
        f_eq(Attribute::Class, EntryClass::ApprovalRequest.into())
    ])))?;
    Ok(entries
        .iter()
        .filter(|entry| {
            [Attribute::ApprovalGrantUntil, Attribute::ApprovalGrantEnded]
                .into_iter()
                .filter_map(|attr| entry.get_ava_single_datetime(attr))
                .min()
                .is_some_and(|end| end > since)
        })
        .filter_map(|entry| jit_entry_grant(entry).map(|(group, _)| group))
        .collect())
}

/// The members whose `memberof` a change of `entries` can affect through just-in-time
/// requests.
pub(crate) fn jit_affected_members<'a, 'b, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    entries: impl Iterator<Item = &'b EntrySealedCommitted>,
) -> Result<BTreeSet<Uuid>, OperationError> {
    let mut members = BTreeSet::new();
    let mut all_live = false;
    for entry in entries {
        if entry.attribute_equality(Attribute::Class, &EntryClass::ApprovalRequest.into()) {
            members.extend(entry.get_ava_single_refer(Attribute::ApprovalRequestor));
        } else if entry
            .attribute_equality(Attribute::Class, &EntryClass::ApprovalDecisionRecord.into())
            || entry.attribute_equality(Attribute::Class, &EntryClass::ApprovalPolicy.into())
        {
            all_live = true;
        }
    }
    if all_live {
        members.extend(jit_live_members(qs)?);
    }
    Ok(members)
}

/// The requesters of the activated requests that were not ended.
pub(crate) fn jit_live_members<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
) -> Result<BTreeSet<Uuid>, OperationError> {
    Ok(jit_live_entries(qs)?
        .iter()
        .filter_map(|entry| entry.get_ava_single_refer(Attribute::ApprovalRequestor))
        .collect())
}

/// The longest just-in-time membership of `group`, in seconds, or why it can not be
/// requested.
fn jit_group_max(group: &EntrySealedCommitted) -> Result<u32, &'static str> {
    if !group.attribute_equality(Attribute::Class, &EntryClass::Group.into()) {
        return Err("the target must be a group");
    }
    if !is_high_privilege_group(group) {
        return Err(
            "the group is not high privilege: use a time-bounded grant, which needs no approval",
        );
    }
    if group.attribute_equality(Attribute::Class, &EntryClass::DynGroup.into())
        || group.attribute_equality(Attribute::Class, &EntryClass::SyncObject.into())
    {
        return Err("the members of a dynamic or synchronised group can not be granted");
    }
    group
        .get_ava_single_uint32(Attribute::MaxGrantDuration)
        .filter(|max| *max > 0)
        .map(|max| max.min(HIGH_PRIVILEGE_MAX_GRANT_DURATION_SECS))
        .ok_or("the group does not set max_grant_duration, so it can not be requested")
}

/// The groups that the policy entry `policy` is bound to. `None`: it is bound to none, and
/// covers the groups that no policy is bound to.
pub(super) fn jit_policy_targets<VALID, STATE>(
    policy: &Entry<VALID, STATE>,
) -> Option<&BTreeSet<Uuid>> {
    policy
        .get_ava_set(Attribute::ApprovalPolicyTarget)
        .and_then(|targets| targets.as_uuid_set())
}

/// The groups that a membership of `group` brings: itself, first, and all that it is nested
/// in, directly or not.
fn jit_brought_groups<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    group: Uuid,
) -> Result<Vec<Arc<EntrySealedCommitted>>, OperationError> {
    let entry = qs.internal_search_uuid(group)?;
    let parents: Vec<Uuid> = entry
        .get_ava_refer(Attribute::MemberOf)
        .into_iter()
        .flatten()
        .copied()
        .filter(|parent| *parent != group)
        .collect();
    let mut groups = vec![entry];
    for parent in parents {
        groups.push(qs.internal_search_uuid(parent)?);
    }
    Ok(groups)
}

/// Does `group`, in which the requested group is nested, need its own maximum and policy?
fn jit_parent_is_checked(group: &EntrySealedCommitted) -> bool {
    is_high_privilege_group(group) && group.get_uuid() != UUID_IDM_HIGH_PRIVILEGE
}

/// The longest just-in-time membership that brings `groups` (see [jit_brought_groups]), in
/// seconds, or why there can be none.
fn jit_max(groups: &[Arc<EntrySealedCommitted>]) -> Result<u32, &'static str> {
    let Some((target, parents)) = groups.split_first() else {
        return Err("the target must be a group");
    };
    let mut max = jit_group_max(target)?;
    for parent in parents
        .iter()
        .filter(|parent| jit_parent_is_checked(parent))
    {
        max = max.min(jit_group_max(parent).map_err(|reason| {
            error!(target = %target.get_uuid(), parent = %parent.get_uuid(), %reason, "a group nested in a high privilege group that can not be requested can not be requested either");
            "the group is nested in another high privilege group that can not be requested"
        })?);
    }
    Ok(max)
}

/// The policy that decides on requests for `group` alone, among `policies`: all that cover
/// just-in-time access, disabled ones too. `None` if there is none, or no single one.
fn jit_policy_of(
    policies: &[Arc<EntrySealedCommitted>],
    group: Uuid,
) -> Option<&Arc<EntrySealedCommitted>> {
    let mut candidates: Vec<_> = policies
        .iter()
        .filter(|policy| jit_policy_names(policy, group))
        .collect();
    if candidates.is_empty() {
        candidates = policies
            .iter()
            .filter(|policy| {
                !policy.attribute_pres(Attribute::ApprovalPolicyTarget)
                    && approval_policy_entry_enabled(policy)
            })
            .collect();
    }
    match candidates.as_slice() {
        [policy] if approval_policy_entry_enabled(policy) => Some(policy),
        [_] => {
            error!(%group, "the approval policy that names this group is disabled");
            None
        }
        [] => {
            error!(%group, "no enabled approval policy covers {JIT_OPERATION} for this group");
            None
        }
        several => {
            let policies: Vec<_> = several.iter().map(|policy| policy.get_uuid()).collect();
            error!(%group, ?policies, "several approval policies cover {JIT_OPERATION} for this group: an approval admin must name the group in exactly one of them");
            None
        }
    }
}

fn jit_policy_names(policy: &EntrySealedCommitted, group: Uuid) -> bool {
    jit_policy_targets(policy).is_some_and(|targets| targets.contains(&group))
}

/// The policy that decides on requests that bring `groups` (see [jit_brought_groups] and the
/// module documentation). `None` if there is none, or no single one for all of them.
fn jit_policy_for<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    groups: &[Arc<EntrySealedCommitted>],
) -> Result<Option<Arc<EntrySealedCommitted>>, OperationError> {
    let policies = approval_policies_covering(qs, &JIT_OPERATION)?;
    let mut decides: Option<&Arc<EntrySealedCommitted>> = None;
    for (index, group) in groups.iter().enumerate() {
        let uuid = group.get_uuid();
        let is_checked = index == 0
            || jit_parent_is_checked(group)
            || policies.iter().any(|policy| jit_policy_names(policy, uuid));
        if !is_checked {
            continue;
        }
        let Some(policy) = jit_policy_of(&policies, uuid) else {
            return Ok(None);
        };
        if decides.is_some_and(|decides| decides.get_uuid() != policy.get_uuid()) {
            error!(group = %uuid, "the group is nested in high privilege groups that other approval policies decide on");
            return Ok(None);
        }
        decides = Some(policy);
    }
    Ok(decides.cloned())
}

/// What is wrong with the just-in-time part of `policy` as things are now.
pub(super) fn jit_policy_warnings<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    policy: &ApprovalPolicy,
) -> Result<Vec<String>, OperationError> {
    let mut warnings = Vec::new();
    if !policy.enabled || !policy.operation_types.contains(&JIT_OPERATION) {
        return Ok(warnings);
    }
    let backups: &[Uuid] = match policy.escalation_timeout_seconds {
        Some(_) => &policy.backup_approvers,
        None => &[],
    };
    let approvers: Vec<Uuid> = policy.approvers.iter().chain(backups).copied().collect();
    let candidates = approval_slot_candidates(qs, &approvers, &BTreeSet::new())?;
    let dependent = independence::never_independent(qs, &candidates)?;
    let fillable = approval_fillable_slots(qs, &policy.approvers, backups, &dependent)?;
    let required = approval_required_decisions(policy.pattern, policy.approvers.len());
    if fillable < required as usize {
        warnings.push(format!(
            "too few approvers can decide on just-in-time requests: {required} needed, {fillable} available. Whoever may create persons, also through a sync account, change their credentials or read the mails that the server sends them can not, which includes the members of idm_admins, idm_people_admins, idm_service_desk, idm_message_admins, idm_message_senders, domain_admins and system_admins. Name a high privilege person without administration roles"
        ));
    }
    Ok(warnings)
}

pub(super) fn jit_spn<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    uuid: Option<Uuid>,
) -> Option<String> {
    qs.internal_search_uuid(uuid?)
        .ok()?
        .get_ava_single_proto_string(Attribute::Spn)
}

/// Describe the request `entry` at `now`.
fn jit_access_from_entry<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    entry: &EntrySealedCommitted,
    now: OffsetDateTime,
) -> Result<JitAccess, OperationError> {
    let resolved = approval_request_resolve(qs, entry, now)?;
    let request = &resolved.request;
    let (duration_seconds, justification) = jit_details_parse(&request.operation_details, true)?;
    let until = entry.get_ava_single_datetime(Attribute::ApprovalGrantUntil);
    let ended_at = entry.get_ava_single_datetime(Attribute::ApprovalGrantEnded);

    let mut valid_until = until;
    let status = match (until, ended_at) {
        // Ended before it was activated here.
        (None, Some(_)) => JitAccessStatus::Cancelled,
        (Some(until), Some(ended_at)) => match resolved.stored_state {
            ApprovalRequestState::Rejected => JitAccessStatus::Rejected,
            ApprovalRequestState::Cancelled => JitAccessStatus::Cancelled,
            _ if ended_at < until => JitAccessStatus::Revoked,
            _ => JitAccessStatus::Ended,
        },
        (Some(until), None) => match jit_verdict(&resolved, until, now) {
            Ok(grant) => {
                valid_until = Some(grant.until);
                JitAccessStatus::Active
            }
            Err(JitOver::Elapsed) => JitAccessStatus::Ended,
            Err(JitOver::NotApproved) => JitAccessStatus::Rejected,
            Err(JitOver::Invalid) => JitAccessStatus::Invalid,
        },
        (None, None) => match request.state {
            _ if approval_expiry_due(&resolved, now) => JitAccessStatus::Expired,
            // Approved by decisions merged from several replicas, and not activated yet.
            ApprovalRequestState::Pending
            | ApprovalRequestState::Escalated
            | ApprovalRequestState::Approved => JitAccessStatus::Pending,
            ApprovalRequestState::Rejected => JitAccessStatus::Rejected,
            ApprovalRequestState::Cancelled => JitAccessStatus::Cancelled,
            ApprovalRequestState::Expired => JitAccessStatus::Expired,
            ApprovalRequestState::Consumed | ApprovalRequestState::Invalid => {
                JitAccessStatus::Invalid
            }
        },
    };

    Ok(JitAccess {
        uuid: request.uuid,
        policy_name: request.policy_name.clone(),
        group: request.target_uuid,
        group_spn: jit_spn(qs, request.target_uuid),
        requester: request.requestor_uuid,
        requester_spn: jit_spn(qs, request.requestor_uuid),
        justification,
        duration_seconds,
        created_at: request.created_at,
        request_expires_at: request.expires_at,
        status,
        valid_until,
        ended_at,
        decisions: request.decisions.clone(),
        required_decisions: request.required_decisions,
    })
}

fn jit_request_entry<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    request: Uuid,
) -> Result<Option<Arc<EntrySealedCommitted>>, OperationError> {
    Ok(qs
        .internal_search(filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::ApprovalRequest.into()),
            f_eq(Attribute::Uuid, PartialValue::Uuid(request)),
            f_eq(
                Attribute::ApprovalOperationType,
                PartialValue::new_iutf8(JIT_OPERATION.as_str())
            )
        ])))?
        .into_iter()
        .next())
}

fn jit_is_requester(ident: &Identity, entry: &EntrySealedCommitted) -> bool {
    !ident.is_internal()
        && entry.get_ava_single_refer(Attribute::ApprovalRequestor) == Some(ident.get_uuid())
}

/// May `ident` read the request `entry`: an approval admin, its requester, or one of its
/// eligible approvers.
fn jit_may_read<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    entry: &EntrySealedCommitted,
    now: OffsetDateTime,
) -> Result<bool, OperationError> {
    if jit_is_requester(ident, entry) || approval_ident_is_admin(ident) {
        return Ok(true);
    }
    match approval_reader_person(ident) {
        Some(reader) => approval_ident_is_eligible_approver(qs, ident, &reader, entry, now),
        None => Ok(false),
    }
}

fn approval_ident_is_admin(ident: &Identity) -> bool {
    approval_ident_is_system(ident)
        || (!ident.is_internal() && ident.is_memberof(UUID_IDM_APPROVAL_ADMINS))
}

impl QueryServerReadTransaction<'_> {
    /// The just-in-time requests that `ident` may read, newest first: every one for an
    /// approval admin, otherwise their own and those they are an eligible approver of.
    #[instrument(level = "debug", skip_all)]
    pub fn jit_access_list(&mut self, ident: &Identity) -> Result<Vec<JitAccess>, OperationError> {
        if !approval_ident_is_admin(ident) && approval_reader_person(ident).is_none() {
            security_access!(ident = %ident, "denied - just-in-time access is for persons");
            return Err(OperationError::AccessDenied);
        }
        let now = self.get_accesscontrols().get_curtime();
        let entries = self.internal_search(filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::ApprovalRequest.into()),
            f_eq(
                Attribute::ApprovalOperationType,
                PartialValue::new_iutf8(JIT_OPERATION.as_str())
            )
        ])))?;
        let mut requests = Vec::new();
        for entry in entries {
            if !jit_may_read(self, ident, &entry, now)? {
                continue;
            }
            match jit_access_from_entry(self, &entry, now) {
                Ok(access) => requests.push(access),
                Err(err) => {
                    warn!(?err, request = %entry.get_uuid(), "skipping malformed just-in-time request");
                }
            }
        }
        requests.sort_by_key(|access| (std::cmp::Reverse(access.created_at), access.uuid));
        Ok(requests)
    }

    /// Read the just-in-time request `request`. `AccessDenied` to anyone who may not read it,
    /// whether or not it exists.
    #[instrument(level = "debug", skip_all)]
    pub fn jit_access_get(
        &mut self,
        ident: &Identity,
        request: Uuid,
    ) -> Result<JitAccess, OperationError> {
        let now = self.get_accesscontrols().get_curtime();
        jit_access_get_at(self, ident, request, now)
    }
}

pub(super) fn jit_access_get_at<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    request: Uuid,
    now: OffsetDateTime,
) -> Result<JitAccess, OperationError> {
    let entry = jit_request_entry(qs, request)?;
    let allowed = match entry.as_ref() {
        Some(entry) => jit_may_read(qs, ident, entry, now)?,
        None => approval_ident_is_admin(ident),
    };
    if !allowed {
        security_access!(ident = %ident, %request, "denied - not an approval admin, nor the requester or an approver of this request");
        return Err(OperationError::AccessDenied);
    }
    let entry = entry.ok_or(OperationError::NoMatchingEntries)?;
    jit_access_from_entry(qs, &entry, now)
}

impl QueryServerWriteTransaction<'_> {
    /// Request temporary membership of a high privilege group, as `ident` and for `ident`.
    /// The request grants nothing until its approvers approve it, which activates it.
    ///
    /// Requesting needs no access to the group: that is what the approval is for. A group
    /// that `ident` can not read and that is not open to requests is reported as missing.
    #[instrument(level = "debug", skip_all)]
    pub fn jit_access_request(
        &mut self,
        ident: &Identity,
        create: &JitAccessRequestCreate,
        ct: Duration,
    ) -> Result<JitAccess, OperationError> {
        approval_check_decider(ident)?;

        let group = self.name_to_uuid(create.group.trim())?;
        let groups = jit_brought_groups(self, group)?;
        let requestable = jit_max(&groups).is_ok();
        if !requestable && self.impersonate_search_uuid(group, ident).is_err() {
            return Err(OperationError::NoMatchingEntries);
        }

        let policy_name = jit_policy_for(self, &groups)?
            .and_then(|policy| {
                policy
                    .get_ava_single_iname(Attribute::ApprovalPolicyName)
                    .map(str::to_string)
            })
            .ok_or(OperationError::AP0003ApprovalNotUsable)?;

        let details = jit_details(create.duration_seconds, &create.justification);
        let request =
            self.approval_request_create(ident, &policy_name, &JIT_OPERATION, group, &details, ct)?;
        jit_access_get_at(self, ident, request, OffsetDateTime::UNIX_EPOCH + ct)
    }

    /// Validate the groups that a new policy for `operation_types` is bound to.
    ///
    /// Only a policy for just-in-time access alone can be bound. The other operations do not
    /// look at it, and a server that does not know the attribute yet treats an entry that
    /// has it as invalid: it would drop the gate of a policy that also covers
    /// `group_membership_high_privilege`.
    pub(super) fn jit_policy_targets_validate(
        &mut self,
        operation_types: &[ApprovalOperationType],
        targets: &[Uuid],
    ) -> Result<(), OperationError> {
        if targets.is_empty() {
            return Ok(());
        }
        if operation_types.iter().any(|op| *op != JIT_OPERATION) {
            return Err(OperationError::InvalidAttribute(format!(
                "only a policy that covers nothing but {JIT_OPERATION} can name target groups"
            )));
        }
        for target in targets {
            let is_valid = match self.internal_search_uuid(*target) {
                Ok(entry) => {
                    entry.attribute_equality(Attribute::Class, &EntryClass::Group.into())
                        && is_high_privilege_group(entry.as_ref())
                }
                Err(OperationError::NoMatchingEntries) => false,
                Err(err) => return Err(err),
            };
            if !is_valid {
                return Err(OperationError::InvalidAttribute(format!(
                    "{target} is not a high privilege group"
                )));
            }
        }
        Ok(())
    }

    /// Refuse to delete the policies matching `filter` while they name a group that no other
    /// policy names: the group would fall back to the policy that names none. A replacement
    /// is created first, and disabling a policy needs none. A group in the recycle bin still
    /// counts, as it can come back.
    pub(super) fn jit_policy_delete_check(
        &mut self,
        filter: &Filter<FilterInvalid>,
    ) -> Result<(), OperationError> {
        let deleted = self.internal_search(filter.clone())?;
        let is_deleted = |uuid: Uuid| deleted.iter().any(|policy| policy.get_uuid() == uuid);
        let others: Vec<_> = approval_policies_covering(self, &JIT_OPERATION)?
            .into_iter()
            .filter(|policy| !is_deleted(policy.get_uuid()))
            .collect();
        for target in deleted
            .iter()
            .filter_map(|p| jit_policy_targets(p))
            .flatten()
        {
            if others
                .iter()
                .any(|policy| jit_policy_names(policy, *target))
            {
                continue;
            }
            let exists = !self
                .internal_search(filter_all!(f_and!([
                    f_eq(Attribute::Uuid, PartialValue::Uuid(*target)),
                    f_andnot(f_eq(Attribute::Class, EntryClass::Tombstone.into()))
                ])))?
                .is_empty();
            if exists {
                error!(group = %target, "an approval policy can not be deleted while it is the only one that names a group");
                return Err(OperationError::InvalidAttribute(format!(
                    "this is the only policy that names the group {target}: disable it, or name the group in another policy first"
                )));
            }
        }
        Ok(())
    }

    /// Log the [jit_policy_warnings] of the policy `name`.
    pub(super) fn jit_policy_warn(&mut self, name: &str) -> Result<(), OperationError> {
        for entry in self.internal_search(filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::ApprovalPolicy.into()),
            f_eq(Attribute::ApprovalPolicyName, PartialValue::new_iname(name))
        ])))? {
            let policy = approval_policy_from_entry(&entry)?;
            for warning in jit_policy_warnings(self, &policy)? {
                warn!(policy = %name, "{warning}");
            }
        }
        Ok(())
    }

    /// Validate a new just-in-time request of `ident` on `group`, filed under the policy
    /// `policy`, and return its details in canonical form with the duration capped to the
    /// maximum of the group and of those it is nested in. Part of
    /// [Self::approval_request_create], so that it holds however the request is made.
    pub(super) fn jit_request_validate(
        &mut self,
        ident: &Identity,
        policy: Uuid,
        group: Uuid,
        details: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, OperationError> {
        // Persons only: the grant is for the one who asks, in an interactive session.
        approval_check_decider(ident)?;
        let requester = ident.get_uuid();
        let (seconds, justification) = jit_details_parse(details, false)?;

        let groups = jit_brought_groups(self, group)?;
        let max = jit_max(&groups)
            .map_err(|reason| OperationError::InvalidAttribute(reason.to_string()))?;
        if jit_policy_for(self, &groups)?.map(|policy| policy.get_uuid()) != Some(policy) {
            security_access!(ident = %ident, %policy, %group, "denied - this approval policy does not decide on this group");
            return Err(OperationError::AP0003ApprovalNotUsable);
        }
        self.approval_member_check(requester)?;

        if ident.is_memberof(group) {
            return Err(OperationError::InvalidAttribute(
                "the requester is already a member of this group".to_string(),
            ));
        }

        let open = self.internal_search(filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::ApprovalRequest.into()),
            f_eq(Attribute::ApprovalRequestor, PartialValue::Refer(requester)),
            f_eq(Attribute::ApprovalTarget, PartialValue::Refer(group)),
            f_eq(
                Attribute::ApprovalOperationType,
                PartialValue::new_iutf8(JIT_OPERATION.as_str())
            ),
            f_andnot(f_pres(Attribute::ApprovalGrantEnded))
        ])))?;
        let now = self.get_curtime_odt();
        for entry in open {
            let is_open = match jit_access_from_entry(self, &entry, now) {
                Ok(access) => matches!(
                    access.status,
                    JitAccessStatus::Pending | JitAccessStatus::Active
                ),
                Err(err) if jit_is_malformed(&err) => false,
                Err(err) => return Err(err),
            };
            if is_open {
                error!(ident = %ident, request = %entry.get_uuid(), %group, "the requester already has an open just-in-time request for this group");
                return Err(OperationError::AP0003ApprovalNotUsable);
            }
        }

        Ok(jit_details(seconds.min(max), &justification))
    }

    /// Activate the request `entry` that `decisions` just approved: from now on it makes its
    /// requester a member of the group. `ident` made the deciding approval (`None` for the
    /// approval sweep). `AP0003ApprovalNotUsable` when what was asked for can
    /// no longer be granted.
    pub(super) fn jit_activate(
        &mut self,
        entry: &EntrySealedCommitted,
        resolved: &ResolvedApprovalRequest,
        decisions: &[StoredApprovalDecision],
        ident: Option<&Identity>,
        now: OffsetDateTime,
    ) -> Result<(), OperationError> {
        let request = resolved.request.uuid;
        let refuse = |reason: &str| {
            error!(%request, %reason, "a just-in-time request can not be activated");
            Err(OperationError::AP0003ApprovalNotUsable)
        };
        if jit_entry_ended(entry) {
            return refuse("it was ended");
        }
        let (Some(snapshot), Some(group), Some(member)) = (
            resolved.snapshot.as_ref(),
            resolved.request.target_uuid,
            resolved.request.requestor_uuid,
        ) else {
            return refuse("its target or requester is missing");
        };
        let Ok((seconds, _)) = jit_details_parse(&resolved.request.operation_details, true) else {
            return refuse("its details are malformed");
        };
        if snapshot.independent.is_none() {
            return refuse("it does not say who may approve it");
        }
        let groups = match jit_brought_groups(self, group) {
            Ok(groups) => groups,
            Err(OperationError::NoMatchingEntries) => return refuse("the group was deleted"),
            Err(err) => return Err(err),
        };
        let max = match jit_max(&groups) {
            Ok(max) => max,
            Err(reason) => return refuse(reason),
        };
        match self.approval_member_check(member) {
            Ok(()) => {}
            Err(OperationError::NoMatchingEntries | OperationError::InvalidAttribute(_)) => {
                return refuse("the requester can not be granted a membership")
            }
            Err(err) => return Err(err),
        }
        if jit_policy_for(self, &groups)?.map(|policy| policy.get_uuid())
            != resolved.policy.as_ref().map(|policy| policy.uuid)
        {
            return refuse("its policy no longer decides on this group");
        }
        // Without the approvals of inactive approvers, and of those who are not independent
        // of the requester.
        let counted = resolved
            .tally_context()
            .map(|ctx| approval_tally(&ctx, decisions).state());
        if counted != Some(ApprovalRequestState::Approved) {
            return refuse("its approvals no longer count");
        }
        let Some(approved_at) = jit_approved_at(
            snapshot,
            resolved.request.created_at,
            &resolved.parties,
            decisions,
        ) else {
            return refuse("it is not approved");
        };
        let until = approved_at + Duration::from_secs(u64::from(seconds.min(max)));
        // The end is written once: an earlier activation, on another replica, stands.
        let activated = entry.get_ava_single_datetime(Attribute::ApprovalGrantUntil);
        if activated.unwrap_or(until) <= now {
            return refuse("its time is already up");
        }

        let mut mods = ModifyList::new_purge_and_set(
            Attribute::ApprovalState,
            Value::new_iutf8(ApprovalRequestState::Approved.as_str()),
        );
        if activated.is_none() {
            mods.push_mod(Modify::Present(
                Attribute::ApprovalGrantUntil,
                Value::DateTime(until),
            ));
        }
        self.internal_modify_uuid(request, &mods)?;
        if activated.is_none() {
            security_info!(%request, %group, %member, %until, "just-in-time membership started");
            self.audit_jit_grant(
                AuditEventType::GrantStarted,
                ident,
                request,
                Some(group),
                Some(member),
                Some(until),
                None,
            );
        }
        Ok(())
    }

    /// End the request `request` for good, with its final `state`. `approval_grant_ended` is
    /// what ends it: see the module documentation.
    pub(super) fn jit_end(
        &mut self,
        request: Uuid,
        ended: OffsetDateTime,
        state: ApprovalRequestState,
    ) -> Result<(), OperationError> {
        self.internal_modify_uuid(
            request,
            &ModifyList::new_list(vec![
                Modify::Purged(Attribute::ApprovalGrantEnded),
                Modify::Present(Attribute::ApprovalGrantEnded, Value::DateTime(ended)),
                Modify::Purged(Attribute::ApprovalState),
                Modify::Present(Attribute::ApprovalState, Value::new_iutf8(state.as_str())),
            ]),
        )
    }

    /// Cancel the open request `entry`: [Self::approval_request_set_state], and for a
    /// just-in-time request also end what it grants or would grant.
    pub(super) fn jit_or_state_cancel(
        &mut self,
        entry: &EntrySealedCommitted,
    ) -> Result<(), OperationError> {
        let request = entry.get_uuid();
        let is_jit = approval_request_operation_type(entry)
            .is_ok_and(|operation_type| operation_type == JIT_OPERATION);
        if !is_jit {
            return self.approval_request_set_state(request, ApprovalRequestState::Cancelled);
        }
        if jit_entry_ended(entry) {
            return Ok(());
        }
        let now = self.get_curtime_odt();
        self.jit_end(request, now, ApprovalRequestState::Cancelled)?;
        if let Some((group, member)) = jit_entry_grant(entry) {
            self.audit_jit_grant(
                AuditEventType::GrantRevoked,
                None,
                request,
                Some(group),
                Some(member),
                None,
                Some("cancelled"),
            );
        }
        Ok(())
    }

    /// End the active just-in-time membership `request` before its time.
    ///
    /// Allowed, with a read-write session, to its requester, an approval admin, an eligible
    /// approver of the request, and whoever may remove members from the group. Anyone else
    /// gets `AccessDenied` whether or not the request exists.
    #[instrument(level = "debug", skip_all)]
    pub fn jit_access_revoke(
        &mut self,
        ident: &Identity,
        request: Uuid,
    ) -> Result<(), OperationError> {
        let is_system = approval_ident_is_system(ident);
        if !is_system && (ident.is_internal() || ident.access_scope() != AccessScope::ReadWrite) {
            security_access!(ident = %ident, "denied - revoking just-in-time access requires a read-write session");
            return Err(OperationError::AccessDenied);
        }
        let now = self.get_curtime_odt();
        let entry = jit_request_entry(self, request)?;
        let allowed = match entry.as_ref() {
            None => approval_ident_is_admin(ident),
            Some(entry) => {
                jit_may_read(self, ident, entry, now)?
                    || match entry.get_ava_single_refer(Attribute::ApprovalTarget) {
                        Some(group) => match group_member_rights(self, ident, group) {
                            Ok((_, rights)) => rights.remove,
                            Err(OperationError::NoMatchingEntries) => false,
                            Err(err) => return Err(err),
                        },
                        None => false,
                    }
            }
        };
        if !allowed {
            security_access!(ident = %ident, %request, "denied - may not revoke this just-in-time access");
            return Err(OperationError::AccessDenied);
        }
        let entry = entry.ok_or(OperationError::NoMatchingEntries)?;

        let Some((group, member)) = jit_entry_grant(&entry).filter(|_| !jit_entry_ended(&entry))
        else {
            error!(%request, "the just-in-time request is not active");
            return Err(OperationError::AP0003ApprovalNotUsable);
        };
        self.jit_end(request, now, ApprovalRequestState::Consumed)?;
        security_info!(ident = %ident, %request, %group, %member, "just-in-time membership revoked");
        self.audit_jit_grant(
            AuditEventType::GrantRevoked,
            Some(ident),
            request,
            Some(group),
            Some(member),
            None,
            None,
        );
        Ok(())
    }

    /// The requests that are active on this server, before a replication refresh replaces its
    /// whole content. For [Self::jit_audit_refreshed].
    pub(crate) fn jit_active_before_refresh(&mut self) -> Vec<Arc<EntrySealedCommitted>> {
        jit_live_entries(self).unwrap_or_else(|err| {
            // Never block the refresh, which may be what repairs this server.
            warn!(
                ?err,
                "unable to read the active just-in-time requests before a refresh"
            );
            Vec::with_capacity(0)
        })
    }

    /// Report the memberships of `before` that the refresh ended.
    pub(crate) fn jit_audit_refreshed(
        &mut self,
        before: &[Arc<EntrySealedCommitted>],
    ) -> Result<(), OperationError> {
        for pre in before {
            let post = self
                .internal_search(filter_all!(f_eq(
                    Attribute::Uuid,
                    PartialValue::Uuid(pre.get_uuid())
                )))?
                .into_iter()
                .next();
            self.jit_audit_replicated_end(pre, post.as_deref());
        }
        Ok(())
    }

    /// Report the end of a membership that was active on this server (`pre`) and that
    /// replication ended (`post`). Every server reports the end of each membership once: the
    /// one that ends it when it does so, and the others here, unless they had ended it
    /// themselves by then.
    pub(crate) fn jit_audit_replicated_end(
        &mut self,
        pre: &EntrySealedCommitted,
        post: Option<&EntrySealedCommitted>,
    ) {
        let is_request = |entry: &EntrySealedCommitted| {
            entry.attribute_equality(Attribute::Class, &EntryClass::ApprovalRequest.into())
                && !entry.attribute_equality(Attribute::Class, &EntryClass::Recycled.into())
        };
        let Some((group, member)) = jit_entry_grant(pre) else {
            return;
        };
        if !is_request(pre) || jit_entry_ended(pre) {
            return;
        }
        let post = post.filter(|post| is_request(post));
        if post.is_some_and(|post| !jit_entry_ended(post)) {
            return;
        }
        let until = post.and_then(|e| e.get_ava_single_datetime(Attribute::ApprovalGrantUntil));
        let ended = post.and_then(|e| e.get_ava_single_datetime(Attribute::ApprovalGrantEnded));
        let state = post.and_then(|post| approval_request_state(post).ok());
        let (event, until, reason) = match (state, until, ended) {
            (Some(ApprovalRequestState::Consumed), Some(until), Some(ended)) if ended >= until => {
                (AuditEventType::GrantExpired, Some(until), None)
            }
            (Some(ApprovalRequestState::Rejected), _, _) => (
                AuditEventType::GrantRevoked,
                None,
                Some("no longer approved"),
            ),
            (Some(ApprovalRequestState::Cancelled), _, _) => {
                (AuditEventType::GrantRevoked, None, Some("cancelled"))
            }
            _ => (
                AuditEventType::GrantRevoked,
                None,
                Some("revoked on another server"),
            ),
        };
        self.audit_jit_grant(
            event,
            None,
            pre.get_uuid(),
            Some(group),
            Some(member),
            until,
            reason,
        );
    }

    /// End every activated request that no longer grants anything, and record the approval of
    /// those whose stored state lags behind. Membership does not depend on this running: it
    /// removes the reflected membership promptly, reports the end, and keeps the set of live
    /// requests small. Returns the number of requests changed.
    pub(crate) fn jit_finalise(&mut self) -> Result<usize, OperationError> {
        let now = self.get_curtime_odt();
        let mut changed = 0;
        for live in jit_live(self, now)? {
            let (event, ended, state, reason) = match live.verdict {
                Ok(_) => {
                    if live.state_stale {
                        self.approval_request_set_state(
                            live.request,
                            ApprovalRequestState::Approved,
                        )?;
                        changed += 1;
                    }
                    continue;
                }
                Err(JitOver::Elapsed) => (
                    AuditEventType::GrantExpired,
                    live.until,
                    ApprovalRequestState::Consumed,
                    None,
                ),
                Err(JitOver::NotApproved) => (
                    AuditEventType::GrantRevoked,
                    now,
                    ApprovalRequestState::Rejected,
                    Some("no longer approved"),
                ),
                Err(JitOver::Invalid) => (
                    AuditEventType::GrantRevoked,
                    now,
                    ApprovalRequestState::Cancelled,
                    Some("no longer valid"),
                ),
            };
            self.jit_end(live.request, ended, state)?;
            info!(request = %live.request, group = ?live.group, member = ?live.member, over = ?live.verdict.err(), "just-in-time membership ended");
            self.audit_jit_grant(
                event,
                None,
                live.request,
                live.group,
                live.member,
                (event == AuditEventType::GrantExpired).then_some(live.until),
                reason,
            );
            changed += 1;
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests;
