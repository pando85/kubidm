//! Kubidm: approval requests as the web interface shows them to one reader.
//!
//! Nothing here decides who may read or decide: that is asked of the functions in [super] and
//! [super::jit] that the API uses. What else a page shows about the target and the member comes
//! from a search with the access of the reader.

use super::*;
use kubidm_proto::v1::JitAccess;

/// A request, with what its reader can do about it.
#[derive(Debug, Clone)]
pub struct ApprovalRequestSummary {
    /// As the API returns it to this reader, but with names for the requester and the target, and
    /// `expired` as soon as its time is over.
    pub request: ApprovalRequest,
    /// How many approvals count. Not each one does, see the documentation of [super].
    pub approvals: u32,
    /// Whose decision counts.
    pub counted: BTreeSet<Uuid>,
    /// Would the server accept a decision of the reader now?
    pub can_decide: bool,
    /// The reader made this request.
    pub is_own: bool,
}

/// Everything that is shown about one request.
#[derive(Debug, Clone)]
pub struct ApprovalRequestView {
    pub summary: ApprovalRequestSummary,
    /// It is approved, but the approval can't be used any more.
    pub lapsed: bool,
    /// It can't be decided, only be filed again: it is from before an upgrade.
    pub outdated: bool,
    /// For just-in-time access: what was asked for, and since when and until when it is granted.
    pub jit: Option<JitAccess>,
    pub target_is_high_privilege: bool,
    /// Written by whoever manages the target. `None` too if the reader may not see it.
    pub target_description: Option<String>,
    /// The groups that the target is in, as far as the reader may see them.
    pub target_memberof: Vec<String>,
    /// The names of the entries in the group that would be added, as far as the reader may see
    /// them.
    pub member_names: BTreeMap<Uuid, String>,
}

/// The requests that one account made.
#[derive(Debug, Clone)]
pub struct OwnApprovalRequests {
    /// Those that wait for a decision, the newest first.
    pub open: Vec<ApprovalRequestSummary>,
    /// Are there others, that are decided or over?
    pub has_closed: bool,
}

/// Summarise `resolved`, which `ident` may read, whether as one of its approvers or not.
pub(super) fn approval_summary<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    resolved: ResolvedApprovalRequest,
    is_approver: bool,
    now: OffsetDateTime,
) -> ApprovalRequestSummary {
    // As in `approval_request_decision`.
    let can_decide = is_approver
        && approval_reader_person(ident)
            .is_some_and(|reader| approval_account_active(&reader, now))
        && resolved.is_decidable_by(ident, now);
    let (approvals, counted) = resolved
        .tally_context()
        .map(|ctx| approval_tally(&ctx, &resolved.decisions))
        .map(|tally| (tally.approvals, tally.counted))
        .unwrap_or_default();
    let expired = approval_expiry_due(&resolved, now);

    let mut request = resolved.request;
    if expired {
        request.state = ApprovalRequestState::Expired;
    }
    if is_approver || approval_check_admin(ident, false).is_ok() {
        request.operation_member = approval_operation_member(qs, &request);
    }
    // Names for people to read, instead of uuids. Whoever reads a request may know both.
    if let Some(spn) = jit::jit_spn(qs, request.requestor_uuid) {
        request.requestor_spn = spn;
    }
    if let Some(spn) = jit::jit_spn(qs, request.target_uuid) {
        request.target_spn = spn;
    }
    ApprovalRequestSummary {
        is_own: request.requestor_uuid == Some(ident.get_uuid()),
        request,
        approvals,
        counted,
        can_decide,
    }
}

/// Is `ident` one of the approvers of the request `entry`?
fn approval_is_approver<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    entry: &EntrySealedCommitted,
    now: OffsetDateTime,
) -> Result<bool, OperationError> {
    match approval_reader_person(ident) {
        Some(reader) => approval_ident_is_eligible_approver(qs, ident, &reader, entry, now),
        None => Ok(false),
    }
}

/// The names of `uuids` that `ident` may see.
fn approval_visible_names<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    uuids: &BTreeSet<Uuid>,
) -> Result<BTreeMap<Uuid, String>, OperationError> {
    if uuids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let wanted = || {
        uuids
            .iter()
            .map(|uuid| f_eq(Attribute::Uuid, PartialValue::Uuid(*uuid)))
            .collect()
    };
    Ok(qs
        .impersonate_search_ext(filter!(f_or(wanted())), filter_all!(f_or(wanted())), ident)?
        .into_iter()
        .filter_map(|entry| {
            let spn = entry.get_ava_single_proto_string(Attribute::Spn)?;
            Some((entry.get_uuid(), spn))
        })
        .collect())
}

/// See `QueryServerReadTransaction::approval_request_view`, as of `now`.
pub(super) fn approval_request_view_at<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    uuid: Uuid,
    now: OffsetDateTime,
) -> Result<ApprovalRequestView, OperationError> {
    // This is what checks that `ident` may read it.
    let operation_type = approval_request_get_at(qs, ident, uuid, now)?.operation_type;
    let jit = (operation_type == ApprovalOperationType::GroupMembershipJustInTime)
        .then(|| jit::jit_access_get_at(qs, ident, uuid, now))
        .transpose()?;

    let entry = qs.internal_search_uuid(uuid)?;
    let resolved = approval_request_resolve(qs, &entry, now)?;
    let lapsed = resolved.is_approval_lapsed();
    let outdated = resolved.is_outdated();
    let is_approver = approval_is_approver(qs, ident, &entry, now)?;
    let summary = approval_summary(qs, ident, resolved, is_approver, now);

    let mut target_is_high_privilege = false;
    let mut target_description = None;
    let mut target_memberof = Vec::with_capacity(0);
    if let Some(target) = summary.request.target_uuid {
        target_is_high_privilege = qs
            .internal_search_uuid(target)
            .is_ok_and(|target| is_high_privilege_group(target.as_ref()));
        if let Ok(target) = qs.impersonate_search_ext_uuid(target, ident) {
            target_description = target.get_ava_single_proto_string(Attribute::Description);
            let groups = target
                .get_ava_refer(Attribute::MemberOf)
                .cloned()
                .unwrap_or_default();
            target_memberof = approval_visible_names(qs, ident, &groups)?
                .into_values()
                .collect();
            target_memberof.sort_unstable();
        }
    }

    let members = summary
        .request
        .operation_member
        .as_ref()
        .and_then(|member| member.approved_members.as_ref())
        .map(|members| members.iter().copied().collect())
        .unwrap_or_default();
    let member_names = approval_visible_names(qs, ident, &members)?;

    Ok(ApprovalRequestView {
        summary,
        lapsed,
        outdated,
        jit,
        target_is_high_privilege,
        target_description,
        target_memberof,
        member_names,
    })
}

/// A summary of the request `entry`, or `None` if `ident` may not read it. `is_reader`: they may, even
/// if they are not one of its approvers.
fn approval_readable_summary<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    entry: &EntrySealedCommitted,
    is_reader: bool,
    now: OffsetDateTime,
) -> Result<Option<ApprovalRequestSummary>, OperationError> {
    let is_approver = approval_is_approver(qs, ident, entry, now)?;
    if !(is_reader || is_approver) {
        return Ok(None);
    }
    let resolved = approval_request_resolve(qs, entry, now)?;
    let summary = approval_summary(qs, ident, resolved, is_approver, now);
    Ok(Some(summary))
}

/// See `QueryServerReadTransaction::approval_request_history`, as of `now`.
pub(super) fn approval_request_history_at<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    limit: usize,
    now: OffsetDateTime,
) -> Result<Vec<ApprovalRequestSummary>, OperationError> {
    let is_admin = approval_check_admin(ident, false).is_ok();

    let mut entries = qs
        .internal_search(filter!(f_eq(
            Attribute::Class,
            EntryClass::ApprovalRequest.into()
        )))?
        .into_iter()
        .filter_map(|entry| Some((approval_request_created_at(&entry).ok()?, entry)))
        .collect::<Vec<_>>();
    entries.sort_by_key(|(created_at, entry)| (std::cmp::Reverse(*created_at), entry.get_uuid()));

    let (mut own, mut others) = (0, 0);
    let mut summaries = Vec::new();
    for (_, entry) in entries {
        let is_own = !ident.is_internal()
            && entry.get_ava_single_refer(Attribute::ApprovalRequestor) == Some(ident.get_uuid());
        if (is_own && own == limit) || (!is_own && others == limit) {
            continue;
        }
        match approval_readable_summary(qs, ident, &entry, is_own || is_admin, now) {
            Ok(Some(summary)) if !summary.can_decide => {
                *(if is_own { &mut own } else { &mut others }) += 1;
                summaries.push(summary);
            }
            Ok(_) => {}
            Err(err) => {
                warn!(?err, request = %entry.get_uuid(), "skipping malformed approval request");
            }
        }
    }
    Ok(summaries)
}

/// See `QueryServerReadTransaction::approval_request_own`, as of `now`.
pub(super) fn approval_request_own_at<'a, T: QueryServerTransactionPrivate<'a>>(
    qs: &mut T,
    ident: &Identity,
    now: OffsetDateTime,
) -> Result<OwnApprovalRequests, OperationError> {
    let open_states = [
        ApprovalRequestState::Pending,
        ApprovalRequestState::Escalated,
    ];
    let mut own = OwnApprovalRequests {
        open: Vec::new(),
        has_closed: false,
    };
    if ident.is_internal() {
        return Ok(own);
    }
    let entries = qs.internal_search(filter!(f_and!([
        f_eq(Attribute::Class, EntryClass::ApprovalRequest.into()),
        f_eq(
            Attribute::ApprovalRequestor,
            PartialValue::Refer(ident.get_uuid())
        )
    ])))?;
    for entry in entries {
        // One that is stored as decided never opens again, so the old ones cost nothing more.
        let may_be_open = open_states.iter().any(|state| {
            entry.attribute_equality(
                Attribute::ApprovalState,
                &PartialValue::new_iutf8(state.as_str()),
            )
        });
        if !may_be_open {
            own.has_closed = true;
            continue;
        }
        match approval_readable_summary(qs, ident, &entry, true, now) {
            Ok(Some(summary)) if open_states.contains(&summary.request.state) => {
                own.open.push(summary)
            }
            Ok(_) => own.has_closed = true,
            Err(err) => {
                warn!(?err, request = %entry.get_uuid(), "skipping malformed approval request");
            }
        }
    }
    own.open.sort_by_key(|summary| {
        (
            std::cmp::Reverse(summary.request.created_at),
            summary.request.uuid,
        )
    });
    Ok(own)
}

impl QueryServerReadTransaction<'_> {
    /// Kubidm: one request for the web interface, to whoever [Self::approval_request_get] returns
    /// it to, and with the same errors otherwise.
    pub fn approval_request_view(
        &mut self,
        ident: &Identity,
        uuid: Uuid,
        ct: Duration,
    ) -> Result<ApprovalRequestView, OperationError> {
        approval_request_view_at(self, ident, uuid, OffsetDateTime::UNIX_EPOCH + ct)
    }

    /// Kubidm: the newest requests that `ident` may read with [Self::approval_request_get] and can
    /// not decide on: up to `limit` that they made, and up to `limit` others.
    pub fn approval_request_history(
        &mut self,
        ident: &Identity,
        limit: usize,
        ct: Duration,
    ) -> Result<Vec<ApprovalRequestSummary>, OperationError> {
        approval_request_history_at(self, ident, limit, OffsetDateTime::UNIX_EPOCH + ct)
    }

    /// Kubidm: the requests that `ident` made, whatever they ask for.
    pub fn approval_request_own(
        &mut self,
        ident: &Identity,
        ct: Duration,
    ) -> Result<OwnApprovalRequests, OperationError> {
        approval_request_own_at(self, ident, OffsetDateTime::UNIX_EPOCH + ct)
    }
}
