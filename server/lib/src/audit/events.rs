//! Kubidm: the audit events of the Kubidm features that write internally after checking
//! the access of the caller themselves (approvals, delegations, time-bounded grants). The
//! internal writes are not reported as entry changes, so each feature reports what it did.

use std::collections::BTreeMap;

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::{
    AuditActor, AuditDetails, AuditEvent, AuditEventType, AuditOutcome, AuditTarget, TargetKind,
};
use crate::idm::approval::ApprovalAuditAction;
use crate::prelude::*;
use crate::value::TimeBoundedMember;
use kubidm_proto::v1::{ApprovalDecisionAction, ApprovalOperationType, ApprovalRequestState};

fn rfc3339(time: OffsetDateTime) -> Option<String> {
    time.format(&Rfc3339).ok()
}

/// Kubidm: a member of a high privilege group that this server knows no approval for.
pub(crate) struct MemberWithoutApproval {
    /// The executed request that put `group` in a high privilege group, if one did.
    pub(crate) request: Option<Uuid>,
    pub(crate) group: Uuid,
    pub(crate) group_name: String,
    pub(crate) member: Uuid,
    pub(crate) member_name: String,
    /// The server that last changed the members of `group`.
    pub(crate) changed_on: Option<Uuid>,
    /// Whether that change and the approval were made with knowledge of each other.
    pub(crate) knowledge: &'static str,
    /// What to do about it.
    pub(crate) remedy: &'static str,
}

fn entry_target(uuid: Uuid) -> AuditTarget {
    AuditTarget {
        kind: TargetKind::Entry,
        uuid: Some(uuid),
        name: None,
    }
}

impl QueryServerWriteTransaction<'_> {
    fn audit_event(&self, event_type: AuditEventType, actor: AuditActor) -> AuditEvent {
        AuditEvent::new(event_type, AuditOutcome::Success, self.audit_time()).with_actor(actor)
    }

    /// Kubidm: report the approval workflow `action` (an `ApprovalAuditAction`, or
    /// `request_executed`) of `ident` (`None` for the server or the admin socket) on the
    /// policy `policy` and, for a request, the request `request`. `state` is the state the
    /// request moved to, if any.
    pub(crate) fn audit_approval(
        &mut self,
        ident: Option<&Identity>,
        action: &str,
        policy: Option<&str>,
        request: Option<Uuid>,
        state: Option<&str>,
    ) {
        let actor = self.audit_actor_of(ident);
        let mut event = self
            .audit_event(AuditEventType::ApprovalAction, actor)
            .with_details(AuditDetails {
                action: Some(action.to_string()),
                policy: policy.map(str::to_string),
                ..Default::default()
            });
        if let Some(request) = request {
            event = event.with_target(entry_target(request));
        }
        if let Some(state) = state {
            event
                .details_mut()
                .extra
                .insert("state".to_string(), state.to_string());
        }
        self.audit_on_commit(event);
    }

    /// Kubidm: report that this server knows of no approval for a member of a high privilege group.
    pub(crate) fn audit_approval_member_unapproved(&mut self, found: MemberWithoutApproval) {
        let actor = self.audit_actor_of(None);
        let mut extra = BTreeMap::from([
            ("group".to_string(), found.group.to_string()),
            ("group_name".to_string(), found.group_name),
            ("member".to_string(), found.member.to_string()),
            ("member_name".to_string(), found.member_name),
            ("knowledge".to_string(), found.knowledge.to_string()),
            ("remedy".to_string(), found.remedy.to_string()),
        ]);
        if let Some(server) = found.changed_on {
            extra.insert("members_changed_on".to_string(), server.to_string());
        }
        if let Some(request) = found.request {
            extra.insert("request".to_string(), request.to_string());
        }
        let event = self
            .audit_event(AuditEventType::ApprovalAction, actor)
            .with_target(entry_target(found.group))
            .with_details(AuditDetails {
                action: Some(ApprovalAuditAction::MemberUnapproved.as_str().to_string()),
                extra,
                ..Default::default()
            });
        self.audit_on_commit(event);
    }

    /// Kubidm: report the access review `action` of `ident` (`None` for the server) on the
    /// review or run `target` of the review named `review`.
    pub(crate) fn audit_access_review(
        &mut self,
        ident: Option<&Identity>,
        action: &str,
        review: &str,
        target: Uuid,
        extra: BTreeMap<String, String>,
    ) {
        let actor = self.audit_actor_of(ident);
        let event = self
            .audit_event(AuditEventType::AccessReviewAction, actor)
            .with_target(entry_target(target))
            .with_details(AuditDetails {
                action: Some(action.to_string()),
                policy: Some(review.to_string()),
                extra,
                ..Default::default()
            });
        self.audit_on_commit(event);
    }

    /// Kubidm: report the approval request `request` created by `ident`, with what it asks
    /// for. The justification of a just-in-time request is free text, so it stays out of the
    /// audit stream.
    pub(crate) fn audit_approval_request_created(
        &mut self,
        ident: &Identity,
        policy: &str,
        request: Uuid,
        operation_type: &ApprovalOperationType,
        target: Uuid,
        operation_details: &BTreeMap<String, String>,
    ) {
        let mut event = self
            .audit_event(
                AuditEventType::ApprovalAction,
                AuditActor::from_ident(ident),
            )
            .with_target(entry_target(request))
            .with_details(AuditDetails {
                action: Some(ApprovalAuditAction::RequestCreated.as_str().to_string()),
                policy: Some(policy.to_string()),
                ..Default::default()
            });
        let extra = &mut event.details_mut().extra;
        extra.insert("operation_type".to_string(), operation_type.to_string());
        if *operation_type == ApprovalOperationType::GroupMembershipJustInTime {
            extra.insert("group".to_string(), target.to_string());
            if let Some(duration) = operation_details.get("duration_seconds") {
                extra.insert("duration_seconds".to_string(), duration.clone());
            }
        }
        self.audit_on_commit(event);
    }

    /// Kubidm: report the decision `decision` of `ident` on the approval request `request`,
    /// which moved it to `state`.
    pub(crate) fn audit_approval_decision(
        &mut self,
        ident: &Identity,
        policy: &str,
        request: Uuid,
        decision: ApprovalDecisionAction,
        state: ApprovalRequestState,
    ) {
        let mut event = self
            .audit_event(
                AuditEventType::ApprovalAction,
                AuditActor::from_ident(ident),
            )
            .with_target(entry_target(request))
            .with_details(AuditDetails {
                action: Some(ApprovalAuditAction::DecisionSubmitted.as_str().to_string()),
                policy: Some(policy.to_string()),
                ..Default::default()
            });
        let extra = &mut event.details_mut().extra;
        extra.insert("state".to_string(), state.to_string());
        extra.insert("decision".to_string(), decision.to_string());
        self.audit_on_commit(event);
    }

    /// Kubidm: report that the just-in-time membership granted by the approval request
    /// `request` started or ended (`event_type`), by `ident` or by the server.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn audit_jit_grant(
        &mut self,
        event_type: AuditEventType,
        ident: Option<&Identity>,
        request: Uuid,
        group: Option<Uuid>,
        member: Option<Uuid>,
        until: Option<OffsetDateTime>,
        reason: Option<&str>,
    ) {
        let actor = self.audit_actor_of(ident);
        let mut event = self
            .audit_event(event_type, actor)
            .with_target(AuditTarget {
                kind: TargetKind::Group,
                uuid: group,
                name: None,
            })
            .with_details(AuditDetails {
                expires_at: until,
                ..Default::default()
            });
        let extra = &mut event.details_mut().extra;
        extra.insert("approval_request".to_string(), request.to_string());
        if let Some(member) = member {
            extra.insert("member".to_string(), member.to_string());
        }
        if let Some(reason) = reason {
            extra.insert("reason".to_string(), reason.to_string());
        }
        self.audit_on_commit(event);
    }

    /// Kubidm: report the delegation `profile` granted by `ident`, from the template
    /// `template`, to the members of `receiver` over the members of `scope`.
    pub(crate) fn audit_delegation_granted(
        &mut self,
        ident: &Identity,
        profile: &EntrySealedCommitted,
        template: &str,
        receiver: Uuid,
        scope: Uuid,
    ) {
        let mut event = self
            .audit_event(
                AuditEventType::DelegationGranted,
                AuditActor::from_ident(ident),
            )
            .with_target(AuditTarget::new(
                TargetKind::AccessControlProfile,
                profile.get_uuid(),
                profile.get_display_id(),
            ))
            .with_details(AuditDetails {
                policy: Some(template.to_string()),
                ..Default::default()
            });
        let extra = &mut event.details_mut().extra;
        extra.insert("receiver_group".to_string(), receiver.to_string());
        extra.insert("scope_group".to_string(), scope.to_string());
        self.audit_on_commit(event);
    }

    /// Kubidm: report the delegation `profile` revoked by `ident`.
    pub(crate) fn audit_delegation_revoked(
        &mut self,
        ident: &Identity,
        profile: &EntrySealedCommitted,
    ) {
        let event = self
            .audit_event(
                AuditEventType::DelegationRevoked,
                AuditActor::from_ident(ident),
            )
            .with_target(AuditTarget::new(
                TargetKind::AccessControlProfile,
                profile.get_uuid(),
                profile.get_display_id(),
            ));
        self.audit_on_commit(event);
    }

    fn grant_event(
        &self,
        event_type: AuditEventType,
        actor: AuditActor,
        group: Uuid,
        member: Uuid,
        grant: Option<&TimeBoundedMember>,
    ) -> AuditEvent {
        let mut event = self
            .audit_event(event_type, actor)
            .with_target(AuditTarget {
                kind: TargetKind::Group,
                uuid: Some(group),
                name: None,
            })
            .with_details(AuditDetails {
                expires_at: grant.map(|grant| grant.valid_until),
                ..Default::default()
            });
        let extra = &mut event.details_mut().extra;
        extra.insert("member".to_string(), member.to_string());
        if let Some(valid_from) = grant.and_then(|grant| grant.valid_from).and_then(rfc3339) {
            extra.insert("valid_from".to_string(), valid_from);
        }
        event
    }

    /// Kubidm: report the time-bounded grant `grant` of `group` made by `ident`: it starts
    /// now, or is scheduled to start later.
    pub(crate) fn audit_grant(&mut self, ident: &Identity, group: Uuid, grant: &TimeBoundedMember) {
        let now = self.get_curtime_odt();
        let event_type = if grant.valid_from.is_some_and(|from| from > now) {
            AuditEventType::GrantScheduled
        } else {
            AuditEventType::GrantStarted
        };
        let event = self.grant_event(
            event_type,
            AuditActor::from_ident(ident),
            group,
            grant.uuid,
            Some(grant),
        );
        self.audit_on_commit(event);
    }

    /// Kubidm: report the time-bounded grant of `member` on `group` revoked by `ident`.
    pub(crate) fn audit_grant_revoked(&mut self, ident: &Identity, group: Uuid, member: Uuid) {
        let event = self.grant_event(
            AuditEventType::GrantRevoked,
            AuditActor::from_ident(ident),
            group,
            member,
            None,
        );
        self.audit_on_commit(event);
    }

    /// Kubidm: report that the time-bounded grant `grant` of `group` took effect
    /// (`started`) or ended, as the server refreshed the memberships.
    pub(crate) fn audit_grant_transition(
        &mut self,
        group: Uuid,
        grant: &TimeBoundedMember,
        started: bool,
    ) {
        let event_type = if started {
            AuditEventType::GrantStarted
        } else {
            AuditEventType::GrantExpired
        };
        let event = self.grant_event(
            event_type,
            AuditActor::internal(),
            group,
            grant.uuid,
            Some(grant),
        );
        self.audit_on_commit(event);
    }
}
