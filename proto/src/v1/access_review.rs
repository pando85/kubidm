//! Kubidm: access reviews, the periodic recertification of who is a member of a group.
//!
//! A review is defined once for a group and runs once or on a schedule. Each run lists the
//! direct members of the group as they were when it started; reviewers decide to keep or
//! remove each one, and the removals are applied after the deadline.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

/// What a reviewer decided about a member, or what happens to a member nobody decided on.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Default, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessReviewAction {
    /// The member stays in the group.
    #[default]
    Keep,
    /// The member is removed from the group.
    Remove,
}

impl std::fmt::Display for AccessReviewAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Keep => "keep",
            Self::Remove => "remove",
        })
    }
}

/// Define a review of the members of a group.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct AccessReviewCreateRequest {
    /// The name of the review. Unique, like the name of any other entry.
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// The name, spn or uuid of the group to review.
    pub group: String,
    /// The names, spns or uuids of the reviewers: persons, or groups whose members review.
    pub reviewers: Vec<String>,
    /// When the first run starts (RFC 3339). Starts immediately when absent.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub start: Option<OffsetDateTime>,
    /// How long reviewers have to decide, in seconds.
    pub duration_secs: u32,
    /// Start a new run this many seconds after the start of the previous one. The review
    /// runs once when absent.
    #[serde(default)]
    pub repeat_secs: Option<u32>,
    /// What happens to members nobody decided on by the deadline.
    #[serde(default)]
    pub undecided: AccessReviewAction,
}

/// A person or group, by uuid and, when it is known, spn.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct AccessReviewPrincipal {
    pub uuid: Uuid,
    pub spn: Option<String>,
}

/// The state of a run.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessReviewRunState {
    /// Reviewers can decide until the deadline.
    Open,
    /// The deadline has passed. The outcome is not applied yet.
    Closing,
    /// The outcome was applied.
    Closed,
    /// The run was cancelled. Nothing was applied.
    Cancelled,
    /// A state this client does not know, sent by a newer server.
    #[serde(other)]
    Unknown,
}

impl std::fmt::Display for AccessReviewRunState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Open => "open",
            Self::Closing => "closing",
            Self::Closed => "closed",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        })
    }
}

/// A run of a review, without its members.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct AccessReviewRunSummary {
    pub uuid: Uuid,
    /// The review this is a run of. It may have been deleted since.
    pub review: Uuid,
    pub review_name: String,
    /// The reviewed group, as it was named when the run started.
    pub group: AccessReviewPrincipal,
    pub state: AccessReviewRunState,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub start: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub deadline: OffsetDateTime,
    /// What happens to members nobody decided on by the deadline.
    pub undecided: AccessReviewAction,
    /// When the run was closed or cancelled.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub finished: Option<OffsetDateTime>,
    /// Why the run was cancelled.
    #[serde(default)]
    pub cancel_reason: Option<String>,
    /// The number of members to review.
    pub member_count: u32,
    /// The number of members with a decision.
    pub decided_count: u32,
}

/// A review definition with its runs, newest first.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct AccessReview {
    pub uuid: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub group: AccessReviewPrincipal,
    pub reviewers: Vec<AccessReviewPrincipal>,
    pub duration_secs: u32,
    pub repeat_secs: Option<u32>,
    pub undecided: AccessReviewAction,
    pub created_by: AccessReviewPrincipal,
    /// When the next run starts. Absent when no further run is scheduled.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub next_start: Option<OffsetDateTime>,
    pub runs: Vec<AccessReviewRunSummary>,
}

/// What kind of entry a member is.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessReviewMemberKind {
    Person,
    ServiceAccount,
    /// A nested group: everyone in it is a member through it.
    Group,
    /// A nested group whose own members come from a rule.
    DynamicGroup,
    /// Any other entry, or a kind this client does not know.
    #[serde(other)]
    Other,
}

impl std::fmt::Display for AccessReviewMemberKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Person => "person",
            Self::ServiceAccount => "service account",
            Self::Group => "nested group",
            Self::DynamicGroup => "nested dynamic group",
            Self::Other => "other",
        })
    }
}

/// Why removing a member does not take effect.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessReviewBlocker {
    /// The membership comes from the rule of a dynamic group. Change the rule instead.
    DynamicRule,
    /// The group is owned by a synchronisation agreement. Change the source instead.
    Synchronised,
    /// A built-in account or group, in a built-in or high privilege group. These keep the
    /// administration of the server recoverable.
    BuiltIn,
    /// The removal would leave a high privilege group without a usable account.
    LastAdministrator,
    /// The membership the reviewers saw was replaced by another one since the run started.
    Changed,
    /// The only decisions on the member are by reviewers who could not decide any more when
    /// the run closed.
    VoidDecision,
    /// Nobody decided on the member, as every reviewer has a conflict of interest.
    NoReviewer,
    /// A reason this client does not know, sent by a newer server.
    #[serde(other)]
    Unknown,
}

impl std::fmt::Display for AccessReviewBlocker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::DynamicRule => "membership comes from a dynamic group rule",
            Self::Synchronised => "the group is managed by a synchronisation agreement",
            Self::BuiltIn => "built-in entry of a protected group",
            Self::LastAdministrator => {
                "would leave a high privilege group without a usable account"
            }
            Self::Changed => "the membership changed since the run started",
            Self::VoidDecision => "whoever decided could not decide any more at the close",
            Self::NoReviewer => "no reviewer may decide on this member",
            Self::Unknown => "unknown reason",
        })
    }
}

/// What closing the run did about a member.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccessReviewOutcome {
    Kept,
    /// Removed, and no longer a member of the group.
    Removed,
    /// Removed as a direct member, but still a member in another way, such as through a
    /// nested group or a rule.
    StillMember,
    /// The member had already left the group.
    AlreadyGone,
    /// The removal did not take effect. `blocker` says why.
    NotRemoved,
    /// An outcome this client does not know, sent by a newer server.
    #[serde(other)]
    Unknown,
}

impl std::fmt::Display for AccessReviewOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Kept => "kept",
            Self::Removed => "removed",
            Self::StillMember => "removed as direct member, but still a member another way",
            Self::AlreadyGone => "already gone",
            Self::NotRemoved => "NOT removed",
            Self::Unknown => "unknown",
        })
    }
}

/// A decision on a member.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct AccessReviewDecision {
    pub action: AccessReviewAction,
    pub reason: Option<String>,
    pub reviewer: AccessReviewPrincipal,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub time: OffsetDateTime,
}

/// A direct member of the group when the run started.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct AccessReviewMember {
    pub uuid: Uuid,
    pub spn: Option<String>,
    pub kind: AccessReviewMemberKind,
    /// An ordinary membership, added by an administrator.
    pub assigned: bool,
    /// The membership comes from the rule of the reviewed dynamic group.
    pub by_rule: bool,
    /// A time-bounded membership that starts at this time, if a start was set.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub valid_from: Option<OffsetDateTime>,
    /// A time-bounded membership that ends at this time.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub valid_until: Option<OffsetDateTime>,
    /// For a nested group, the number of its direct members.
    #[serde(default)]
    pub nested_members: Option<u32>,
    /// The nested groups that also make this entry a member. Removing it directly leaves it
    /// a member through them.
    #[serde(default)]
    pub also_through: Vec<AccessReviewPrincipal>,
    /// Why a removal would not (or, once closed, did not) take effect.
    #[serde(default)]
    pub blocker: Option<AccessReviewBlocker>,
    /// The decision that counts: the last one made. Once the run is closed, the last one whose
    /// reviewer could still decide by then.
    #[serde(default)]
    pub decision: Option<AccessReviewDecision>,
    /// Set once the run is closed, if the last decision did not count because its reviewer
    /// could not decide any more: disabled, deleted, no longer a reviewer, or with a conflict
    /// of interest.
    #[serde(default)]
    pub void_decision: Option<AccessReviewDecision>,
    /// Set once the run is closed.
    #[serde(default)]
    pub outcome: Option<AccessReviewOutcome>,
}

/// A run with its members.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct AccessReviewRun {
    #[serde(flatten)]
    pub summary: AccessReviewRunSummary,
    pub reviewers: Vec<AccessReviewPrincipal>,
    pub members: Vec<AccessReviewMember>,
    /// Direct members added after the run started. They were not reviewed or changed. Set
    /// once the run is closed.
    #[serde(default)]
    pub added_since_start: Option<u32>,
    /// Decisions that reached this server through replication after the run was closed, and
    /// were not applied.
    #[serde(default)]
    pub late_decisions: u32,
}

/// Decide on one member.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct AccessReviewMemberDecision {
    /// The uuid, spn or name of the member, as listed by the run.
    pub member: String,
    pub action: AccessReviewAction,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Decide on one or more members. All of the decisions are recorded, or none.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct AccessReviewDecisionRequest {
    pub decisions: Vec<AccessReviewMemberDecision>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_access_review_create_request_defaults() {
        let json = r#"{"name":"r","group":"g","reviewers":["alice"],"duration_secs":3600}"#;
        let req: AccessReviewCreateRequest =
            serde_json::from_str(json).expect("Failed to deserialise");
        // Doing nothing must never remove access unless the review says so.
        assert_eq!(req.undecided, AccessReviewAction::Keep);
        assert!(req.start.is_none() && req.repeat_secs.is_none());
    }

    #[test]
    fn test_access_review_unknown_values() {
        // Values added by a newer server must not break listing a run.
        assert_eq!(
            serde_json::from_str::<AccessReviewOutcome>("\"new\"").expect("outcome"),
            AccessReviewOutcome::Unknown
        );
        assert_eq!(
            serde_json::from_str::<AccessReviewBlocker>("\"new\"").expect("blocker"),
            AccessReviewBlocker::Unknown
        );
        assert_eq!(
            serde_json::from_str::<AccessReviewRunState>("\"new\"").expect("state"),
            AccessReviewRunState::Unknown
        );
    }
}
