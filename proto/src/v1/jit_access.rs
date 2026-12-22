//! Kubidm: just-in-time privileged access: temporary membership of a high privilege group,
//! through an approved request.

use super::ApprovalDecision;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use utoipa::ToSchema;
use uuid::Uuid;

/// Ask for temporary membership of a high privilege group, for the caller.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, ToSchema)]
pub struct JitAccessRequestCreate {
    /// The name, spn or uuid of the group.
    pub group: String,
    /// How long the membership should last, from its approval. Capped to the maximum of the
    /// group.
    pub duration_seconds: u32,
    /// Why the access is needed, for the approvers.
    pub justification: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum JitAccessStatus {
    /// Waiting for its approvers.
    Pending,
    /// Approved: the requester is a member of the group until `valid_until`.
    Active,
    /// Refused by its approvers.
    Rejected,
    /// Cancelled before it was approved, or ended because its policy was disabled.
    Cancelled,
    /// Not approved in time.
    Expired,
    /// The membership reached its end.
    Ended,
    /// The membership was revoked before its end.
    Revoked,
    /// The request can no longer be used, for example because its group was deleted.
    Invalid,
    /// A status this client does not know, sent by a newer server.
    #[serde(other)]
    Unknown,
}

impl std::fmt::Display for JitAccessStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Pending => "pending",
            Self::Active => "active",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Ended => "ended",
            Self::Revoked => "revoked",
            Self::Invalid => "invalid",
            Self::Unknown => "unknown",
        })
    }
}

/// A just-in-time access request, and the membership it grants once approved. Its `uuid` is
/// that of the approval request, for approving, rejecting and cancelling it.
#[derive(Debug, Serialize, Deserialize, Clone, ToSchema)]
pub struct JitAccess {
    pub uuid: Uuid,
    pub policy_name: Option<String>,
    /// `None` when the group was deleted.
    pub group: Option<Uuid>,
    pub group_spn: Option<String>,
    /// `None` when the requester was deleted.
    pub requester: Option<Uuid>,
    pub requester_spn: Option<String>,
    pub justification: String,
    /// The duration that is approved, already capped to the maximum of the group.
    pub duration_seconds: u32,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// When the request expires unless it is approved.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub request_expires_at: Option<OffsetDateTime>,
    pub status: JitAccessStatus,
    /// When the membership ends (exclusive), once it was approved.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub valid_until: Option<OffsetDateTime>,
    /// When the request or its membership was ended.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub ended_at: Option<OffsetDateTime>,
    pub decisions: Vec<ApprovalDecision>,
    pub required_decisions: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_jit_access_request_create() {
        let json = r#"{"group":"admins","duration_seconds":3600,"justification":"why"}"#;
        let request: JitAccessRequestCreate =
            serde_json::from_str(json).expect("Failed to deserialise");
        assert_eq!(request.duration_seconds, 3600);
    }

    #[test]
    fn test_jit_access_status_round_trip() {
        for status in [
            JitAccessStatus::Pending,
            JitAccessStatus::Active,
            JitAccessStatus::Rejected,
            JitAccessStatus::Cancelled,
            JitAccessStatus::Expired,
            JitAccessStatus::Ended,
            JitAccessStatus::Revoked,
            JitAccessStatus::Invalid,
        ] {
            let json = serde_json::to_string(&status).expect("Failed to serialise");
            assert_eq!(json, format!("\"{status}\""));
        }
        let status: JitAccessStatus =
            serde_json::from_str("\"later\"").expect("Failed to deserialise");
        assert_eq!(status, JitAccessStatus::Unknown);
    }
}
