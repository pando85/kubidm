//! SCIM 2.0 wire types for provisioning to a SCIM service provider
//! ([RFC 7643](https://www.rfc-editor.org/rfc/rfc7643),
//! [RFC 7644](https://www.rfc-editor.org/rfc/rfc7644)).
//!
//! Unlike [crate::ScimEntry], resource ids are strings: a service provider assigns its own
//! ids, which are not necessarily UUIDs. The Kubidm entry UUID is carried in `externalId`.
//! Unknown attributes are ignored when parsing, so that responses of service providers that
//! return more than the core attributes are accepted.

use serde::{Deserialize, Deserializer, Serialize};

pub const SCIM_SCHEMA_LIST_RESPONSE: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const SCIM_SCHEMA_PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
pub const SCIM_SCHEMA_ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// The `type` of a group member that is a user.
pub const SCIM_MEMBER_TYPE_USER: &str = "User";
/// The `type` of a group member that is a group.
pub const SCIM_MEMBER_TYPE_GROUP: &str = "Group";

fn default_true() -> bool {
    true
}

/// An email address of a user.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ScimEmail {
    pub value: String,
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary: Option<bool>,
}

/// A user resource (`urn:ietf:params:scim:schemas:core:2.0:User`), core attributes only.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScimUserResource {
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub user_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<ScimEmail>,
    /// Absent means active.
    #[serde(default = "default_true")]
    pub active: bool,
}

impl ScimUserResource {
    pub fn new(user_name: String) -> Self {
        Self {
            schemas: vec![crate::constants::SCIM_SCHEMA_USER.to_string()],
            id: None,
            external_id: None,
            user_name,
            display_name: None,
            emails: Vec::new(),
            active: true,
        }
    }
}

/// A member of a group resource.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ScimMemberRef {
    /// The service provider's `id` of the member.
    pub value: String,
    #[serde(rename = "$ref", default, skip_serializing_if = "Option::is_none")]
    pub ref_: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    /// `User` or `Group`.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
}

/// A group resource (`urn:ietf:params:scim:schemas:core:2.0:Group`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScimGroupResource {
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub display_name: String,
    #[serde(default)]
    pub members: Vec<ScimMemberRef>,
}

impl ScimGroupResource {
    pub fn new(display_name: String) -> Self {
        Self {
            schemas: vec![crate::constants::SCIM_SCHEMA_GROUP.to_string()],
            id: None,
            external_id: None,
            display_name,
            members: Vec::new(),
        }
    }
}

/// A list response (RFC 7644 section 3.4.2).
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ScimListResponse<T> {
    #[serde(default)]
    pub schemas: Vec<String>,
    pub total_results: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub items_per_page: Option<u64>,
    #[serde(rename = "Resources", default = "Vec::new")]
    pub resources: Vec<T>,
}

impl<T> ScimListResponse<T> {
    /// A list response for `resources`, out of `total_results`, starting at the 1-based
    /// `start_index`.
    pub fn new(resources: Vec<T>, total_results: u64, start_index: u64) -> Self {
        Self {
            schemas: vec![SCIM_SCHEMA_LIST_RESPONSE.to_string()],
            total_results,
            start_index: Some(start_index),
            items_per_page: Some(resources.len() as u64),
            resources,
        }
    }
}

/// The operation of a PATCH operation.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ScimPatchOpKind {
    Add,
    Remove,
    Replace,
}

// Service providers and clients disagree on the case ("Add", "add"): RFC 7644 shows lower
// case, but the operation names are case-insensitive in practice.
impl<'de> Deserialize<'de> for ScimPatchOpKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let op = String::deserialize(deserializer)?;
        match op.to_ascii_lowercase().as_str() {
            "add" => Ok(Self::Add),
            "remove" => Ok(Self::Remove),
            "replace" => Ok(Self::Replace),
            _ => Err(serde::de::Error::custom(format!(
                "unknown PATCH operation {op:?}"
            ))),
        }
    }
}

/// One operation of a PATCH request.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ScimPatchOperation {
    pub op: ScimPatchOpKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<serde_json::Value>,
}

/// A PATCH request (RFC 7644 section 3.5.2).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct ScimPatchRequest {
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(rename = "Operations")]
    pub operations: Vec<ScimPatchOperation>,
}

impl ScimPatchRequest {
    pub fn new(operations: Vec<ScimPatchOperation>) -> Self {
        Self {
            schemas: vec![SCIM_SCHEMA_PATCH_OP.to_string()],
            operations,
        }
    }
}

/// An error response (RFC 7644 section 3.12).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScimErrorResponse {
    #[serde(default)]
    pub schemas: Vec<String>,
    /// The HTTP status code, as a string.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scim_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ScimErrorResponse {
    pub fn new(status: u16, scim_type: Option<&str>, detail: impl Into<String>) -> Self {
        Self {
            schemas: vec![SCIM_SCHEMA_ERROR.to_string()],
            status: status.to_string(),
            scim_type: scim_type.map(str::to_string),
            detail: Some(detail.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{RFC7643_GROUP, RFC7643_USER};

    #[test]
    fn parse_rfc7643_user_and_group() {
        let user: ScimUserResource =
            serde_json::from_str(RFC7643_USER).expect("Failed to parse RFC7643_USER");
        assert_eq!(
            user.id.as_deref(),
            Some("2819c223-7f76-453a-919d-413861904646")
        );
        assert_eq!(user.user_name, "bjensen@example.com");
        assert_eq!(user.emails.len(), 2);
        assert!(user.active);

        let group: ScimGroupResource =
            serde_json::from_str(RFC7643_GROUP).expect("Failed to parse RFC7643_GROUP");
        assert_eq!(group.display_name, "Tour Guides");
        assert_eq!(group.members.len(), 2);
    }

    #[test]
    fn user_serialisation_omits_unset_attributes() {
        let mut user = ScimUserResource::new("alice".to_string());
        user.external_id = Some("00000000-0000-0000-0000-000000000001".to_string());
        let json = serde_json::to_value(&user).expect("Failed to serialise");
        assert_eq!(
            json,
            serde_json::json!({
                "schemas": [crate::constants::SCIM_SCHEMA_USER],
                "externalId": "00000000-0000-0000-0000-000000000001",
                "userName": "alice",
                "active": true,
            })
        );
    }

    #[test]
    fn patch_request_round_trip_and_case() {
        let patch: ScimPatchRequest = serde_json::from_value(serde_json::json!({
            "schemas": [SCIM_SCHEMA_PATCH_OP],
            "Operations": [
                {"op": "Replace", "path": "active", "value": false},
                {"op": "remove", "path": "members[value eq \"abc\"]"},
            ]
        }))
        .expect("Failed to parse patch");
        assert_eq!(patch.operations[0].op, ScimPatchOpKind::Replace);
        assert_eq!(patch.operations[1].op, ScimPatchOpKind::Remove);
        let json = serde_json::to_value(&patch).expect("Failed to serialise");
        assert_eq!(json["Operations"][0]["op"], "replace");

        assert!(
            serde_json::from_value::<ScimPatchRequest>(serde_json::json!({
                "Operations": [{"op": "move"}]
            }))
            .is_err()
        );
    }

    #[test]
    fn list_response() {
        let list: ScimListResponse<ScimUserResource> = serde_json::from_value(serde_json::json!({
            "schemas": [SCIM_SCHEMA_LIST_RESPONSE],
            "totalResults": 0,
        }))
        .expect("Failed to parse list");
        assert!(list.resources.is_empty());
        let list = ScimListResponse::new(vec![ScimUserResource::new("a".to_string())], 3, 1);
        let json = serde_json::to_value(&list).expect("Failed to serialise");
        assert_eq!(json["totalResults"], 3);
        assert_eq!(json["Resources"][0]["userName"], "a");
    }
}
