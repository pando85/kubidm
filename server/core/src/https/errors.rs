//! Where we hide the error handling widgets
//!

use axum::{
    http::{header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};

use hyper::header::WWW_AUTHENTICATE;
use kubidm_proto::oauth2::ErrorResponse;
use kubidmd_lib::idm::oauth2::Oauth2Error;
use utoipa::ToSchema;

use kubidm_proto::internal::OperationError;

/// The web app's top level error type, this takes an `OperationError` and converts it into a HTTP response.
#[derive(Debug, ToSchema)]
pub enum WebError {
    /// Something went wrong when doing things.
    OperationError(OperationError),
    InternalServerError(String),
    #[schema(value_type=Object)]
    OAuth2(Oauth2Error),
}

impl From<OperationError> for WebError {
    fn from(inner: OperationError) -> Self {
        WebError::OperationError(inner)
    }
}

impl From<Oauth2Error> for WebError {
    fn from(inner: Oauth2Error) -> Self {
        WebError::OAuth2(inner)
    }
}

impl WebError {
    pub(crate) fn response_with_access_control_origin_header(self) -> Response {
        let mut res = self.into_response();
        res.headers_mut().insert(
            ACCESS_CONTROL_ALLOW_ORIGIN,
            #[allow(clippy::expect_used)]
            HeaderValue::from_str("*").expect("Header generation failed, this is weird."),
        );
        res
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        match self {
            WebError::OAuth2(error) => match error {
                Oauth2Error::AuthenticationRequired => (
                    StatusCode::UNAUTHORIZED,
                    [
                        (WWW_AUTHENTICATE, "Bearer"),
                        (ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                    ],
                )
                    .into_response(),
                Oauth2Error::InvalidToken => (
                    StatusCode::UNAUTHORIZED,
                    [
                        (WWW_AUTHENTICATE, "Bearer"),
                        (ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                    ],
                    Json(ErrorResponse {
                        error: error.to_string(),
                        ..Default::default()
                    }),
                )
                    .into_response(),
                _ => (
                    StatusCode::BAD_REQUEST,
                    [(ACCESS_CONTROL_ALLOW_ORIGIN, "*")],
                    Json(ErrorResponse {
                        error: error.to_string(),
                        ..Default::default()
                    }),
                )
                    .into_response(),
            },
            WebError::InternalServerError(inner) => {
                (StatusCode::INTERNAL_SERVER_ERROR, inner).into_response()
            }
            WebError::OperationError(OperationError::AttributeUniqueness(attrs)) => (
                StatusCode::CONFLICT,
                Json(serde_json::json!( {
                    "error" : "Attribute uniqueness error",
                    "conflicting_attributes": &attrs
                })),
            )
                .into_response(),
            WebError::OperationError(inner) => {
                let (code, headers) = match &inner {
                    OperationError::NotAuthenticated | OperationError::SessionExpired => {
                        // https://datatracker.ietf.org/doc/html/rfc7235#section-4.1
                        (
                            StatusCode::UNAUTHORIZED,
                            Some([("WWW-Authenticate", "Bearer"); 1]),
                        )
                    }
                    OperationError::SystemProtectedObject | OperationError::AccessDenied => {
                        (StatusCode::FORBIDDEN, None)
                    }
                    // Kubidm: the change is allowed by the access controls, but an enabled
                    // approval policy requires it to go through an approval request.
                    OperationError::AP0002ApprovalRequired => (StatusCode::FORBIDDEN, None),
                    // Kubidm: the request is understood, but the approval request it names
                    // can not be used in its current state.
                    OperationError::AP0003ApprovalNotUsable
                    | OperationError::AP0004ApprovalRequestOutdated
                    | OperationError::AP0005GroupMembersHeld(_) => (StatusCode::CONFLICT, None),
                    // Kubidm: access reviews.
                    OperationError::AR0001AccessReviewNotOpen => (StatusCode::CONFLICT, None),
                    OperationError::AR0002AccessReviewOwnMembership => {
                        (StatusCode::FORBIDDEN, None)
                    }

                    // Kubidm: whoever made the credential reset link could not make it now.
                    OperationError::CU0011IntentTokenRefused => (StatusCode::FORBIDDEN, None),

                    OperationError::NoMatchingEntries => (StatusCode::NOT_FOUND, None),
                    OperationError::PasswordQuality(_)
                    | OperationError::EmptyRequest
                    | OperationError::InvalidAttribute(_)
                    | OperationError::InvalidAttributeName(_)
                    | OperationError::SchemaViolation(_)
                    | OperationError::CU0003WebauthnUserNotVerified
                    | OperationError::VL0001ValueSshPublicKeyString => {
                        (StatusCode::BAD_REQUEST, None)
                    }
                    // Kubidm: the request can be understood, but its approval policy can
                    // never be satisfied for this requester.
                    OperationError::AP0001ApprovalQuorumUnreachable => {
                        (StatusCode::UNPROCESSABLE_ENTITY, None)
                    }
                    // Kubidm: a delegation request that is refused for what it asks for.
                    OperationError::DG0001DelegationUnknownTemplate
                    | OperationError::DG0002DelegationHighPrivilegeGroup
                    | OperationError::DG0003DelegationBuiltinGroup
                    | OperationError::DG0004DelegationNotAGroup
                    | OperationError::DG0005DelegationReceiverIsScope
                    | OperationError::DG0007DelegationScopeIsReceiver
                    | OperationError::DG0008DelegationInvalidFilter
                    | OperationError::DG0009DelegationEntryManaged
                    | OperationError::DG0010DelegationDynamicGroup
                    | OperationError::DG0011DelegationNotRevivable => {
                        (StatusCode::BAD_REQUEST, None)
                    }
                    OperationError::DG0006DelegationAlreadyExists => (StatusCode::CONFLICT, None),
                    // Kubidm: nothing is wrong with the request, this node can not serve it
                    // now: it is drained for maintenance, or too busy to start a transaction.
                    OperationError::MT0001NodeInMaintenance
                    | OperationError::DatabaseLockAcquisitionTimeout => {
                        (StatusCode::SERVICE_UNAVAILABLE, None)
                    }
                    _ => (StatusCode::INTERNAL_SERVER_ERROR, None),
                };

                match headers {
                    Some(headers) => (code, headers, Json(inner)).into_response(),
                    None => (code, Json(inner)).into_response(),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use kubidm_proto::attribute::Attribute;

    #[test]
    fn test_attributeuniqueness_error_response() {
        use super::*;
        use axum::response::IntoResponse;

        let err =
            WebError::OperationError(OperationError::AttributeUniqueness(vec![Attribute::Uuid]));
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn test_unavailable_error_responses() {
        use super::*;
        use axum::response::IntoResponse;

        for err in [
            OperationError::MT0001NodeInMaintenance,
            OperationError::DatabaseLockAcquisitionTimeout,
        ] {
            let response = WebError::OperationError(err).into_response();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    #[test]
    fn test_delegation_error_responses() {
        use super::*;
        use axum::response::IntoResponse;

        for err in [
            OperationError::DG0001DelegationUnknownTemplate,
            OperationError::DG0002DelegationHighPrivilegeGroup,
            OperationError::DG0003DelegationBuiltinGroup,
            OperationError::DG0004DelegationNotAGroup,
            OperationError::DG0005DelegationReceiverIsScope,
            OperationError::DG0007DelegationScopeIsReceiver,
            OperationError::DG0008DelegationInvalidFilter,
            OperationError::DG0009DelegationEntryManaged,
            OperationError::DG0010DelegationDynamicGroup,
            OperationError::DG0011DelegationNotRevivable,
        ] {
            let response = WebError::OperationError(err).into_response();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
        let response =
            WebError::OperationError(OperationError::DG0006DelegationAlreadyExists).into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[test]
    fn test_approval_quorum_unreachable_error_response() {
        use super::*;
        use axum::response::IntoResponse;

        let err = WebError::OperationError(OperationError::AP0001ApprovalQuorumUnreachable);
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[test]
    fn test_approval_required_error_response() {
        use super::*;
        use axum::response::IntoResponse;

        let err = WebError::OperationError(OperationError::AP0002ApprovalRequired);
        let response = err.into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_reset_link_refused_error_response() {
        use super::*;
        use axum::response::IntoResponse;

        let err = WebError::OperationError(OperationError::CU0011IntentTokenRefused);
        assert_eq!(err.into_response().status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_approval_not_usable_error_response() {
        use super::*;
        use axum::response::IntoResponse;

        for err in [
            OperationError::AP0003ApprovalNotUsable,
            OperationError::AP0004ApprovalRequestOutdated,
            OperationError::AP0005GroupMembersHeld(uuid::Uuid::nil()),
        ] {
            let response = WebError::OperationError(err).into_response();
            assert_eq!(response.status(), StatusCode::CONFLICT);
        }
    }

    #[test]
    fn test_access_review_error_responses() {
        use super::*;
        use axum::response::IntoResponse;

        for (error, status) in [
            (
                OperationError::AR0001AccessReviewNotOpen,
                StatusCode::CONFLICT,
            ),
            (
                OperationError::AR0002AccessReviewOwnMembership,
                StatusCode::FORBIDDEN,
            ),
        ] {
            let response = WebError::OperationError(error).into_response();
            assert_eq!(response.status(), status);
        }
    }
}
