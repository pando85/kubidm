//! Kubidm: access reviews, see `kubidmd_lib::server::access_review`.

use super::apidocs::response_schema::{ApiResponseWithout200, DefaultApiResponse};
use super::errors::WebError;
use super::middleware::KOpId;
use super::ServerState;
use crate::https::extractors::VerifiedClientInformation;
use axum::extract::{Path, State};
use axum::{Extension, Json};
use kubidm_proto::v1::{
    AccessReview, AccessReviewCreateRequest, AccessReviewDecisionRequest, AccessReviewRun,
    AccessReviewRunSummary,
};
use kubidmd_lib::prelude::*;

/// List the access reviews with their runs. Reserved to `idm_access_review_admins`.
#[utoipa::path(
    get,
    path = "/v1/access_review/definition",
    responses(
        (status = 200, description = "Ok", body=Vec<AccessReview>, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    security(("token_jwt" = [])),
    tag = "access_review",
    operation_id = "access_review_list"
)]
pub(crate) async fn access_review_list(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> Result<Json<Vec<AccessReview>>, WebError> {
    state
        .qe_r_ref
        .handle_access_review_list(client_auth_info, kopid.eventid)
        .await
        .map(Json::from)
        .map_err(WebError::from)
}

/// Define an access review of a group. Returns its uuid. Reserved to
/// `idm_access_review_admins` who may remove members of the group.
#[utoipa::path(
    post,
    path = "/v1/access_review/definition",
    responses(
        (status = 200, description = "Ok", body=Uuid, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    request_body=AccessReviewCreateRequest,
    security(("token_jwt" = [])),
    tag = "access_review",
    operation_id = "access_review_create"
)]
pub(crate) async fn access_review_create(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Json(request): Json<AccessReviewCreateRequest>,
) -> Result<Json<Uuid>, WebError> {
    state
        .qe_w_ref
        .handle_access_review_create(client_auth_info, request, kopid.eventid)
        .await
        .map(Json::from)
        .map_err(WebError::from)
}

/// Get an access review, by name or uuid. Reserved to `idm_access_review_admins`.
#[utoipa::path(
    get,
    path = "/v1/access_review/definition/{id}",
    responses(
        (status = 200, description = "Ok", body=AccessReview, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    security(("token_jwt" = [])),
    tag = "access_review",
    operation_id = "access_review_get"
)]
pub(crate) async fn access_review_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(id): Path<String>,
) -> Result<Json<AccessReview>, WebError> {
    state
        .qe_r_ref
        .handle_access_review_get(client_auth_info, id, kopid.eventid)
        .await
        .map(Json::from)
        .map_err(WebError::from)
}

/// Delete an access review, by name or uuid, and cancel its open run. Finished runs are kept.
#[utoipa::path(
    delete,
    path = "/v1/access_review/definition/{id}",
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "access_review",
    operation_id = "access_review_delete"
)]
pub(crate) async fn access_review_delete(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(id): Path<String>,
) -> Result<Json<()>, WebError> {
    state
        .qe_w_ref
        .handle_access_review_delete(client_auth_info, id, kopid.eventid)
        .await
        .map(Json::from)
        .map_err(WebError::from)
}

/// List the access review runs the caller reviews, or all of them for
/// `idm_access_review_admins`.
#[utoipa::path(
    get,
    path = "/v1/access_review/run",
    responses(
        (status = 200, description = "Ok", body=Vec<AccessReviewRunSummary>, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    security(("token_jwt" = [])),
    tag = "access_review",
    operation_id = "access_review_run_list"
)]
pub(crate) async fn access_review_run_list(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> Result<Json<Vec<AccessReviewRunSummary>>, WebError> {
    state
        .qe_r_ref
        .handle_access_review_run_list(client_auth_info, kopid.eventid)
        .await
        .map(Json::from)
        .map_err(WebError::from)
}

/// Get an access review run with its members and decisions.
#[utoipa::path(
    get,
    path = "/v1/access_review/run/{uuid}",
    responses(
        (status = 200, description = "Ok", body=AccessReviewRun, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    security(("token_jwt" = [])),
    tag = "access_review",
    operation_id = "access_review_run_get"
)]
pub(crate) async fn access_review_run_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(run): Path<Uuid>,
) -> Result<Json<AccessReviewRun>, WebError> {
    state
        .qe_r_ref
        .handle_access_review_run_get(client_auth_info, run, kopid.eventid)
        .await
        .map(Json::from)
        .map_err(WebError::from)
}

/// Decide to keep or remove members, as a reviewer of the run. Reviewers can not decide on
/// their own membership.
#[utoipa::path(
    post,
    path = "/v1/access_review/run/{uuid}/_decision",
    responses(
        DefaultApiResponse,
    ),
    request_body=AccessReviewDecisionRequest,
    security(("token_jwt" = [])),
    tag = "access_review",
    operation_id = "access_review_run_decision"
)]
pub(crate) async fn access_review_run_decision(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(run): Path<Uuid>,
    Json(request): Json<AccessReviewDecisionRequest>,
) -> Result<Json<()>, WebError> {
    state
        .qe_w_ref
        .handle_access_review_decide(client_auth_info, run, request, kopid.eventid)
        .await
        .map(Json::from)
        .map_err(WebError::from)
}

/// Cancel an open access review run. No member is removed.
#[utoipa::path(
    post,
    path = "/v1/access_review/run/{uuid}/_cancel",
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "access_review",
    operation_id = "access_review_run_cancel"
)]
pub(crate) async fn access_review_run_cancel(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(run): Path<Uuid>,
) -> Result<Json<()>, WebError> {
    state
        .qe_w_ref
        .handle_access_review_run_cancel(client_auth_info, run, kopid.eventid)
        .await
        .map(Json::from)
        .map_err(WebError::from)
}
