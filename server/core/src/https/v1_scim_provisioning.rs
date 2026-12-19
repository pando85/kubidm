//! Kubidm: outbound SCIM provisioning target management.
//!
//! Targets are generic entries (class `scim_provisioning_target`), managed through the
//! generic REST handlers so that the access controls
//! (`idm_acp_scim_provisioning_target_manage`) decide every operation. The bearer token is
//! write-only: it is set through `_bearer_token` and is never returned by any route.

use super::apidocs::response_schema::{ApiResponseWithout200, DefaultApiResponse};
use super::errors::WebError;
use super::middleware::KOpId;
use super::v1::{
    json_rest_event_delete_id, json_rest_event_delete_id_attr, json_rest_event_get,
    json_rest_event_get_id, json_rest_event_get_id_attr, json_rest_event_post,
    json_rest_event_post_id_attr, json_rest_event_put_attr,
};
use super::ServerState;

use crate::https::extractors::VerifiedClientInformation;
use axum::extract::{Path, State};
use axum::{Extension, Json};
use kubidm_proto::v1::Entry as ProtoEntry;
use kubidmd_lib::prelude::*;

fn scim_target_filter() -> Filter<FilterInvalid> {
    filter_all!(f_eq(
        Attribute::Class,
        EntryClass::ScimProvisioningTarget.into()
    ))
}

#[utoipa::path(
    get,
    path = "/v1/scim_target",
    responses(
        (status = 200, description = "Ok", content_type=APPLICATION_JSON, body=Vec<ProtoEntry>),
        ApiResponseWithout200,
    ),
    security(("token_jwt" = [])),
    tag = "scim_target",
    operation_id = "scim_target_get"
)]
/// List the outbound SCIM provisioning targets
pub(crate) async fn scim_target_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> Result<Json<Vec<ProtoEntry>>, WebError> {
    json_rest_event_get(state, None, scim_target_filter(), kopid, client_auth_info).await
}

#[utoipa::path(
    post,
    path = "/v1/scim_target",
    request_body=ProtoEntry,
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "scim_target",
    operation_id = "scim_target_post"
)]
/// Create an outbound SCIM provisioning target
pub(crate) async fn scim_target_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Json(obj): Json<ProtoEntry>,
) -> Result<Json<()>, WebError> {
    let classes = vec![
        EntryClass::ScimProvisioningTarget.to_string(),
        EntryClass::Object.to_string(),
    ];
    json_rest_event_post(state, classes, obj, kopid, client_auth_info).await
}

#[utoipa::path(
    get,
    path = "/v1/scim_target/{id}",
    responses(
        (status = 200, description = "Ok", content_type=APPLICATION_JSON, body=Option<ProtoEntry>),
        ApiResponseWithout200,
    ),
    security(("token_jwt" = [])),
    tag = "scim_target",
    operation_id = "scim_target_id_get"
)]
/// Get an outbound SCIM provisioning target, with its status
pub(crate) async fn scim_target_id_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(id): Path<String>,
) -> Result<Json<Option<ProtoEntry>>, WebError> {
    json_rest_event_get_id(
        state,
        id,
        scim_target_filter(),
        None,
        kopid,
        client_auth_info,
    )
    .await
}

#[utoipa::path(
    delete,
    path = "/v1/scim_target/{id}",
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "scim_target",
    operation_id = "scim_target_id_delete"
)]
/// Delete an outbound SCIM provisioning target. Nothing is removed from the target system.
pub(crate) async fn scim_target_id_delete(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(id): Path<String>,
) -> Result<Json<()>, WebError> {
    json_rest_event_delete_id(state, id, scim_target_filter(), kopid, client_auth_info).await
}

#[utoipa::path(
    get,
    path = "/v1/scim_target/{id}/_attr/{attr}",
    responses(
        (status = 200, description = "Ok", body=Option<Vec<String>>, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    security(("token_jwt" = [])),
    tag = "scim_target",
    operation_id = "scim_target_id_attr_get"
)]
/// Get an attribute of an outbound SCIM provisioning target
pub(crate) async fn scim_target_id_attr_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((id, attr)): Path<(String, String)>,
) -> Result<Json<Option<Vec<String>>>, WebError> {
    json_rest_event_get_id_attr(
        state,
        id,
        attr,
        scim_target_filter(),
        kopid,
        client_auth_info,
    )
    .await
}

#[utoipa::path(
    put,
    path = "/v1/scim_target/{id}/_attr/{attr}",
    request_body=Vec<String>,
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "scim_target",
    operation_id = "scim_target_id_attr_put"
)]
/// Set (replace) an attribute of an outbound SCIM provisioning target
pub(crate) async fn scim_target_id_attr_put(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((id, attr)): Path<(String, String)>,
    Json(values): Json<Vec<String>>,
) -> Result<Json<()>, WebError> {
    json_rest_event_put_attr(
        state,
        id,
        attr,
        scim_target_filter(),
        values,
        kopid,
        client_auth_info,
    )
    .await
}

#[utoipa::path(
    post,
    path = "/v1/scim_target/{id}/_attr/{attr}",
    request_body=Vec<String>,
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "scim_target",
    operation_id = "scim_target_id_attr_post"
)]
/// Add values to an attribute of an outbound SCIM provisioning target
pub(crate) async fn scim_target_id_attr_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((id, attr)): Path<(String, String)>,
    Json(values): Json<Vec<String>>,
) -> Result<Json<()>, WebError> {
    json_rest_event_post_id_attr(
        state,
        id,
        attr,
        scim_target_filter(),
        values,
        kopid,
        client_auth_info,
    )
    .await
}

#[utoipa::path(
    delete,
    path = "/v1/scim_target/{id}/_attr/{attr}",
    request_body=Option<Vec<String>>,
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "scim_target",
    operation_id = "scim_target_id_attr_delete"
)]
/// Remove values (or, without a body, every value) of an attribute of an outbound SCIM
/// provisioning target
pub(crate) async fn scim_target_id_attr_delete(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path((id, attr)): Path<(String, String)>,
    values: Option<Json<Vec<String>>>,
) -> Result<Json<()>, WebError> {
    let values = values.map(|v| v.0);
    json_rest_event_delete_id_attr(
        state,
        id,
        attr,
        scim_target_filter(),
        values,
        kopid,
        client_auth_info,
    )
    .await
}

#[utoipa::path(
    put,
    path = "/v1/scim_target/{id}/_bearer_token",
    request_body=String,
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "scim_target",
    operation_id = "scim_target_id_bearer_token_put"
)]
/// Set the static bearer token presented to an outbound SCIM provisioning target. The
/// token is write-only: no route returns it.
pub(crate) async fn scim_target_id_bearer_token_put(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(id): Path<String>,
    Json(token): Json<String>,
) -> Result<Json<()>, WebError> {
    state
        .qe_w_ref
        .handle_scim_target_set_bearer_token(client_auth_info, id, Some(token), kopid.eventid)
        .await
        .map(Json::from)
        .map_err(WebError::from)
}

#[utoipa::path(
    delete,
    path = "/v1/scim_target/{id}/_bearer_token",
    responses(
        DefaultApiResponse,
    ),
    security(("token_jwt" = [])),
    tag = "scim_target",
    operation_id = "scim_target_id_bearer_token_delete"
)]
/// Remove the bearer token of an outbound SCIM provisioning target
pub(crate) async fn scim_target_id_bearer_token_delete(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Path(id): Path<String>,
) -> Result<Json<()>, WebError> {
    state
        .qe_w_ref
        .handle_scim_target_set_bearer_token(client_auth_info, id, None, kopid.eventid)
        .await
        .map(Json::from)
        .map_err(WebError::from)
}
