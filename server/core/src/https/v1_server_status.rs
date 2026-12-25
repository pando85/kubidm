//! Kubidm: the state of this server for the people who operate it, see `crate::server_status`.
//!
//! Every handler first asks whether the caller operates the server.

use super::apidocs::response_schema::ApiResponseWithout200;
use super::errors::WebError;
use super::middleware::KOpId;
use super::ServerState;
use crate::https::extractors::VerifiedClientInformation;
use axum::extract::State;
use axum::{Extension, Json};
use kubidm_proto::v1::{ServerAuditStatus, ServerBackupStatus, ServerReplicationStatus};
use kubidmd_lib::prelude::*;
use kubidmd_lib::status::tracker_now;

/// The scheduled backups of the server that answers, and its WAL archive. Reserved to
/// `domain_admins`.
#[utoipa::path(
    get,
    path = "/v1/server_status/backup",
    responses(
        (status = 200, description = "Ok", body=ServerBackupStatus, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    security(("token_jwt" = [])),
    tag = "server_status",
    operation_id = "server_status_backup"
)]
pub(crate) async fn server_status_backup(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> Result<Json<ServerBackupStatus>, WebError> {
    let server_uuid = state
        .qe_r_ref
        .handle_operated_server(client_auth_info, kopid.eventid)
        .await?;
    Ok(Json(
        state
            .server_status
            .backup(server_uuid, duration_from_epoch_now()),
    ))
}

/// The audit sinks of the server that answers. Reserved to `domain_admins`.
#[utoipa::path(
    get,
    path = "/v1/server_status/audit",
    responses(
        (status = 200, description = "Ok", body=ServerAuditStatus, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    security(("token_jwt" = [])),
    tag = "server_status",
    operation_id = "server_status_audit"
)]
pub(crate) async fn server_status_audit(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> Result<Json<ServerAuditStatus>, WebError> {
    let server_uuid = state
        .qe_r_ref
        .handle_operated_server(client_auth_info, kopid.eventid)
        .await?;
    Ok(Json(
        state
            .server_status
            .audit(server_uuid, duration_from_epoch_now()),
    ))
}

/// Replication as the server that answers sees it. Reserved to `domain_admins`.
#[utoipa::path(
    get,
    path = "/v1/server_status/replication",
    responses(
        (status = 200, description = "Ok", body=ServerReplicationStatus, content_type=APPLICATION_JSON),
        ApiResponseWithout200,
    ),
    security(("token_jwt" = [])),
    tag = "server_status",
    operation_id = "server_status_replication"
)]
pub(crate) async fn server_status_replication(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> Result<Json<ServerReplicationStatus>, WebError> {
    let server_uuid = state
        .qe_r_ref
        .handle_operated_server(client_auth_info, kopid.eventid)
        .await?;
    Ok(Json(state.server_status.replication(
        server_uuid,
        duration_from_epoch_now(),
        tracker_now(),
    )))
}
