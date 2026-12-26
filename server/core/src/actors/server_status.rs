//! Kubidm: whether the caller may see the state of this server, and what the page about it reads from
//! the directory.

use super::QueryServerReadV1;
use kubidm_proto::internal::OperationError;
use kubidmd_lib::{
    idm::server::IdmServerTransaction, prelude::*, server::scim_provisioning::ScimTargetHealth,
};

/// For the page about this server.
pub(crate) struct OperatedServer {
    pub(crate) uuid: Uuid,
    /// Those that the caller may see, which needs another right.
    pub(crate) scim: Vec<ScimTargetHealth>,
}

impl QueryServerReadV1 {
    /// The uuid of this server, or `AccessDenied` for whoever does not operate it.
    #[instrument(level = "debug", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_operated_server(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<Uuid, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_read.qs_read.operated_server(&ident)
    }

    /// The same with the SCIM targets, which only the directory knows about.
    #[instrument(level = "debug", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_server_page(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<OperatedServer, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        Ok(OperatedServer {
            uuid: idms_prox_read.qs_read.operated_server(&ident)?,
            scim: idms_prox_read.qs_read.scim_target_health(&ident)?,
        })
    }
}
