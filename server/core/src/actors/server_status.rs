//! Kubidm: whether the caller may see the state of this server.

use super::QueryServerReadV1;
use kubidm_proto::internal::OperationError;
use kubidmd_lib::{idm::server::IdmServerTransaction, prelude::*};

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
}
