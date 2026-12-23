//! Kubidm: whether the signed in person wants the guide of the web interface, see
//! `kubidmd_lib::server::ui_guide`.

// The web interface that calls these comes in a change of its own, which removes this.
#![allow(dead_code)]

use super::{QueryServerReadV1, QueryServerWriteV1};
use kubidm_proto::internal::OperationError;
use kubidmd_lib::{idm::server::IdmServerTransaction, prelude::*};

impl QueryServerReadV1 {
    /// Whether this person turned the guide off. `None` if they did not and their account can't
    /// hold the choice now, for example because they are signed in as a service account, or so
    /// recently that this server has no record of it yet: then only the browser can.
    #[instrument(level = "debug", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_ui_guide_hidden(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<Option<bool>, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))
            .map(|ident| ident.ui_guide_hidden())
    }
}

impl QueryServerWriteV1 {
    /// Turn the guide off for this person, or on again, in every browser. An ordinary session is
    /// enough. Writes nothing if that is what they have.
    ///
    /// Fails with [`OperationError::AccessDenied`] if this server has no record of the session, also
    /// where `handle_ui_guide_hidden` returns `Some`, or if it is not a person's, and with
    /// [`OperationError::MT0001NodeInMaintenance`] on a drained node.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_ui_guide_set_hidden(
        &self,
        client_auth_info: ClientAuthInfo,
        hidden: bool,
        eventid: Uuid,
    ) -> Result<(), OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_write = self.idms.proxy_write(ct).await?;
        let ident = idms_prox_write
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        if idms_prox_write
            .qs_write
            .ui_guide_set_hidden(&ident, hidden)?
        {
            idms_prox_write.commit()
        } else {
            Ok(())
        }
    }
}
