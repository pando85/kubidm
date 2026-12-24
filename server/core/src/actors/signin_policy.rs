//! Kubidm: the authorise request of the web UI, see `kubidmd_lib::idm::signin_policy`.

use super::QueryServerReadV1;
use kubidmd_lib::{
    idm::{
        oauth2::{AuthorisationRequest, AuthorisationRequestContext, Oauth2Error},
        server::IdmServerTransaction,
        signin_policy::ExplainedAuthorisation,
    },
    prelude::*,
};

impl QueryServerReadV1 {
    /// Decides as `handle_oauth2_authorise` does, which the JSON API uses, and also returns why the
    /// sign-in policies stopped the person. Only for a page that this person sees.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_oauth2_authorise_explained(
        &self,
        client_auth_info: ClientAuthInfo,
        auth_req: &AuthorisationRequest,
        auth_req_ctx: &AuthorisationRequestContext,
        eventid: Uuid,
    ) -> ExplainedAuthorisation {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = match self.idms.proxy_read().await {
            Ok(idms_prox_read) => idms_prox_read,
            Err(err) => {
                return ExplainedAuthorisation {
                    answer: Err(Oauth2Error::ServerError(err)),
                    cause: None,
                }
            }
        };
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))
            .ok();
        idms_prox_read.kubidm_explain_oauth2_authorisation(
            ident.as_ref(),
            auth_req,
            auth_req_ctx,
            ct,
        )
    }
}
