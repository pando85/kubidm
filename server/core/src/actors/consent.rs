//! Kubidm: what the consent page shows, see `kubidmd_lib::idm::oauth2::consent`.

use super::QueryServerReadV1;
use kubidmd_lib::{
    idm::{
        oauth2::{consent::ConsentDetails, Oauth2Error},
        server::IdmServerTransaction,
    },
    prelude::*,
};
use std::collections::BTreeSet;
use url::Url;

impl QueryServerReadV1 {
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub async fn handle_oauth2_consent_details(
        &self,
        client_auth_info: ClientAuthInfo,
        client_id: &str,
        redirect_uri: &Url,
        granted: &BTreeSet<String>,
        eventid: Uuid,
    ) -> Result<ConsentDetails, Oauth2Error> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self
            .idms
            .proxy_read()
            .await
            .map_err(Oauth2Error::ServerError)?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))
            .map_err(Oauth2Error::ServerError)?;
        idms_prox_read.kubidm_oauth2_consent_details(&ident, client_id, redirect_uri, granted)
    }
}
