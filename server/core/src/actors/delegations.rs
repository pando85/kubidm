//! Kubidm: delegations for the pages of the web interface. They are added and ended with
//! `handle_delegation_grant` and `handle_delegation_revoke`, as in the API.

use super::QueryServerReadV1;
use kubidm_proto::internal::OperationError;
use kubidmd_lib::{
    idm::server::IdmServerTransaction, prelude::*,
    server::directory::delegations::DirectoryDelegation,
};

impl QueryServerReadV1 {
    async fn read_delegations<T>(
        &self,
        client_auth_info: ClientAuthInfo,
        read: impl FnOnce(&mut QueryServerReadTransaction<'_>, &Identity) -> Result<T, OperationError>,
    ) -> Result<T, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        read(&mut idms_prox_read.qs_read, &ident)
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_delegations(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<Vec<DirectoryDelegation>, OperationError> {
        self.read_delegations(client_auth_info, |qs, ident| {
            qs.directory_delegations(ident)
        })
        .await
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_delegation(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        uuid: Uuid,
    ) -> Result<DirectoryDelegation, OperationError> {
        self.read_delegations(client_auth_info, |qs, ident| {
            qs.directory_delegation(ident, uuid)
        })
        .await
    }

    /// `None` if this account may not see delegations.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_delegations_of_group(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        group: Uuid,
    ) -> Result<Option<Vec<DirectoryDelegation>>, OperationError> {
        self.read_delegations(client_auth_info, |qs, ident| {
            qs.directory_delegations_of_group(ident, group)
        })
        .await
    }

    /// The group with this name, SPN or UUID, for a new delegation.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_delegation_group(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        name: &str,
    ) -> Result<Uuid, OperationError> {
        self.read_delegations(client_auth_info, |qs, ident| {
            qs.directory_delegation_group(ident, name)
        })
        .await
    }
}
