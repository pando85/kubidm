//! Kubidm: people and groups for the pages of the web interface.

use super::QueryServerReadV1;
use kubidm_proto::internal::OperationError;
use kubidmd_lib::{
    idm::server::IdmServerTransaction,
    prelude::*,
    server::directory::{
        DirectoryKind, DirectoryPage, DirectoryPosition, DirectoryRecord, DirectoryRef,
        DirectoryRow,
    },
};

pub(crate) struct DirectoryDetail {
    pub(crate) record: DirectoryRecord,
    /// Missing if the list is too long for the limits of the session.
    pub(crate) position: Option<DirectoryPosition>,
    /// Missing if the reader can't see the members.
    pub(crate) members: Option<DirectoryPage<DirectoryRef>>,
}

impl QueryServerReadV1 {
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_list(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        kind: DirectoryKind,
        query: &str,
        page: usize,
        size: usize,
    ) -> Result<DirectoryPage<DirectoryRow>, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_read
            .qs_read
            .directory_list(&ident, kind, query, page, size)
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_may_create(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        kind: DirectoryKind,
    ) -> Result<bool, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        Ok(idms_prox_read.qs_read.directory_may_create(&ident, kind))
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_detail(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        kind: DirectoryKind,
        uuid: Uuid,
        page: usize,
        size: usize,
    ) -> Result<DirectoryDetail, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let qs = &mut idms_prox_read.qs_read;
        let record = qs.directory_record(&ident, kind, uuid)?;
        let position = match qs.directory_position(&ident, kind, uuid) {
            Err(OperationError::ResourceLimit) => None,
            position => position?,
        };
        let members = record
            .members
            .as_ref()
            .filter(|_| kind == DirectoryKind::Groups)
            .map(|members| qs.directory_members(&ident, members, page, size))
            .transpose()?;
        Ok(DirectoryDetail {
            record,
            position,
            members,
        })
    }
}
