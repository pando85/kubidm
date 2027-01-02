//! Kubidm: people, groups, OAuth2 clients and SCIM targets for the pages of the web interface.

use super::QueryServerReadV1;
use kubidm_proto::internal::OperationError;
use kubidmd_lib::{
    idm::server::IdmServerTransaction,
    prelude::*,
    server::{
        directory::{
            oauth2::OAuth2ClientDetail, rules::DirectoryRule, scim_targets::DirectoryScimTarget,
            DirectoryKind, DirectoryPage, DirectoryPosition, DirectoryRecord, DirectoryRef,
            DirectoryRow,
        },
        scim_provisioning::ScimTargetHealth,
    },
};
use time::OffsetDateTime;

pub(crate) struct DirectoryDetail {
    pub(crate) record: DirectoryRecord,
    /// Missing if the list is too long for the limits of the session.
    pub(crate) position: Option<DirectoryPosition>,
    /// Missing if the reader can't see the members.
    pub(crate) members: Option<DirectoryPage<DirectoryRef>>,
    /// On the page of a person: there is a group that the reader may add someone to.
    pub(crate) may_add_to_groups: bool,
    /// Of a dynamic group.
    pub(crate) rule: Option<DirectoryRule>,
    pub(crate) now: OffsetDateTime,
}

pub(crate) struct DirectoryClient {
    pub(crate) record: DirectoryRecord,
    pub(crate) client: OAuth2ClientDetail,
    /// Missing if the list is too long for the limits of the session.
    pub(crate) position: Option<DirectoryPosition>,
}

/// The systems that get people and groups from here.
pub(crate) struct DirectoryScimTargets {
    /// Those that the reader may see, by name.
    pub(crate) targets: Vec<ScimTargetHealth>,
    pub(crate) may_create: bool,
    /// See [`DirectoryPage::may_see_more_unlocked`].
    pub(crate) may_see_more_unlocked: bool,
    pub(crate) now: OffsetDateTime,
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

    /// For the page of an entry that is not there, or that this account can't see: see
    /// [`DirectoryPage::may_see_more_unlocked`]. `None` is for SCIM targets.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_may_see_more_unlocked(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        kind: Option<DirectoryKind>,
    ) -> Result<bool, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let qs = &idms_prox_read.qs_read;
        Ok(match kind {
            Some(kind) => qs.directory_may_see_more_unlocked(&ident, kind),
            None => qs.scim_targets_may_see_more_unlocked(&ident),
        })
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
        let may_add_to_groups =
            kind == DirectoryKind::People && qs.directory_may_add_to_groups(&ident)?;
        let rule = if kind == DirectoryKind::Groups && record.dynamic {
            qs.directory_rule(&ident, uuid)?
        } else {
            None
        };
        Ok(DirectoryDetail {
            record,
            position,
            members,
            may_add_to_groups,
            rule,
            now: OffsetDateTime::UNIX_EPOCH + ct,
        })
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_client(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        uuid: Uuid,
    ) -> Result<DirectoryClient, OperationError> {
        const KIND: DirectoryKind = DirectoryKind::Clients;
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let qs = &mut idms_prox_read.qs_read;
        Ok(DirectoryClient {
            record: qs.directory_record(&ident, KIND, uuid)?,
            client: qs.directory_oauth2_client(&ident, uuid)?,
            position: match qs.directory_position(&ident, KIND, uuid) {
                Err(OperationError::ResourceLimit) => None,
                position => position?,
            },
        })
    }

    /// The group with this name, SPN or UUID, for the scopes of a new OAuth2 client.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_client_group(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        name: &str,
    ) -> Result<Uuid, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_read.qs_read.directory_client_group(&ident, name)
    }

    /// Whether this account may make some group with a rule.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_may_create_rule(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<bool, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        Ok(idms_prox_read.qs_read.directory_may_create_rule(&ident))
    }

    /// The group with this name, SPN or UUID, for the rule of a dynamic group.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_rule_group(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        name: &str,
    ) -> Result<Uuid, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_read.qs_read.directory_rule_group(&ident, name)
    }

    /// The secret of an OAuth2 client, if this account may read it. Don't log the answer.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_client_secret(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        uuid: Uuid,
    ) -> Result<String, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_read
            .qs_read
            .directory_oauth2_client_secret(&ident, uuid)
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_scim_targets(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<DirectoryScimTargets, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let qs = &mut idms_prox_read.qs_read;
        Ok(DirectoryScimTargets {
            targets: qs.scim_target_health(&ident)?,
            may_create: qs.directory_may_create_scim_target(&ident),
            may_see_more_unlocked: qs.scim_targets_may_see_more_unlocked(&ident),
            now: OffsetDateTime::UNIX_EPOCH + ct,
        })
    }

    /// The target, and the time to compare its last run with.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_scim_target(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        uuid: Uuid,
    ) -> Result<(DirectoryScimTarget, OffsetDateTime), OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let target = idms_prox_read.qs_read.directory_scim_target(&ident, uuid)?;
        Ok((target, OffsetDateTime::UNIX_EPOCH + ct))
    }

    /// The entry with this name, SPN or UUID, for a change that then checks what the reader may do.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_uuid(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        name: &str,
    ) -> Result<Uuid, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        match idms_prox_read.qs_read.name_to_uuid(name) {
            // Something that can't be a name.
            Err(OperationError::InvalidValueState) => Err(OperationError::NoMatchingEntries),
            found => found,
        }
    }
}
