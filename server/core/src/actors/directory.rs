//! Kubidm: people, groups, OAuth2 clients, outside identity providers, SCIM targets, access rules and
//! sign-in policies for the pages of the web interface.

use super::QueryServerReadV1;
use kubidm_proto::internal::OperationError;
use kubidmd_lib::{
    idm::server::IdmServerTransaction,
    prelude::*,
    server::{
        directory::{
            access_rules::{DirectoryAccessRuleDetail, DirectoryAccessRuleList},
            federations::{DirectoryFederation, DirectoryFederationDetail, DirectoryPersonLink},
            oauth2::OAuth2ClientDetail,
            rules::DirectoryRule,
            scim_targets::DirectoryScimTarget,
            sign_in_policies::{
                DirectorySignInPolicy, DirectorySignInPolicyDetail, SignInPolicyNames,
            },
            DirectoryKind, DirectoryPage, DirectoryPosition, DirectoryRecord, DirectoryRef,
            DirectoryRow,
        },
        scim_provisioning::ScimTargetHealth,
    },
};
use std::collections::BTreeSet;
use time::OffsetDateTime;

pub(crate) struct DirectoryDetail {
    pub(crate) record: DirectoryRecord,
    /// Missing if the list is too long for the limits of the session.
    pub(crate) position: Option<DirectoryPosition>,
    /// Missing if the reader can't see the members.
    pub(crate) members: Option<DirectoryPage<DirectoryRef>>,
    /// On the page of a person: there is a group that the reader may add someone to.
    pub(crate) may_add_to_groups: bool,
    /// On the page of a person: the identity provider that signs them in. Missing if the reader can't
    /// see that.
    pub(crate) sign_in: Option<DirectoryPersonLink>,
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

/// Who may do what, and when.
pub(crate) struct DirectoryAccessRules {
    /// Those that the reader may see.
    pub(crate) list: DirectoryAccessRuleList,
    /// See [`DirectoryPage::may_see_more_unlocked`].
    pub(crate) may_see_more_unlocked: bool,
    pub(crate) now: OffsetDateTime,
}

/// What a sign-in to an app needs.
pub(crate) struct DirectorySignInPolicies {
    /// Those that the reader may see, by name.
    pub(crate) policies: Vec<DirectorySignInPolicy>,
    pub(crate) may_create: bool,
    /// See [`DirectoryPage::may_see_more_unlocked`].
    pub(crate) may_see_more_unlocked: bool,
}

/// The identity providers that sign people in to this server.
pub(crate) struct DirectoryFederations {
    /// Those that the reader may see, by name.
    pub(crate) federations: Vec<DirectoryFederation>,
    pub(crate) may_create: bool,
    /// See [`DirectoryPage::may_see_more_unlocked`].
    pub(crate) may_see_more_unlocked: bool,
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
        let sign_in = if kind == DirectoryKind::People {
            qs.directory_person_link(&ident, uuid)?
        } else {
            None
        };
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
            sign_in,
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

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_federations(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<DirectoryFederations, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let qs = &mut idms_prox_read.qs_read;
        Ok(DirectoryFederations {
            federations: qs.directory_federations(&ident)?,
            may_create: qs.directory_may_create_federation(&ident),
            may_see_more_unlocked: qs.federations_may_see_more_unlocked(&ident),
        })
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_federation(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        uuid: Uuid,
    ) -> Result<DirectoryFederationDetail, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_read.qs_read.directory_federation(&ident, uuid)
    }

    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_access_rules(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
    ) -> Result<DirectoryAccessRules, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let qs = &mut idms_prox_read.qs_read;
        Ok(DirectoryAccessRules {
            list: qs.directory_access_rules(&ident)?,
            may_see_more_unlocked: qs.access_rules_may_see_more_unlocked(&ident),
            now: OffsetDateTime::UNIX_EPOCH + ct,
        })
    }

    /// The rule, and the time to compare its conditions with.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_access_rule(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        uuid: Uuid,
    ) -> Result<(DirectoryAccessRuleDetail, OffsetDateTime), OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let rule = idms_prox_read.qs_read.directory_access_rule(&ident, uuid)?;
        Ok((rule, OffsetDateTime::UNIX_EPOCH + ct))
    }

    /// The policies, only those for `client` if there is one.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_sign_in_policies(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        client: Option<Uuid>,
    ) -> Result<DirectorySignInPolicies, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let qs = &mut idms_prox_read.qs_read;
        Ok(DirectorySignInPolicies {
            policies: qs.directory_sign_in_policies(&ident, client)?,
            may_create: qs.directory_may_create_sign_in_policy(&ident),
            may_see_more_unlocked: qs.sign_in_policies_may_see_more_unlocked(&ident),
        })
    }

    /// The policy, and the time to compare its time windows with.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_sign_in_policy(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        uuid: Uuid,
    ) -> Result<(DirectorySignInPolicyDetail, OffsetDateTime), OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        let policy = idms_prox_read
            .qs_read
            .directory_sign_in_policy(&ident, uuid)?;
        Ok((policy, OffsetDateTime::UNIX_EPOCH + ct))
    }

    /// The clients and groups with these names, for a new policy or for a change of `policy`.
    #[instrument(level = "info", skip_all, fields(uuid = ?eventid))]
    pub(crate) async fn handle_directory_sign_in_policy_names(
        &self,
        client_auth_info: ClientAuthInfo,
        eventid: Uuid,
        policy: Option<Uuid>,
        clients: &BTreeSet<String>,
        groups: &BTreeSet<String>,
    ) -> Result<SignInPolicyNames, OperationError> {
        let ct = duration_from_epoch_now();
        let mut idms_prox_read = self.idms.proxy_read().await?;
        let ident = idms_prox_read
            .validate_client_auth_info_to_ident(client_auth_info, ct)
            .inspect_err(|err| error!(?err, "Invalid identity"))?;
        idms_prox_read
            .qs_read
            .directory_sign_in_policy_names(&ident, policy, clients, groups)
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
