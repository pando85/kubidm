//! Kubidm: the audit events of the OAuth2 token endpoint and of consent.
//!
//! The events only carry the session id, the client, the account, the scopes, the grant
//! type and the expiry: never a token, a code or a key id, so they do not depend on the
//! format of the tokens.

use std::collections::BTreeSet;
use std::time::Duration;

use time::OffsetDateTime;

use super::{
    get_client_auth, AccessTokenRequest, AccessTokenResponse, GrantTypeReq, Oauth2Error, Oauth2RS,
};
use crate::audit::{
    AuditActor, AuditDetails, AuditEvent, AuditEventType, AuditOutcome, AuditTarget, TargetKind,
};
use crate::idm::server::IdmServerProxyWriteTransaction;
use crate::prelude::*;

pub(super) const GRANT_AUTHORIZATION_CODE: &str = "authorization_code";
pub(super) const GRANT_CLIENT_CREDENTIALS: &str = "client_credentials";
pub(super) const GRANT_REFRESH_TOKEN: &str = "refresh_token";
pub(super) const GRANT_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";

fn grant_type_name(grant_type: &GrantTypeReq) -> &'static str {
    match grant_type {
        GrantTypeReq::AuthorizationCode { .. } => GRANT_AUTHORIZATION_CODE,
        GrantTypeReq::ClientCredentials { .. } => GRANT_CLIENT_CREDENTIALS,
        GrantTypeReq::RefreshToken { .. } => GRANT_REFRESH_TOKEN,
        GrantTypeReq::TokenExchange { .. } => GRANT_TOKEN_EXCHANGE,
        GrantTypeReq::DeviceCode { .. } => GRANT_DEVICE_CODE,
    }
}

fn client_target(o2rs: &Oauth2RS) -> AuditTarget {
    AuditTarget::new(TargetKind::OAuth2Client, o2rs.uuid, o2rs.name.as_str())
}

fn token_details(
    o2rs: &Oauth2RS,
    scopes: &BTreeSet<String>,
    session_id: Uuid,
    grant_type: &str,
    expires_at: OffsetDateTime,
) -> AuditDetails {
    let mut details = AuditDetails {
        session_id: Some(session_id),
        client_id: Some(o2rs.name.clone()),
        grant_type: Some(grant_type.to_string()),
        scopes: Some(scopes.clone()),
        expires_at: Some(expires_at),
        ..Default::default()
    };
    details
        .extra
        .insert("client_uuid".to_string(), o2rs.uuid.to_string());
    details
}

/// The consent of `ident` to `scopes` of `o2rs`.
pub(super) fn consent_event(
    ident: &Identity,
    o2rs: &Oauth2RS,
    scopes: &BTreeSet<String>,
    ct: Duration,
) -> AuditEvent {
    let mut details = AuditDetails {
        client_id: Some(o2rs.name.clone()),
        scopes: Some(scopes.clone()),
        ..Default::default()
    };
    details
        .extra
        .insert("client_uuid".to_string(), o2rs.uuid.to_string());
    AuditEvent::new(
        AuditEventType::OAuth2ConsentGranted,
        AuditOutcome::Success,
        ct,
    )
    .with_ident(ident)
    .with_target(client_target(o2rs))
    .with_details(details)
}

impl IdmServerProxyWriteTransaction<'_> {
    /// Report the access token issued (or refreshed) to `account` for `o2rs`, once the
    /// transaction commits.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn audit_oauth2_token<VALID, STATE>(
        &mut self,
        o2rs: &Oauth2RS,
        account: &Entry<VALID, STATE>,
        scopes: &BTreeSet<String>,
        session_id: Uuid,
        grant_type: &str,
        expires_at: OffsetDateTime,
        ct: Duration,
    ) {
        let event_type = if grant_type == GRANT_REFRESH_TOKEN {
            AuditEventType::OAuth2TokenRefreshed
        } else {
            AuditEventType::OAuth2TokenIssued
        };
        let event = AuditEvent::new(event_type, AuditOutcome::Success, ct)
            .with_actor(AuditActor::of_entry(account).with_session(session_id))
            .with_target(client_target(o2rs))
            .with_details(token_details(
                o2rs, scopes, session_id, grant_type, expires_at,
            ));
        self.qs_write.audit_on_commit(event);
    }

    /// Report the access token issued to the client `o2rs` itself (client credentials
    /// grant), once the transaction commits.
    pub(super) fn audit_oauth2_client_token(
        &mut self,
        o2rs: &Oauth2RS,
        scopes: &BTreeSet<String>,
        session_id: Uuid,
        expires_at: OffsetDateTime,
        ct: Duration,
    ) {
        let event = AuditEvent::new(AuditEventType::OAuth2TokenIssued, AuditOutcome::Success, ct)
            .with_target(client_target(o2rs))
            .with_details(token_details(
                o2rs,
                scopes,
                session_id,
                GRANT_CLIENT_CREDENTIALS,
                expires_at,
            ));
        self.qs_write.audit_on_commit(event);
    }

    /// Kubidm: report now a token request that `result` refused. The client is only
    /// named when it is a known client; the reason is the OAuth2 error code. A device
    /// code poll that is still pending is not a refusal.
    pub fn audit_oauth2_token_result(
        &self,
        client_auth_info: &ClientAuthInfo,
        token_req: &AccessTokenRequest,
        result: &Result<AccessTokenResponse, Oauth2Error>,
        ct: Duration,
    ) {
        let Err(err) = result else {
            return;
        };
        if matches!(
            err,
            Oauth2Error::AuthorizationPending | Oauth2Error::SlowDown
        ) {
            return;
        }
        let o2rs = get_client_auth(client_auth_info, &token_req.client_post_auth)
            .ok()
            .and_then(|client_auth| self.oauth2rs.inner.rs_set_get(&client_auth.client_id));
        let mut event =
            AuditEvent::new(AuditEventType::OAuth2TokenDenied, AuditOutcome::Denied, ct)
                .with_reason(err.as_ref());
        let details = event.details_mut();
        details.grant_type = Some(grant_type_name(&token_req.grant_type).to_string());
        if let Some(o2rs) = o2rs {
            details.client_id = Some(o2rs.name.clone());
            details
                .extra
                .insert("client_uuid".to_string(), o2rs.uuid.to_string());
            event = event.with_target(client_target(o2rs));
        }
        self.qs_write.audit().emit(event);
    }
}
