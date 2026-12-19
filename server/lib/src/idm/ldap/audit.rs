//! Kubidm: the audit events of LDAP binds. Anonymous binds are not reported: clients
//! make them for every unauthenticated search, and the server falls back to one after a
//! failed bind.

use std::time::Duration;

use super::{LdapBindTarget, LdapBoundToken, LdapSession};
use crate::audit::{
    AuditActor, AuditDetails, AuditEvent, AuditEventType, AuditOutcome, AuditTarget, AuthMethod,
    TargetKind,
};
use crate::idm::server::IdmServerAuthTransaction;
use crate::prelude::*;

fn target_method(target: &LdapBindTarget) -> AuthMethod {
    match target {
        LdapBindTarget::Account(_) => AuthMethod::UnixPassword,
        LdapBindTarget::ApiToken => AuthMethod::ApiToken,
        LdapBindTarget::Application(..) => AuthMethod::ApplicationPassword,
    }
}

/// The account a bind authenticated, its session and its method.
fn bound_actor(token: &LdapBoundToken) -> AuditActor {
    let (uuid, method) = match &token.effective_session {
        LdapSession::UnixBind(uuid) => (*uuid, Some(AuthMethod::UnixPassword)),
        LdapSession::ApplicationPasswordBind(_, uuid) => {
            (*uuid, Some(AuthMethod::ApplicationPassword))
        }
        LdapSession::ApiToken(token) => (token.account_id, Some(AuthMethod::ApiToken)),
        // A session token of the web or CLI, used as a bind password.
        LdapSession::UserAuthToken(uat) => (uat.uuid, None),
    };
    let actor = AuditActor::account(crate::audit::ActorKind::Account, uuid, token.spn.as_str())
        .with_session(token.session_id);
    match method {
        Some(method) => actor.with_auth_method(method),
        None => actor,
    }
}

/// A fixed reason for a bind that failed with `err`.
fn failure_reason(err: &OperationError) -> &'static str {
    match err {
        OperationError::NoMatchingEntries => "unknown bind dn or account",
        OperationError::NotAuthenticated | OperationError::SessionExpired => "invalid token",
        _ => "bind error",
    }
}

/// Report the result of a bind to `target` (`None` when the bind dn was not understood).
pub(super) fn audit_bind(
    idm_auth: &IdmServerAuthTransaction<'_>,
    target: Option<&LdapBindTarget>,
    result: Result<&Option<LdapBoundToken>, &OperationError>,
    ct: Duration,
) {
    if matches!(target, Some(LdapBindTarget::Account(uuid)) if *uuid == UUID_ANONYMOUS) {
        return;
    }

    let event = match result {
        Ok(Some(token)) => {
            let actor = bound_actor(token);
            let target = AuditTarget {
                kind: TargetKind::Account,
                uuid: Some(actor.uuid),
                name: Some(token.spn.clone()),
            };
            AuditEvent::new(AuditEventType::LdapBind, AuditOutcome::Success, ct)
                .with_actor(actor)
                .with_target(target)
        }
        Ok(None) | Err(_) => {
            let reason = match result {
                Err(err) => failure_reason(err),
                _ => "invalid credentials or account not valid",
            };
            let mut event = AuditEvent::new(AuditEventType::LdapBind, AuditOutcome::Failure, ct)
                .with_reason(reason);
            if let Some(target) = target {
                event = event.with_details(AuditDetails {
                    auth_method: Some(target_method(target)),
                    auth_strength: target_method(target).strength(),
                    ..Default::default()
                });
                if let LdapBindTarget::Account(uuid) | LdapBindTarget::Application(_, uuid) = target
                {
                    event = event.with_target(AuditTarget {
                        kind: TargetKind::Account,
                        uuid: Some(*uuid),
                        name: None,
                    });
                }
            }
            event
        }
    };
    idm_auth.audit_tx.emit(event);
}
