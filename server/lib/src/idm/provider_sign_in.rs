//! Kubidm: sign in with the button of an outside identity provider, without a username.
//!
//! The login that starts with a username has an auth session from its first step, because the
//! account is known. Here nobody is known until the provider has answered, so the time in between
//! is kept as a pending sign-in:
//!
//! 1. The button starts one. It has the provider, the `state`, the PKCE verifier and the nonce, and
//!    nothing about any account. Its id is in the signed cookie of the browser, as the id of an auth
//!    session is. Another browser doesn't have it, and can't go on with this sign-in.
//! 2. The answers of the provider are verified as in the other login, by the same code.
//! 3. Only then the account is looked up: the one that is linked with this provider and this
//!    subject. There must be exactly one. Nothing is created or linked here.
//! 4. That account gets a normal auth session, which goes through its normal steps in one go, see
//!    `sign_in_linked_account`.
//!
//! A pending sign-in is taken out at every step, and only put back if the provider has to be asked
//! something else. So a `state` works once, and two answers can't use the same sign-in.

use crate::{
    audit::{AuditEvent, AuditEventType, AuditOutcome, AuditTarget, AuthMethod, TargetKind},
    idm::{
        account::Account,
        authentication::{AuthCredential, AuthState},
        authsession::{
            AuthSession, AuthSessionData, ProviderSignIn, ProviderSignInStep, VerifiedSubject,
            BAD_OAUTH2_ISSUER_MSG, BAD_OAUTH2_LINK_MSG, BAD_OAUTH2_PROVIDER_MSG,
            HIGH_PRIVILEGE_OAUTH2_TRUST_MSG,
        },
        event::{AuthEventStepInitProvider, AuthResult},
        server::IdmServerAuthTransaction,
    },
    prelude::*,
    utils::uuid_from_duration,
};
use kubidm_proto::v1::{AuthIssueSession, AuthMech};
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Mutex, MutexGuard, PoisonError},
};

/// What the browser is told when the provider knows the person and we let nobody in. It is the same
/// for every reason, so that it says nothing about our accounts. The audit log has the reason.
pub const PROVIDER_SIGN_IN_REFUSED: &str = "no sign-in for this account of the provider";

const AUDIT_NOT_LINKED: &str = "no account is linked with this subject";
const AUDIT_SEVERAL_LINKED: &str = "several accounts are linked with this subject";
const AUDIT_UNREADABLE: &str = "the linked account can't be read";

/// How many people can be at their provider at the same time, on one server. Each takes a few
/// kilobytes of memory.
const MAX_PENDING_SIGN_INS: usize = 4096;

/// The longest subject in an audit event. It is text of the provider.
const MAX_AUDIT_SUBJECT: usize = 256;

/// A provider that has a button on the login page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInProvider {
    pub uuid: Uuid,
    pub display_name: String,
}

/// Somebody who went to a provider with its button, and did not come back yet.
pub(crate) struct PendingSignIn {
    sign_in: ProviderSignIn,
    issue: AuthIssueSession,
    /// Where it was started from, see [`network_of`].
    network: Option<IpAddr>,
    started: Duration,
}

impl PendingSignIn {
    fn is_over(&self, ct: Duration) -> bool {
        ct.saturating_sub(self.started) >= Duration::from_secs(AUTH_SESSION_TIMEOUT)
    }
}

/// The pending sign-ins of this server. They are only in its memory, as auth sessions are.
#[derive(Default)]
pub(crate) struct PendingSignIns {
    // Never held over an await.
    by_session: Mutex<BTreeMap<Uuid, PendingSignIn>>,
}

impl PendingSignIns {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<Uuid, PendingSignIn>> {
        // Nothing here can be half done after a panic.
        self.by_session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// When there are too many, one is dropped for the new one: the oldest of the network that has
    /// the most. So whoever starts a lot of them pushes out their own, and everybody else can still
    /// sign in. A limit for each network would lock out offices behind one address instead.
    fn insert(&self, session_id: Uuid, sign_in: PendingSignIn) -> Result<(), OperationError> {
        let mut pending = self.lock();
        if pending.contains_key(&session_id) {
            return Err(OperationError::InvalidSessionState);
        }
        if pending.len() >= MAX_PENDING_SIGN_INS {
            if let Some(dropped) = next_to_drop(&pending) {
                warn!("Too many pending sign-ins with a provider, dropping one");
                pending.remove(&dropped);
            }
        }
        pending.insert(session_id, sign_in);
        Ok(())
    }

    /// Take it out, so that no other answer can use it. `None` if there is none, or if it is over.
    pub(crate) fn take(&self, session_id: Uuid, ct: Duration) -> Option<PendingSignIn> {
        self.lock()
            .remove(&session_id)
            .filter(|sign_in| !sign_in.is_over(ct))
    }

    pub(crate) fn expire(&self, ct: Duration) {
        self.lock().retain(|_, sign_in| !sign_in.is_over(ct));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().len()
    }
}

fn next_to_drop(pending: &BTreeMap<Uuid, PendingSignIn>) -> Option<Uuid> {
    let mut of_network: BTreeMap<Option<IpAddr>, usize> = BTreeMap::new();
    for sign_in in pending.values() {
        *of_network.entry(sign_in.network).or_default() += 1;
    }
    pending
        .iter()
        .max_by_key(|(_, sign_in)| {
            let count = of_network.get(&sign_in.network).copied();
            (count.unwrap_or_default(), Reverse(sign_in.started))
        })
        .map(|(session_id, _)| *session_id)
}

/// The address of a client. For IPv6 it is the /48 network: one client can have all of it, and with
/// smaller networks it would count as 65536 of them.
fn network_of(source: &Source) -> Option<IpAddr> {
    let ip = match source {
        Source::Internal => return None,
        Source::Https(ip) | Source::Ldaps(ip) => ip.to_canonical(),
    };
    Some(match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) & (u128::MAX << 80))),
    })
}

impl IdmServer {
    /// The providers that have a button on the login page: those with a display name. The page shows
    /// it to everybody, so an administrator has to choose to have one.
    pub fn sign_in_providers(&self) -> Vec<SignInProvider> {
        let mut providers: Vec<_> = self
            .oauth2_client_providers
            .read()
            .values()
            .filter_map(|provider| {
                Some(SignInProvider {
                    uuid: provider.uuid,
                    display_name: provider.display_name.clone()?,
                })
            })
            .collect();
        providers.sort_by(|a, b| (&a.display_name, a.uuid).cmp(&(&b.display_name, b.uuid)));
        providers
    }
}

impl IdmServerAuthTransaction<'_> {
    /// Send the browser to the provider. This looks at no account.
    pub(crate) fn start_provider_sign_in(
        &self,
        init: &AuthEventStepInitProvider,
        ct: Duration,
        client_auth_info: &ClientAuthInfo,
    ) -> Result<AuthResult, OperationError> {
        let sessionid = uuid_from_duration(ct, self.sid);

        // Only what the login page offers.
        let Some(provider) = self
            .oauth2_client_providers
            .get(&init.provider)
            .filter(|provider| provider.display_name.is_some())
        else {
            security_info!(provider = %init.provider, "there is no sign-in button for this provider");
            return Ok(AuthResult {
                sessionid,
                state: AuthState::Denied(BAD_OAUTH2_PROVIDER_MSG.to_string()),
            });
        };

        info!(provider = %provider.name, issue = ?init.issue, "Initiating a sign-in with a provider");

        let sign_in = ProviderSignIn::new(provider);
        let request = sign_in.start();
        self.pending_sign_ins.insert(
            sessionid,
            PendingSignIn {
                sign_in,
                issue: init.issue,
                network: network_of(&client_auth_info.source),
                started: ct,
            },
        )?;

        Ok(AuthResult {
            sessionid,
            state: AuthState::External(request),
        })
    }

    /// Verify an answer of the provider. `pending` was taken out of the map by the caller.
    pub(crate) fn continue_provider_sign_in(
        &mut self,
        mut pending: PendingSignIn,
        sessionid: Uuid,
        cred: &AuthCredential,
        ct: Duration,
        client_auth_info: ClientAuthInfo,
    ) -> Result<AuthResult, OperationError> {
        let denied = |reason: &str| {
            Ok(AuthResult {
                sessionid,
                state: AuthState::Denied(reason.to_string()),
            })
        };

        // The round trip can take minutes. The provider has to be there still, with its button.
        let has_button = self
            .oauth2_client_providers
            .get(&pending.sign_in.provider_id())
            .is_some_and(|provider| provider.display_name.is_some());
        if !has_button {
            self.audit_provider_failure(
                &pending.sign_in,
                BAD_OAUTH2_PROVIDER_MSG,
                None,
                ct,
                &client_auth_info.source,
            );
            return denied(BAD_OAUTH2_PROVIDER_MSG);
        }

        // Only a provider without an issuer needs this, and today none of them can have a button.
        if pending
            .sign_in
            .is_answer_of_another(cred, self.oauth2_client_providers.values())
        {
            self.audit_provider_failure(
                &pending.sign_in,
                BAD_OAUTH2_ISSUER_MSG,
                None,
                ct,
                &client_auth_info.source,
            );
            return denied(BAD_OAUTH2_ISSUER_MSG);
        }

        match pending.sign_in.validate(cred, ct) {
            ProviderSignInStep::External(request) => {
                self.pending_sign_ins.insert(sessionid, pending)?;
                Ok(AuthResult {
                    sessionid,
                    state: AuthState::External(request),
                })
            }
            // The answer itself is bad, so there is no account that this could tell about.
            ProviderSignInStep::Denied(reason) => {
                security_info!(%reason, "Sign-in with a provider denied");
                self.audit_provider_failure(
                    &pending.sign_in,
                    reason,
                    None,
                    ct,
                    &client_auth_info.source,
                );
                denied(reason)
            }
            ProviderSignInStep::Verified(subject) => {
                match self.sign_in_linked_account(&pending, subject, ct, client_auth_info)? {
                    Some(state) => Ok(AuthResult { sessionid, state }),
                    None => denied(PROVIDER_SIGN_IN_REFUSED),
                }
            }
        }
    }

    /// Sign in the account that is linked with this subject. `None` if nobody is let in: the caller
    /// must not see why, only the audit log does.
    ///
    /// What applies to every login applies here, and is enforced in the same places:
    ///
    /// - The account is within its valid time: [`AuthSession::new`], and again in
    ///   `to_userauthtoken`.
    /// - A high privilege account never signs in through a provider: [`AuthSession::new`], which
    ///   then offers no such method.
    /// - Account policy: the session has the policy of the account, which sets how long it lasts.
    /// - The session can read only, as after every login through a provider: `issue_uat`.
    /// - Sign-in policies: when an application is opened, on the session that is made here.
    /// - Maintenance, when no session can be recorded: the caller of `auth`, at every step.
    /// - Audit: below, and `audit_auth_success` for a success.
    fn sign_in_linked_account(
        &mut self,
        pending: &PendingSignIn,
        subject: Box<VerifiedSubject>,
        ct: Duration,
        client_auth_info: ClientAuthInfo,
    ) -> Result<Option<AuthState>, OperationError> {
        let provider_id = pending.sign_in.provider_id();
        let source = client_auth_info.source.clone();

        // The database doesn't keep two accounts from having the same link, so count them. Accounts
        // that can't sign in count too: an administrator has to sort out which one is meant.
        let entries = self.qs_read.internal_search(filter!(f_and!([
            f_eq(Attribute::Class, EntryClass::OAuth2Account.into()),
            f_eq(
                Attribute::OAuth2AccountProvider,
                PartialValue::Refer(provider_id)
            ),
            f_eq(
                Attribute::OAuth2AccountUniqueUserSub,
                PartialValue::new_utf8s(subject.subject())
            )
        ])))?;
        let entry = match entries.as_slice() {
            [entry] => entry,
            entries => {
                let reason = if entries.is_empty() {
                    AUDIT_NOT_LINKED
                } else {
                    AUDIT_SEVERAL_LINKED
                };
                security_info!(%reason, "Sign-in with a provider denied");
                self.audit_provider_failure(&pending.sign_in, reason, Some(&subject), ct, &source);
                return Ok(None);
            }
        };

        let Ok((account, account_policy)) =
            Account::try_from_entry_with_policy(entry.as_ref(), &mut self.qs_read).inspect_err(
                |err| error!(?err, uuid = %entry.get_uuid(), "invalid linked account"),
            )
        else {
            self.audit_provider_failure(
                &pending.sign_in,
                AUDIT_UNREADABLE,
                Some(&subject),
                ct,
                &source,
            );
            return Ok(None);
        };

        let uuid = account.uuid;
        let spn = account.spn().to_string();
        let is_high_privilege = account.is_high_privilege();
        let refused = |reason: &str| {
            security_info!(%reason, %uuid, "Sign-in with a provider denied");
            let mut event = AuditEvent::account_auth(
                AuditEventType::AuthFailed,
                AuditOutcome::Failure,
                ct,
                uuid,
                spn.as_str(),
                &source,
            )
            .with_reason(reason);
            event.details_mut().auth_method = Some(AuthMethod::OAuth2Trust);
            self.audit_tx.emit(event);
            Ok(None)
        };

        // The search already says so. Here it doesn't depend on how the database compares text.
        let is_linked = account
            .oauth2_client_provider()
            .is_some_and(|link| link.provider == provider_id && link.user_sub == subject.subject());
        if !is_linked {
            return refused(BAD_OAUTH2_LINK_MSG);
        }

        let key_object = self.qs_read.get_domain_key_object_handle()?;
        let (session, state) = AuthSession::new(
            AuthSessionData {
                account,
                account_policy,
                issue: pending.issue,
                webauthn: self.webauthn,
                ct,
                client_auth_info,
                oauth2_client_provider: self.oauth2_client_providers.get(&provider_id),
            },
            // Not privileged.
            false,
            key_object,
        );
        let Some(mut session) = session else {
            return match state {
                AuthState::Denied(reason) => refused(&reason),
                _ => Err(OperationError::InvalidAuthState(
                    "no session, and no reason".to_string(),
                )),
            };
        };

        // The only method that a provider can answer for. There is no soft lock to look at: it is
        // for passwords.
        match session.start_session(&AuthMech::OAuth2Trust)? {
            AuthState::External(_) => {}
            AuthState::Denied(_) if is_high_privilege => {
                return refused(HIGH_PRIVILEGE_OAUTH2_TRUST_MSG);
            }
            AuthState::Denied(reason) => return refused(&reason),
            _ => {
                return Err(OperationError::InvalidAuthState(
                    "unexpected step of a provider sign-in".to_string(),
                ));
            }
        }

        // The session compares provider and subject once more with the link of its own account. It
        // writes the audit event of a denial itself.
        let state = session.validate_creds(
            &AuthCredential::OAuth2VerifiedSubject(subject),
            ct,
            &self.async_tx,
            &self.audit_tx,
            self.webauthn,
            self.qs_read.pw_badlist(),
        )?;
        if let AuthState::Success(..) = state {
            self.audit_auth_success(&session, ct);
            Ok(Some(state))
        } else {
            Ok(None)
        }
    }

    /// A failure without one account that it is about.
    fn audit_provider_failure(
        &self,
        sign_in: &ProviderSignIn,
        reason: &'static str,
        subject: Option<&VerifiedSubject>,
        ct: Duration,
        source: &Source,
    ) {
        let mut event = AuditEvent::new(AuditEventType::AuthFailed, AuditOutcome::Failure, ct)
            .with_target(AuditTarget::new(
                TargetKind::Entry,
                sign_in.provider_id(),
                sign_in.provider_name(),
            ))
            .with_reason(reason)
            .with_fallback_source(source);
        let details = event.details_mut();
        details.auth_method = Some(AuthMethod::OAuth2Trust);
        // An administrator needs it to link the account.
        if let Some(subject) = subject {
            details.extra.insert(
                "subject".to_string(),
                subject.subject().chars().take(MAX_AUDIT_SUBJECT).collect(),
            );
        }
        self.audit_tx.emit(event);
    }
}

#[cfg(test)]
#[path = "provider_sign_in_tests.rs"]
mod tests;
