//! The `acr` and `amr` claims of an ID token: how the person authenticated the session that the
//! token belongs to.
//!
//! They come from the stored session, each time an ID token is issued, so nothing is added to the
//! authorisation code or to any other token. `acr` is the strongest of [`ACR_VALUES`] that a
//! sign-in policy, or the `acr_values` of the client, would accept for the session. `amr` holds
//! the registered method names (RFC 8176, and `pop` of the OpenID Connect EAP ACR Values).
//!
//! The claims must never say more than the server knows. Without a session that a person signed
//! in with, both are left out.

use super::{session_strength, SignInFacts, ACR_VALUES};
use crate::idm::oauth2::Oauth2RS;
use crate::prelude::*;
use crate::value::{AuthType, CredentialType};

const CLAIM_ACR: &str = "acr";
const CLAIM_AMR: &str = "amr";

/// The `acr_values_supported` of the discovery document, weakest first.
pub(crate) fn acr_values_supported() -> Vec<String> {
    ACR_VALUES
        .iter()
        .map(|(acr, _)| (*acr).to_string())
        .collect()
}

/// The strongest `acr` value that a session of this strength meets.
fn strongest_acr(strength: CredentialType) -> Option<&'static str> {
    ACR_VALUES
        .iter()
        .rev()
        .find(|(_, minimum)| SignInFacts::strength_meets(strength, *minimum))
        .map(|(acr, _)| *acr)
}

/// The `amr` values of a sign-in, empty if the server does not know the methods.
fn method_references(auth_type: AuthType) -> &'static [&'static str] {
    match auth_type {
        // The other provider authenticated the person, in a way that only it knows.
        AuthType::Anonymous | AuthType::OAuth2Trust => &[],
        AuthType::Password | AuthType::GeneratedPassword => &["pwd"],
        AuthType::PasswordTotp => &["pwd", "otp", "mfa"],
        // `otp` stands for the HOTP and TOTP algorithms, which a backup code is not.
        AuthType::PasswordBackupCode => &["pwd", "mfa"],
        // Without attestation the key may be in software: `pop` leaves that open, while `hwk`
        // would claim hardware.
        AuthType::PasswordSecurityKey => &["pwd", "pop", "user", "mfa"],
        // The authenticator must verify the person, so a passkey is two factors.
        AuthType::Passkey => &["pop", "user", "mfa"],
        AuthType::AttestedPasskey => &["hwk", "user", "mfa"],
    }
}

/// How the person authenticated, for an ID token. A claim that is `None` is left out.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct SignInClaims {
    pub(crate) acr: Option<String>,
    pub(crate) amr: Option<Vec<String>>,
}

impl SignInClaims {
    /// The claims for a token that `client` gets for `account`, which authorised it with the
    /// session `parent_session_id`.
    ///
    /// A claim that an administrator defined for the client under the same name stays as it is,
    /// for every account: the client may rely on its values, and a token can't hold both.
    pub(crate) fn new(
        client: &Oauth2RS,
        account: &EntrySealedCommitted,
        parent_session_id: Option<Uuid>,
    ) -> Self {
        let SignInClaims { acr, amr } = parent_session_id
            .map(|session_id| Self::of_session(account, session_id))
            .unwrap_or_default();
        SignInClaims {
            acr: acr.filter(|_| !client.has_custom_claim(CLAIM_ACR)),
            amr: amr.filter(|_| !client.has_custom_claim(CLAIM_AMR)),
        }
    }

    /// No claims for a session that is not recorded on the account: it has not replicated yet, or
    /// it stands for an API token or a client certificate. None for a service account either.
    fn of_session(account: &EntrySealedCommitted, session_id: Uuid) -> Self {
        if account.attribute_equality(Attribute::Class, &EntryClass::ServiceAccount.into()) {
            return Self::default();
        }
        account
            .get_ava_as_session_map(Attribute::UserAuthTokenSession)
            .and_then(|sessions| sessions.get(&session_id))
            .map(|session| Self::of_sign_in(session.type_))
            .unwrap_or_default()
    }

    fn of_sign_in(auth_type: AuthType) -> Self {
        let methods = method_references(auth_type);
        SignInClaims {
            acr: session_strength(auth_type)
                .and_then(strongest_acr)
                .map(str::to_string),
            amr: (!methods.is_empty())
                .then(|| methods.iter().map(|method| (*method).to_string()).collect()),
        }
    }
}

#[cfg(test)]
mod tests {
    use time::OffsetDateTime;

    use super::*;
    use crate::value::{Session, SessionState};

    const SESSION: Uuid = uuid!("5b2f6a3c-0c1e-4d5e-9a6f-1f0c7a7b2d11");

    /// testperson1 with the session [`SESSION`], which signed in with `auth_type`.
    fn account(auth_type: AuthType) -> EntryInitNew {
        let mut account = E_TESTPERSON_1.clone();
        account.add_ava(
            Attribute::UserAuthTokenSession,
            Value::Session(
                SESSION,
                Session {
                    label: "label".to_string(),
                    state: SessionState::NeverExpires,
                    issued_at: OffsetDateTime::UNIX_EPOCH,
                    issued_by: IdentityId::Internal(UUID_SYSTEM),
                    cred_id: Uuid::new_v4(),
                    scope: SessionScope::PrivilegeCapable,
                    type_: auth_type,
                    ext_metadata: Default::default(),
                },
            ),
        );
        account
    }

    #[test]
    fn only_a_known_sign_in_of_a_person_has_claims() {
        let person = account(AuthType::Password).into_sealed_committed();
        assert_eq!(
            SignInClaims::of_session(&person, SESSION),
            SignInClaims {
                acr: Some("urn:kubidm:acr:any".to_string()),
                amr: Some(vec!["pwd".to_string()]),
            }
        );
        // As for a client certificate, which stands for the session with its own UUID.
        assert_eq!(
            SignInClaims::of_session(&person, Uuid::new_v4()),
            SignInClaims::default()
        );

        // A service account that signed in with its generated password.
        let mut service_account = account(AuthType::GeneratedPassword);
        service_account.add_ava(Attribute::Class, EntryClass::ServiceAccount.to_value());
        assert_eq!(
            SignInClaims::of_session(&service_account.into_sealed_committed(), SESSION),
            SignInClaims::default()
        );

        let anonymous = account(AuthType::Anonymous).into_sealed_committed();
        assert_eq!(
            SignInClaims::of_session(&anonymous, SESSION),
            SignInClaims::default()
        );
    }
}
