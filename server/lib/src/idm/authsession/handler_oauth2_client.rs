use super::{
    CredState, BAD_AUTH_TYPE_MSG, BAD_OAUTH2_CSRF_STATE_MSG, BAD_OAUTH2_ID_TOKEN_MSG,
    BAD_OAUTH2_ISSUER_MSG, BAD_OAUTH2_SESSION_MSG, BAD_OAUTH2_SUBJECT_MSG, OAUTH2_REFUSED_MSG,
};
use crate::{
    idm::{
        account::OAuth2AccountCredential,
        authentication::{AuthCredential, AuthExternal},
        oauth2::PkceS256Secret,
        oauth2_client::{OAuth2ClientProvider, OAuth2SubjectVerifier},
        oauth2_client_id_token::{
            parse_id_token, verify_id_token, IdTokenError, IdTokenExpectations,
        },
    },
    prelude::*,
    utils,
    value::{AuthType, SessionExtMetadata},
};
use compact_jwt::{Jwk, JwsCompact};
use kubidm_proto::{
    oauth2::{
        AccessTokenIntrospectRequest, AccessTokenRequest, AccessTokenResponse,
        AuthorisationRequest, AuthorisationRequestOidc, GrantTypeReq, ResponseType,
    },
    oauth2_federation::OAuth2ClientIntrospectResponse,
};
use std::{collections::BTreeSet, fmt};

#[derive(Clone)]
enum SessionState {
    Init,
    AccessTokenRequested,
    /// Kubidm: waiting for the provider's JWKS to verify the `id_token`.
    /// `jwks_refreshed` is set once a refresh of the JWKS was requested.
    IdTokenUnverified {
        id_token: Box<JwsCompact>,
        access_expires_at: Duration,
        access_token: String,
        refresh_token: Option<String>,
        jwks_refreshed: bool,
    },
    AccessTokenUnverified {
        access_expires_at: Duration,
        access_token: String,
        refresh_token: Option<String>,
        /// Kubidm: the subject of the `id_token`, if there was one. The access token has to
        /// belong to the same.
        id_token_sub: Option<String>,
    },
    Finished,
    /// Kubidm: as `Finished`, of a login that began without an account. The provider said who it
    /// is, and [`ProviderSignIn`] takes it from here.
    Identified(Box<VerifiedSubject>),
}

/// Kubidm: the account that a login was started for, as the provider knows it.
#[derive(Clone)]
struct LinkedUser {
    user_id: String,
    user_sub: String,
    cred_id: Uuid,
}

#[derive(Clone)]
pub struct CredHandlerOAuth2Client {
    // For logging - this is the trust provider we are using.
    provider_id: Uuid,
    provider_name: String,

    // The users ID as the remote trust provider knows them.
    // Kubidm: `None` if the login started with the button of the provider. Then nobody is known
    // until the provider has answered, and this handler alone never reports a success.
    user: Option<LinkedUser>,

    user_sub_verifier: OAuth2SubjectVerifier,

    request_scopes: BTreeSet<String>,
    client_id: String,
    client_basic_secret: String,
    client_redirect_url: Url,
    authorisation_endpoint: Url,
    token_endpoint: Url,
    issuer: Option<Url>,
    pkce_secret: PkceS256Secret,
    csrf_state: String,
    // Kubidm: the OIDC nonce, which the id_token must carry.
    nonce: String,

    session_state: SessionState,
}

impl fmt::Debug for CredHandlerOAuth2Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredHandlerOauth2Trust")
            .field("provider_id", &self.provider_id)
            .field("provider_name", &self.provider_name)
            .field("user_id", &self.user.as_ref().map(|user| &user.user_id))
            .field("client_id", &self.client_id)
            .field("authorisation_endpoint", &self.authorisation_endpoint)
            .field("token_endpoint", &self.token_endpoint)
            .finish()
    }
}

impl CredHandlerOAuth2Client {
    pub fn new(
        client_provider: &OAuth2ClientProvider,
        client_user_cred: &OAuth2AccountCredential,
    ) -> Self {
        Self::for_user(
            client_provider,
            Some(LinkedUser {
                user_id: client_user_cred.user_id.to_string(),
                user_sub: client_user_cred.user_sub.to_string(),
                cred_id: client_user_cred.cred_id,
            }),
        )
    }

    fn for_user(client_provider: &OAuth2ClientProvider, user: Option<LinkedUser>) -> Self {
        let pkce_secret = PkceS256Secret::default();
        let csrf_state = utils::password_from_random();
        let nonce = utils::password_from_random();

        // Kubidm: an id_token is only issued for the `openid` scope.
        let mut request_scopes = client_provider.request_scopes.clone();
        if matches!(
            client_provider.user_sub_verifier,
            OAuth2SubjectVerifier::OidcIdToken { .. }
        ) {
            request_scopes.insert("openid".to_string());
        }

        CredHandlerOAuth2Client {
            provider_id: client_provider.uuid,
            provider_name: client_provider.name.clone(),
            request_scopes,
            user,
            client_id: client_provider.client_id.clone(),
            client_basic_secret: client_provider.client_basic_secret.clone(),
            client_redirect_url: client_provider.client_redirect_uri.clone(),
            authorisation_endpoint: client_provider.authorisation_endpoint.clone(),
            token_endpoint: client_provider.token_endpoint.clone(),
            issuer: client_provider.issuer.clone(),
            pkce_secret,
            csrf_state,
            nonce,
            user_sub_verifier: client_provider.user_sub_verifier.clone(),
            session_state: SessionState::Init,
        }
    }

    /// Kubidm: the provider and the account link (subject and credential id) this login
    /// was started with, to check that they still hold at each step.
    pub(super) fn provider_id(&self) -> Uuid {
        self.provider_id
    }

    /// Kubidm: whether `link` is still the account link this login was started with.
    pub(super) fn is_same_link(&self, link: &OAuth2AccountCredential) -> bool {
        link.provider == self.provider_id
            && self
                .user
                .as_ref()
                .is_some_and(|user| link.user_sub == user.user_sub && link.cred_id == user.cred_id)
    }

    /// Kubidm: whether the answer comes from another one of `providers`. The handler doesn't know
    /// the others, so whoever calls [`Self::validate`] has to ask this first.
    ///
    /// This is for a provider without an issuer, which is an upstream `OAuth2Client` entry: it can't
    /// have one. With an issuer, `validate` compares it. Without, an unknown `iss` proves nothing, and
    /// the sign-in has to go on working after a migration. So only an answer that is clearly from
    /// another provider counts.
    pub(super) fn is_answer_of_another<'a>(
        &self,
        cred: &AuthCredential,
        mut providers: impl Iterator<Item = &'a OAuth2ClientProvider>,
    ) -> bool {
        let AuthCredential::OAuth2AuthorisationResponse {
            state,
            iss: Some(iss),
            ..
        } = cred
        else {
            return false;
        };
        // Without our state, `validate` refuses it anyway.
        if self.issuer.is_some() || !self.is_our_state(state.as_deref()) {
            return false;
        }

        // Two providers can have one login host: two realms, or the same provider that was added again
        // as a federation. Then we can't tell them apart. The issuer can be on a host that is shared
        // too, so if it is known, only the whole issuer counts.
        let own_origin = self.authorisation_endpoint.origin();
        let other = Url::parse(iss)
            .ok()
            .filter(|iss| iss.origin() != own_origin)
            .and_then(|iss| {
                providers.find(|provider| {
                    let origin = provider.authorisation_endpoint.origin();
                    provider.uuid != self.provider_id
                        && origin != own_origin
                        && match &provider.issuer {
                            Some(issuer) => {
                                let [iss, issuer] = [iss.as_str(), issuer.as_str()]
                                    .map(|url| url.strip_suffix('/').unwrap_or(url));
                                iss == issuer
                            }
                            None => iss.origin() == origin,
                        }
                })
            });

        // `?`: this is text from outside, so a line break in it stays one line in the log.
        let iss: String = iss.chars().take(256).collect();
        if let Some(other) = other {
            error!(provider = %self.provider_name, other = %other.name, ?iss, "the authorisation response is from another provider, refusing to proceed");
            true
        } else {
            warn!(provider = %self.provider_name, ?iss, "the authorisation response names an issuer, but this provider has no oauth2_issuer to compare it with. Only an oauth2_federation can have one: add the provider as a federation to have this checked");
            false
        }
    }

    /// Kubidm: the subject that the provider has to name, if it is known.
    fn user_sub(&self) -> Option<&str> {
        self.user.as_ref().map(|user| user.user_sub.as_str())
    }

    pub fn start_auth_request(&self) -> (Url, AuthorisationRequest) {
        let pkce_request = self.pkce_secret.to_request();

        (
            self.authorisation_endpoint.clone(),
            AuthorisationRequest {
                redirect_uri: self.client_redirect_url.clone(),
                response_type: ResponseType::Code,
                response_mode: None,
                client_id: self.client_id.clone(),
                state: Some(self.csrf_state.clone()),
                pkce_request: Some(pkce_request),
                scope: self.request_scopes.clone(),
                // Kubidm: bind the id_token to this auth session.
                nonce: self.uses_id_token().then(|| self.nonce.clone()),
                oidc_ext: AuthorisationRequestOidc {
                    login_hint: self.user.as_ref().map(|user| user.user_id.clone()),
                    ..Default::default()
                },
                max_age: None,
                prompt: Vec::new(),
                ui_locales: Vec::new(),
                unknown_keys: Default::default(),
            },
        )
    }

    pub fn validate(&mut self, cred: &AuthCredential, current_time: Duration) -> CredState {
        let (next_state, response) = match (self.session_state.clone(), cred) {
            (
                SessionState::Init,
                AuthCredential::OAuth2AuthorisationResponse { code, state, iss },
            ) => self.validate_authorisation_response(code, state.as_deref(), iss.as_deref()),

            // Kubidm: the provider sent the person back without a code.
            (SessionState::Init, AuthCredential::OAuth2AuthorisationRefused { error, state }) => {
                self.validate_authorisation_refused(error, state.as_deref())
            }

            // Kubidm: the person was at the provider before this session began.
            (SessionState::Init, AuthCredential::OAuth2VerifiedSubject(subject)) => {
                self.accept_verified_subject(subject)
            }

            (
                SessionState::AccessTokenRequested,
                AuthCredential::OAuth2AccessTokenResponse { response },
            ) => self.validate_access_token_response(response, current_time),

            (
                SessionState::IdTokenUnverified {
                    id_token,
                    access_expires_at,
                    access_token,
                    refresh_token,
                    jwks_refreshed,
                },
                AuthCredential::OAuth2JwksResponse { keys },
            ) => self.validate_id_token(
                keys,
                id_token,
                access_token,
                refresh_token,
                access_expires_at,
                jwks_refreshed,
                current_time,
            ),

            (
                SessionState::AccessTokenUnverified {
                    access_token,
                    refresh_token,
                    access_expires_at,
                    id_token_sub,
                },
                AuthCredential::OAuth2AccessTokenIntrospectResponse { response },
            ) => self.validate_access_token_introspection_response(
                response,
                access_token,
                refresh_token,
                access_expires_at,
                id_token_sub.as_deref(),
                current_time,
            ),
            _ => (SessionState::Finished, CredState::Denied(BAD_AUTH_TYPE_MSG)),
        };

        self.session_state = next_state;
        response
    }

    fn validate_authorisation_response(
        &self,
        code: &str,
        state: Option<&str>,
        iss: Option<&str>,
    ) -> (SessionState, CredState) {
        // Validate our csrf state

        let csrf_valid = self.is_our_state(state);

        if !csrf_valid {
            return (
                SessionState::Finished,
                CredState::Denied(BAD_OAUTH2_CSRF_STATE_MSG),
            );
        }

        // Kubidm: all providers send people back to the same address. If the answer says which one
        // it comes from (RFC 9207), it must be this one: another provider could have sent the person
        // on, to get the code of this one. Without an issuer, see `is_answer_of_another`.
        if let (Some(iss), Some(issuer)) = (iss, &self.issuer) {
            if iss.trim_end_matches('/') != issuer.as_str().trim_end_matches('/') {
                error!(provider = %self.provider_name, "the authorisation response is from a different issuer, refusing to proceed");
                return (
                    SessionState::Finished,
                    CredState::Denied(BAD_OAUTH2_ISSUER_MSG),
                );
            }
        }

        let code_verifier = Some(self.pkce_secret.verifier().to_string());

        let grant_type_req = GrantTypeReq::AuthorizationCode {
            code: code.into(),
            redirect_uri: self.client_redirect_url.clone(),
            code_verifier,
        };

        let request = AccessTokenRequest::from(grant_type_req);

        (
            SessionState::AccessTokenRequested,
            CredState::External(AuthExternal::OAuth2AccessTokenRequest {
                token_url: self.token_endpoint.clone(),
                client_id: self.client_id.clone(),
                client_secret: self.client_basic_secret.clone(),
                request,
            }),
        )
    }

    fn is_our_state(&self, state: Option<&str>) -> bool {
        state.is_some_and(|state| state == self.csrf_state)
    }

    /// Kubidm: the provider answered with an `error`. It counts only with our `state`, as a code.
    fn validate_authorisation_refused(
        &self,
        error: &str,
        state: Option<&str>,
    ) -> (SessionState, CredState) {
        let reason = if self.is_our_state(state) {
            // `?`: this is text from outside, so a line break in it stays one line in the log.
            let error: String = error.chars().take(64).collect();
            security_info!(provider = %self.provider_name, ?error, "the provider refused the login");
            OAUTH2_REFUSED_MSG
        } else {
            BAD_OAUTH2_CSRF_STATE_MSG
        };
        (SessionState::Finished, CredState::Denied(reason))
    }

    /// Kubidm: finish the login of an account, when the provider has already said who it is. It
    /// must be this provider, and the subject this account is linked with.
    fn accept_verified_subject(&self, verified: &VerifiedSubject) -> (SessionState, CredState) {
        if verified.provider_id != self.provider_id
            || self.user_sub() != Some(verified.subject.as_str())
        {
            return (
                SessionState::Finished,
                CredState::Denied(BAD_OAUTH2_SUBJECT_MSG),
            );
        }
        self.success(
            &verified.subject,
            verified.access_token.clone(),
            verified.refresh_token.clone(),
            verified.access_expires_at,
        )
    }

    fn validate_access_token_response(
        &self,
        response: &AccessTokenResponse,
        current_time: Duration,
    ) -> (SessionState, CredState) {
        // We have a positive response and now have the access and refresh tokens. However
        // now we need to assert the token belongs to our subject.

        let access_expires_at = current_time + Duration::from_secs(response.expires_in as u64);

        match &self.user_sub_verifier {
            OAuth2SubjectVerifier::None => {
                (SessionState::Finished, CredState::Denied(BAD_AUTH_TYPE_MSG))
            }
            OAuth2SubjectVerifier::Rfc7662TokenIntrospection { endpoint } => self
                .introspection_request(
                    endpoint,
                    response.access_token.clone(),
                    response.refresh_token.clone(),
                    access_expires_at,
                    None,
                ),
            // Kubidm: verify the id_token first. Its signature needs the JWKS, which
            // the caller fetches.
            OAuth2SubjectVerifier::OidcIdToken { jwks_uri, .. } => {
                let id_token = match response.id_token.as_deref().map(parse_id_token) {
                    Some(Ok(id_token)) => id_token,
                    Some(Err(reason)) => {
                        error!(provider = %self.provider_name, "id_token {reason}, refusing to proceed");
                        return (
                            SessionState::Finished,
                            CredState::Denied(BAD_OAUTH2_ID_TOKEN_MSG),
                        );
                    }
                    None => {
                        error!(provider = %self.provider_name, "token response has no id_token, refusing to proceed");
                        return (
                            SessionState::Finished,
                            CredState::Denied(BAD_OAUTH2_ID_TOKEN_MSG),
                        );
                    }
                };

                (
                    SessionState::IdTokenUnverified {
                        id_token: Box::new(id_token),
                        access_expires_at,
                        access_token: response.access_token.clone(),
                        refresh_token: response.refresh_token.clone(),
                        jwks_refreshed: false,
                    },
                    CredState::External(AuthExternal::OAuth2JwksRequest {
                        provider_id: self.provider_id,
                        jwks_uri: jwks_uri.clone(),
                        refresh: false,
                    }),
                )
            }
        }
    }

    fn uses_id_token(&self) -> bool {
        matches!(
            self.user_sub_verifier,
            OAuth2SubjectVerifier::OidcIdToken { .. }
        )
    }

    fn introspection_request(
        &self,
        endpoint: &Url,
        access_token: String,
        refresh_token: Option<String>,
        access_expires_at: Duration,
        id_token_sub: Option<String>,
    ) -> (SessionState, CredState) {
        let request = AccessTokenIntrospectRequest::from(access_token.clone());

        (
            SessionState::AccessTokenUnverified {
                access_token,
                refresh_token,
                access_expires_at,
                id_token_sub,
            },
            CredState::External(AuthExternal::OAuth2AccessTokenIntrospectionRequest {
                introspection_url: endpoint.clone(),
                client_id: self.client_id.clone(),
                client_secret: self.client_basic_secret.clone(),
                request,
            }),
        )
    }

    /// Kubidm: verify the id_token with the keys of the provider's JWKS. When no key
    /// matches, the JWKS is refreshed once (the IdP may have rotated its keys) before the
    /// login is denied.
    #[allow(clippy::too_many_arguments)]
    fn validate_id_token(
        &self,
        keys: &[Jwk],
        id_token: Box<JwsCompact>,
        access_token: String,
        refresh_token: Option<String>,
        access_expires_at: Duration,
        jwks_refreshed: bool,
        current_time: Duration,
    ) -> (SessionState, CredState) {
        let OAuth2SubjectVerifier::OidcIdToken {
            jwks_uri,
            issuer,
            introspection_endpoint,
        } = &self.user_sub_verifier
        else {
            return (SessionState::Finished, CredState::Denied(BAD_AUTH_TYPE_MSG));
        };

        let expect = IdTokenExpectations {
            issuer,
            client_id: &self.client_id,
            nonce: &self.nonce,
            subject: self.user_sub(),
        };

        let verified = match verify_id_token(&id_token, keys, &expect, current_time) {
            Ok(subject) => Ok(subject),
            Err(IdTokenError::UnknownKey) if !jwks_refreshed => {
                debug!(provider = %self.provider_name, "id_token key not in the JWKS, refreshing it");
                return (
                    SessionState::IdTokenUnverified {
                        id_token,
                        access_expires_at,
                        access_token,
                        refresh_token,
                        jwks_refreshed: true,
                    },
                    CredState::External(AuthExternal::OAuth2JwksRequest {
                        provider_id: self.provider_id,
                        jwks_uri: jwks_uri.clone(),
                        refresh: true,
                    }),
                );
            }
            Err(IdTokenError::UnknownKey) => Err((
                "is signed by a key that is not in the JWKS",
                BAD_OAUTH2_ID_TOKEN_MSG,
            )),
            Err(IdTokenError::Signature) => {
                Err(("has an invalid signature", BAD_OAUTH2_ID_TOKEN_MSG))
            }
            Err(IdTokenError::Claims(reason)) => Err((reason, BAD_OAUTH2_ID_TOKEN_MSG)),
            Err(IdTokenError::Subject) => Err((
                "has no subject, or a different one than expected",
                BAD_OAUTH2_SUBJECT_MSG,
            )),
        };

        let subject = match verified {
            Ok(subject) => subject,
            Err((reason, msg)) => {
                error!(provider = %self.provider_name, "id_token {reason}, refusing to proceed");
                return (SessionState::Finished, CredState::Denied(msg));
            }
        };

        // Both verifiers are configured: the access token must pass introspection too.
        if let Some(endpoint) = introspection_endpoint {
            return self.introspection_request(
                endpoint,
                access_token,
                refresh_token,
                access_expires_at,
                Some(subject),
            );
        }

        self.success(&subject, access_token, refresh_token, access_expires_at)
    }

    /// Kubidm: `subject` is who the provider says it is, which was verified.
    fn success(
        &self,
        subject: &str,
        access_token: String,
        refresh_token: Option<String>,
        access_expires_at: Duration,
    ) -> (SessionState, CredState) {
        // Kubidm: nobody knows yet whose login this is. [`ProviderSignIn`] takes the subject out of
        // the state. For anybody else this is a denial, never a success.
        let Some(user) = &self.user else {
            return (
                SessionState::Identified(Box::new(VerifiedSubject {
                    provider_id: self.provider_id,
                    subject: subject.to_string(),
                    access_token,
                    refresh_token,
                    access_expires_at,
                })),
                CredState::Denied(BAD_AUTH_TYPE_MSG),
            );
        };

        // What is the credential id here? The provider id?
        // How do we make sure that session plugin doesn't kill us?
        let cred_id = user.cred_id;

        // We need a way to bubble up extra session metadata now.
        // Need to pass up the expiry, token, refresh token.
        let ext_session_metadata = SessionExtMetadata::OAuth2 {
            access_token,
            refresh_token,
            access_expires_at,
        };

        (
            SessionState::Finished,
            CredState::Success {
                auth_type: AuthType::OAuth2Trust,
                cred_id,
                ext_session_metadata,
            },
        )
    }

    fn validate_access_token_introspection_response(
        &self,
        response: &OAuth2ClientIntrospectResponse,
        access_token: String,
        refresh_token: Option<String>,
        access_expires_at: Duration,
        id_token_sub: Option<&str>,
        current_time: Duration,
    ) -> (SessionState, CredState) {
        // Process the response!!!

        // The session must be active.

        if !response.active {
            error!(
                "access token introspection indicates the token is not active, refusing to proceed"
            );
            return (
                SessionState::Finished,
                CredState::Denied(BAD_OAUTH2_SESSION_MSG),
            );
        }

        // Kubidm: defence in depth. The optional claims, when present, must agree with
        // this provider and the token must not have expired.
        if let Err(reason) = self.check_introspection_claims(response, current_time) {
            error!(
                provider = %self.provider_name,
                "access token introspection {reason}, refusing to proceed"
            );
            return (
                SessionState::Finished,
                CredState::Denied(BAD_OAUTH2_SESSION_MSG),
            );
        }

        // Kubidm: an empty subject names nobody.
        let Some(response_sub) = response.sub.as_deref().filter(|sub| !sub.is_empty()) else {
            warn!("access token introspection has no subject field, unable to proceed with authentication.");
            return (
                SessionState::Finished,
                CredState::Denied(BAD_OAUTH2_SUBJECT_MSG),
            );
        };

        // Kubidm: the subject of the linked account. If the account is not known yet, the one of
        // the id_token, if there was one: both tokens have to belong to the same person.
        if self
            .user_sub()
            .or(id_token_sub)
            .is_some_and(|expected| expected != response_sub)
        {
            error!("access token introspection returned a different subject than expected, refusing to proceed with authentication.");
            return (
                SessionState::Finished,
                CredState::Denied(BAD_OAUTH2_SUBJECT_MSG),
            );
        }

        self.success(response_sub, access_token, refresh_token, access_expires_at)
    }

    /// Kubidm: check the optional claims of an introspection response. Each is only
    /// checked when the provider sent it: `client_id` must be ours, `iss` must be the
    /// configured issuer (ignoring a trailing `/`) and `exp` must be in the future.
    fn check_introspection_claims(
        &self,
        response: &OAuth2ClientIntrospectResponse,
        current_time: Duration,
    ) -> Result<(), &'static str> {
        if response
            .client_id
            .as_deref()
            .is_some_and(|client_id| client_id != self.client_id)
        {
            return Err("returned a different client_id");
        }

        if let (Some(response_iss), Some(issuer)) = (response.iss.as_deref(), &self.issuer) {
            if response_iss.trim_end_matches('/') != issuer.as_str().trim_end_matches('/') {
                return Err("returned a different issuer");
            }
        }

        if let Some(exp) = response.exp {
            let now = i64::try_from(current_time.as_secs()).unwrap_or(i64::MAX);
            if exp <= now {
                return Err("indicates the token has expired");
            }
        }

        Ok(())
    }
}

/// Kubidm: what a provider said about the person that it sent back, after its answer was verified.
/// Only this module can make one, so nothing else can claim that somebody signed in.
#[derive(Clone)]
pub struct VerifiedSubject {
    provider_id: Uuid,
    subject: String,
    access_token: String,
    refresh_token: Option<String>,
    access_expires_at: Duration,
}

impl VerifiedSubject {
    /// Who it is, in the words of the provider (`sub`).
    pub(crate) fn subject(&self) -> &str {
        &self.subject
    }
}

/// Kubidm: a login that started with the button of a provider, so nobody knows yet whose it is. The
/// requests to the provider and the checks of its answers are those of a login that started with a
/// username, see [`CredHandlerOAuth2Client`]. It ends with the subject instead of a session.
#[derive(Debug, Clone)]
pub(crate) struct ProviderSignIn {
    handler: CredHandlerOAuth2Client,
}

// As `CredState`.
#[allow(clippy::large_enum_variant)]
pub(crate) enum ProviderSignInStep {
    External(AuthExternal),
    Denied(&'static str),
    Verified(Box<VerifiedSubject>),
}

impl ProviderSignIn {
    pub(crate) fn new(provider: &OAuth2ClientProvider) -> Self {
        ProviderSignIn {
            handler: CredHandlerOAuth2Client::for_user(provider, None),
        }
    }

    pub(crate) fn provider_id(&self) -> Uuid {
        self.handler.provider_id
    }

    pub(crate) fn provider_name(&self) -> &str {
        &self.handler.provider_name
    }

    /// Where to send the browser. The request has no `login_hint`.
    pub(crate) fn start(&self) -> AuthExternal {
        let (authorisation_url, request) = self.handler.start_auth_request();
        AuthExternal::OAuth2AuthorisationRequest {
            authorisation_url,
            request,
        }
    }

    /// Whether the answer comes from another one of `providers`. Ask this before
    /// [`Self::validate`].
    pub(crate) fn is_answer_of_another<'a>(
        &self,
        cred: &AuthCredential,
        providers: impl Iterator<Item = &'a OAuth2ClientProvider>,
    ) -> bool {
        self.handler.is_answer_of_another(cred, providers)
    }

    pub(crate) fn validate(
        &mut self,
        cred: &AuthCredential,
        current_time: Duration,
    ) -> ProviderSignInStep {
        let step = self.handler.validate(cred, current_time);
        let state = std::mem::replace(&mut self.handler.session_state, SessionState::Finished);
        match (step, state) {
            (_, SessionState::Identified(subject)) => ProviderSignInStep::Verified(subject),
            (CredState::External(request), state) => {
                self.handler.session_state = state;
                ProviderSignInStep::External(request)
            }
            (CredState::Denied(reason), _) => ProviderSignInStep::Denied(reason),
            // The handler has no account, so it can't say either.
            (CredState::Success { .. } | CredState::Continue(_), _) => {
                ProviderSignInStep::Denied(BAD_AUTH_TYPE_MSG)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT_ID: &str = "test_client_id";
    const USER_SUB: &str = "test_user_sub";
    const ISSUER: &str = "https://idp.example.com/realms/main";
    /// The time the introspection response is validated at, in seconds since the epoch.
    const NOW: u64 = 1_800_000_000;

    fn provider(issuer: Option<&str>) -> OAuth2ClientProvider {
        let mut provider = OAuth2ClientProvider::new_test(
            CLIENT_ID,
            "https://idp.example.com",
            ["openid"],
            "https://idp.example.com/introspect",
        );
        provider.issuer = issuer.map(|iss| Url::parse(iss).expect("invalid test issuer"));
        provider
    }

    fn handler(issuer: Option<&str>) -> CredHandlerOAuth2Client {
        handler_of(&provider(issuer))
    }

    fn handler_of(provider: &OAuth2ClientProvider) -> CredHandlerOAuth2Client {
        let cred = OAuth2AccountCredential {
            provider: provider.uuid,
            cred_id: Uuid::new_v4(),
            user_id: "user".to_string(),
            user_sub: USER_SUB.to_string(),
        };
        CredHandlerOAuth2Client::new(provider, &cred)
    }

    /// An active response for our client and subject, with every optional claim valid.
    fn valid_response() -> OAuth2ClientIntrospectResponse {
        OAuth2ClientIntrospectResponse {
            active: true,
            sub: Some(USER_SUB.to_string()),
            client_id: Some(CLIENT_ID.to_string()),
            iss: Some(ISSUER.to_string()),
            aud: vec![CLIENT_ID.to_string(), "account".to_string()],
            scope: BTreeSet::from(["openid".to_string()]),
            jti: Some("not-a-uuid".to_string()),
            exp: Some(NOW as i64 + 300),
        }
    }

    fn introspect(
        handler: &CredHandlerOAuth2Client,
        response: &OAuth2ClientIntrospectResponse,
    ) -> CredState {
        let (state, cred_state) = handler.validate_access_token_introspection_response(
            response,
            "access_token".to_string(),
            None,
            Duration::from_secs(NOW + 300),
            None,
            Duration::from_secs(NOW),
        );
        assert!(matches!(state, SessionState::Finished));
        cred_state
    }

    fn assert_success(
        handler: &CredHandlerOAuth2Client,
        response: &OAuth2ClientIntrospectResponse,
    ) {
        assert!(
            matches!(introspect(handler, response), CredState::Success { .. }),
            "{response:?} must be accepted"
        );
    }

    fn assert_denied(
        handler: &CredHandlerOAuth2Client,
        response: &OAuth2ClientIntrospectResponse,
        msg: &str,
    ) {
        assert!(
            matches!(introspect(handler, response), CredState::Denied(m) if m == msg),
            "{response:?} must be denied with {msg:?}"
        );
    }

    #[test]
    fn test_oauth2_client_introspection_valid() {
        let handler = handler(Some(ISSUER));
        assert_success(&handler, &valid_response());

        // Only `active` and `sub` are required, every other claim is optional.
        let minimal = OAuth2ClientIntrospectResponse {
            active: true,
            sub: Some(USER_SUB.to_string()),
            ..Default::default()
        };
        assert_success(&handler, &minimal);
    }

    #[test]
    fn test_oauth2_client_introspection_inactive_denied() {
        let handler = handler(Some(ISSUER));
        let response = OAuth2ClientIntrospectResponse {
            active: false,
            ..valid_response()
        };
        assert_denied(&handler, &response, BAD_OAUTH2_SESSION_MSG);
        assert_denied(
            &handler,
            &OAuth2ClientIntrospectResponse::default(),
            BAD_OAUTH2_SESSION_MSG,
        );
    }

    #[test]
    fn test_oauth2_client_introspection_subject() {
        let handler = handler(Some(ISSUER));
        let response = OAuth2ClientIntrospectResponse {
            sub: Some("another_subject".to_string()),
            ..valid_response()
        };
        assert_denied(&handler, &response, BAD_OAUTH2_SUBJECT_MSG);

        for sub in [None, Some(String::new())] {
            let response = OAuth2ClientIntrospectResponse {
                sub,
                ..valid_response()
            };
            assert_denied(&handler, &response, BAD_OAUTH2_SUBJECT_MSG);
        }
    }

    fn code(state: &str, iss: Option<&str>) -> AuthCredential {
        AuthCredential::OAuth2AuthorisationResponse {
            code: "code".to_string(),
            state: Some(state.to_string()),
            iss: iss.map(str::to_string),
        }
    }

    /// RFC 9207: a code of another provider is not sent to this one.
    #[test]
    fn test_oauth2_client_authorisation_response_issuer() {
        let now = Duration::from_secs(NOW);
        for (configured, sent) in [
            (Some(ISSUER), Some(ISSUER)),
            (Some(ISSUER), Some("https://idp.example.com/realms/main/")),
            // Most providers don't send it.
            (Some(ISSUER), None),
            (None, None),
            // There is nothing to compare it with here, see the next test.
            (None, Some(ISSUER)),
            (None, Some("")),
        ] {
            let mut handler = handler(configured);
            let answer = code(&handler.csrf_state, sent);
            assert!(
                matches!(
                    handler.validate(&answer, now),
                    CredState::External(AuthExternal::OAuth2AccessTokenRequest { .. })
                ),
                "{sent:?} must be accepted for {configured:?}"
            );
        }

        for (configured, sent) in [
            (Some(ISSUER), "https://evil.example.com"),
            (Some(ISSUER), "https://idp.example.com"),
            (Some(ISSUER), ""),
        ] {
            let mut handler = handler(configured);
            let answer = code(&handler.csrf_state, Some(sent));
            assert!(
                matches!(
                    handler.validate(&answer, now),
                    CredState::Denied(BAD_OAUTH2_ISSUER_MSG)
                ),
                "{sent:?} must be denied for {configured:?}"
            );
            assert!(matches!(handler.session_state, SessionState::Finished));

            // The same with the button of the provider, which has no username.
            let mut sign_in = ProviderSignIn::new(&provider(configured));
            let AuthExternal::OAuth2AuthorisationRequest { request, .. } = sign_in.start() else {
                panic!("no authorisation request");
            };
            let answer = code(&request.state.expect("state"), Some(sent));
            assert!(
                matches!(
                    sign_in.validate(&answer, now),
                    ProviderSignInStep::Denied(BAD_OAUTH2_ISSUER_MSG)
                ),
                "{sent:?} must be denied for {configured:?}"
            );
        }
    }

    /// An upstream `OAuth2Client` has no issuer. Only an answer that is clearly from another provider is
    /// refused, with a username and with the button.
    #[test]
    fn test_oauth2_client_answer_of_another_provider() {
        let other_provider = |domain: &str, issuer: Option<&str>| {
            let mut provider =
                OAuth2ClientProvider::new_test("other_client_id", domain, ["openid"], domain);
            provider.issuer = issuer.map(|iss| Url::parse(iss).expect("url"));
            provider
        };
        // It signs people in at https://idp.example.com.
        let own = provider(None);
        let all = [
            own.clone(),
            // Another realm there, and the same provider again as a federation. Its issuer is on
            // another host.
            provider(Some("https://idp.example.com/realms/other")),
            provider(Some("https://issuer.example.com/main")),
            other_provider(
                "https://login.example.org",
                Some("https://accounts.example.org/main"),
            ),
            other_provider("https://old.example.net", None),
        ];

        let with_username = handler_of(&own);
        let with_button = ProviderSignIn::new(&own);
        let check = |sent: Option<&str>, providers: &[OAuth2ClientProvider]| {
            let answer = code(&with_username.csrf_state, sent);
            let is_other = with_username.is_answer_of_another(&answer, providers.iter());
            let answer = code(&with_button.handler.csrf_state, sent);
            assert_eq!(
                with_button.is_answer_of_another(&answer, providers.iter()),
                is_other,
                "{sent:?}"
            );
            is_other
        };

        for sent in [
            "https://accounts.example.org/main",
            "https://accounts.example.org/main/",
            "https://ACCOUNTS.example.org:443/main",
            // This one has no issuer, so its login host counts.
            "https://old.example.net",
            "https://old.example.net/main",
        ] {
            assert!(check(Some(sent), &all), "{sent}");
            // It is unknown if there is no other provider.
            assert!(!check(Some(sent), &all[..1]), "{sent}");
        }
        for sent in [
            None,
            // Its own host, also if another provider is there too.
            Some(ISSUER),
            Some("https://idp.example.com/realms/other"),
            // The same provider, which was added again as a federation.
            Some("https://issuer.example.com/main"),
            // Another tenant on the host of an issuer that we know.
            Some("https://accounts.example.org/own"),
            // That provider has another issuer.
            Some("https://login.example.org"),
            // Nobody knows these.
            Some("https://unknown.example.net"),
            Some("https://old.example.net:8443"),
            Some("http://old.example.net"),
            Some("https://old.example.net.example.com"),
            Some("not an address"),
            Some(""),
        ] {
            assert!(!check(sent, &all), "{sent:?}");
        }

        // These are for `validate`, which refuses both.
        let sent = Some("https://accounts.example.org/main");
        let not_ours = code("other", sent);
        assert!(!with_username.is_answer_of_another(&not_ours, all.iter()));
        let with_issuer = handler(Some(ISSUER));
        let answer = code(&with_issuer.csrf_state, sent);
        assert!(!with_issuer.is_answer_of_another(&answer, all.iter()));
    }

    /// An error of the provider ends the login, and only says so with our state.
    #[test]
    fn test_oauth2_client_authorisation_refused() {
        let now = Duration::from_secs(NOW);
        let our_state = handler(Some(ISSUER));
        for (state, msg) in [
            (Some(our_state.csrf_state.clone()), OAUTH2_REFUSED_MSG),
            (Some("other".to_string()), BAD_OAUTH2_CSRF_STATE_MSG),
            (None, BAD_OAUTH2_CSRF_STATE_MSG),
        ] {
            let mut handler = our_state.clone();
            let answer = AuthCredential::OAuth2AuthorisationRefused {
                error: "access_denied".to_string(),
                state,
            };
            assert!(matches!(handler.validate(&answer, now), CredState::Denied(m) if m == msg));
            assert!(matches!(handler.session_state, SessionState::Finished));
        }
    }

    fn token_response() -> AuthCredential {
        AuthCredential::OAuth2AccessTokenResponse {
            response: AccessTokenResponse {
                access_token: "access_token".to_string(),
                token_type: kubidm_proto::oauth2::AccessTokenType::Bearer,
                issued_token_type: None,
                expires_in: 300,
                refresh_token: Some("refresh_token".to_string()),
                scope: BTreeSet::new(),
                id_token: None,
            },
        }
    }

    /// A sign-in without an account, up to what the provider says about the access token.
    fn provider_sign_in(
        provider: &OAuth2ClientProvider,
        response: OAuth2ClientIntrospectResponse,
    ) -> ProviderSignInStep {
        let now = Duration::from_secs(NOW);
        let mut sign_in = ProviderSignIn::new(provider);
        let AuthExternal::OAuth2AuthorisationRequest { request, .. } = sign_in.start() else {
            panic!("no authorisation request");
        };
        assert_eq!(request.oidc_ext.login_hint, None);
        let state = request.state.expect("state");
        assert!(matches!(
            sign_in.validate(&code(&state, None), now),
            ProviderSignInStep::External(AuthExternal::OAuth2AccessTokenRequest { .. })
        ));
        assert!(matches!(
            sign_in.validate(&token_response(), now),
            ProviderSignInStep::External(
                AuthExternal::OAuth2AccessTokenIntrospectionRequest { .. }
            )
        ));
        let response = AuthCredential::OAuth2AccessTokenIntrospectResponse { response };
        let step = sign_in.validate(&response, now);
        // Whatever it was, nothing can follow.
        assert!(matches!(
            sign_in.validate(&response, now),
            ProviderSignInStep::Denied(BAD_AUTH_TYPE_MSG)
        ));
        step
    }

    #[test]
    fn test_oauth2_client_provider_sign_in() {
        let provider = provider(Some(ISSUER));
        let ProviderSignInStep::Verified(subject) = provider_sign_in(&provider, valid_response())
        else {
            panic!("not verified");
        };
        assert_eq!(subject.subject(), USER_SUB);

        for (response, msg) in [
            (
                OAuth2ClientIntrospectResponse {
                    active: false,
                    ..valid_response()
                },
                BAD_OAUTH2_SESSION_MSG,
            ),
            (
                OAuth2ClientIntrospectResponse {
                    client_id: Some("another_client".to_string()),
                    ..valid_response()
                },
                BAD_OAUTH2_SESSION_MSG,
            ),
            (
                OAuth2ClientIntrospectResponse {
                    sub: None,
                    ..valid_response()
                },
                BAD_OAUTH2_SUBJECT_MSG,
            ),
            (
                OAuth2ClientIntrospectResponse {
                    sub: Some(String::new()),
                    ..valid_response()
                },
                BAD_OAUTH2_SUBJECT_MSG,
            ),
        ] {
            assert!(
                matches!(provider_sign_in(&provider, response), ProviderSignInStep::Denied(m) if m == msg)
            );
        }
    }

    /// The session of an account takes a verified subject only from its own provider, and only the
    /// one that the account is linked with.
    #[test]
    fn test_oauth2_client_accepts_verified_subject() {
        let now = Duration::from_secs(NOW);
        let provider = provider(Some(ISSUER));
        let link = |user_sub: &str| OAuth2AccountCredential {
            provider: provider.uuid,
            cred_id: Uuid::new_v4(),
            user_id: "user".to_string(),
            user_sub: user_sub.to_string(),
        };
        let ProviderSignInStep::Verified(subject) = provider_sign_in(&provider, valid_response())
        else {
            panic!("not verified");
        };
        let verified = AuthCredential::OAuth2VerifiedSubject(subject);

        let cred = link(USER_SUB);
        let mut handler = CredHandlerOAuth2Client::new(&provider, &cred);
        assert!(matches!(
            handler.validate(&verified, now),
            CredState::Success { auth_type: AuthType::OAuth2Trust, cred_id, .. }
                if cred_id == cred.cred_id
        ));
        // Once.
        assert!(matches!(
            handler.validate(&verified, now),
            CredState::Denied(BAD_AUTH_TYPE_MSG)
        ));

        for mut handler in [
            CredHandlerOAuth2Client::new(&provider, &link("another_subject")),
            // The same subject at another provider.
            self::handler(Some(ISSUER)),
            // No account at all.
            CredHandlerOAuth2Client::for_user(&provider, None),
        ] {
            assert!(matches!(
                handler.validate(&verified, now),
                CredState::Denied(BAD_OAUTH2_SUBJECT_MSG)
            ));
        }
    }

    #[test]
    fn test_oauth2_client_introspection_client_id() {
        let handler = handler(Some(ISSUER));
        for client_id in ["another_client", "", "TEST_CLIENT_ID"] {
            let response = OAuth2ClientIntrospectResponse {
                client_id: Some(client_id.to_string()),
                ..valid_response()
            };
            assert_denied(&handler, &response, BAD_OAUTH2_SESSION_MSG);
        }
    }

    #[test]
    fn test_oauth2_client_introspection_issuer() {
        // The configured issuer is a Url, so "https://idp.example.com" is stored with a
        // trailing "/". A trailing "/" on either side is ignored.
        for (configured, sent) in [
            (ISSUER, ISSUER),
            (ISSUER, "https://idp.example.com/realms/main/"),
            ("https://idp.example.com/realms/main/", ISSUER),
            ("https://idp.example.com", "https://idp.example.com"),
            ("https://idp.example.com", "https://idp.example.com/"),
        ] {
            let response = OAuth2ClientIntrospectResponse {
                iss: Some(sent.to_string()),
                ..valid_response()
            };
            assert_success(&handler(Some(configured)), &response);
        }

        let handler_with_issuer = handler(Some(ISSUER));
        for sent in [
            "https://idp.example.com/realms/other",
            "https://idp.example.com/realms/main/extra",
            "https://evil.example.com/realms/main",
            "http://idp.example.com/realms/main",
            "",
        ] {
            let response = OAuth2ClientIntrospectResponse {
                iss: Some(sent.to_string()),
                ..valid_response()
            };
            assert_denied(&handler_with_issuer, &response, BAD_OAUTH2_SESSION_MSG);
        }

        // Without a configured issuer (an upstream OAuth2Client may have none), `iss`
        // can not be checked.
        let response = OAuth2ClientIntrospectResponse {
            iss: Some("https://anything.example.com".to_string()),
            ..valid_response()
        };
        assert_success(&handler(None), &response);
    }

    #[test]
    fn test_oauth2_client_introspection_expiry() {
        let handler = handler(Some(ISSUER));
        for exp in [NOW as i64 - 300, NOW as i64, 0, i64::MIN] {
            let response = OAuth2ClientIntrospectResponse {
                exp: Some(exp),
                ..valid_response()
            };
            assert_denied(&handler, &response, BAD_OAUTH2_SESSION_MSG);
        }

        let response = OAuth2ClientIntrospectResponse {
            exp: Some(NOW as i64 + 1),
            ..valid_response()
        };
        assert_success(&handler, &response);
    }

    /// The session's current time is used, not the wall clock: a token that is valid at
    /// the session time is accepted even if it expired long ago in real time.
    #[test]
    fn test_oauth2_client_introspection_expiry_uses_session_time() {
        let handler = handler(Some(ISSUER));
        let response = OAuth2ClientIntrospectResponse {
            exp: Some(1_000),
            ..valid_response()
        };
        let (_, cred_state) = handler.validate_access_token_introspection_response(
            &response,
            "access_token".to_string(),
            None,
            Duration::from_secs(1_300),
            None,
            Duration::from_secs(999),
        );
        assert!(matches!(cred_state, CredState::Success { .. }));
    }

    // =========================================
    // Kubidm: the id_token verifier.

    mod id_token {
        use super::super::*;
        use crate::idm::oauth2_client_id_token::test_idp::{
            self, claims_with, Signer, CLIENT_ID, ISSUER, NOW, SUBJECT,
        };
        use kubidm_proto::oauth2::{AccessTokenType, IssuedTokenType};
        use serde_json::json;

        const INTROSPECT_URL: &str = "https://idp.example.com/introspect";
        const JWKS_URI: &str = "https://idp.example.com/jwks";

        fn now() -> Duration {
            Duration::from_secs(NOW)
        }

        /// A handler for an id_token federation, optionally also with introspection.
        fn handler(introspection: bool) -> CredHandlerOAuth2Client {
            let provider = provider(introspection);
            let cred = OAuth2AccountCredential {
                provider: provider.uuid,
                cred_id: Uuid::new_v4(),
                user_id: "user".to_string(),
                user_sub: SUBJECT.to_string(),
            };
            CredHandlerOAuth2Client::new(&provider, &cred)
        }

        fn provider(introspection: bool) -> OAuth2ClientProvider {
            let mut provider = OAuth2ClientProvider::new_test(
                CLIENT_ID,
                "https://idp.example.com",
                ["email"],
                INTROSPECT_URL,
            );
            let issuer = Url::parse(ISSUER).expect("invalid test issuer");
            provider.issuer = Some(issuer.clone());
            provider.user_sub_verifier = OAuth2SubjectVerifier::OidcIdToken {
                jwks_uri: Url::parse(JWKS_URI).expect("invalid test url"),
                issuer,
                introspection_endpoint: introspection
                    .then(|| Url::parse(INTROSPECT_URL).expect("invalid test url")),
            };
            provider
        }

        fn token_response(id_token: Option<String>) -> AccessTokenResponse {
            AccessTokenResponse {
                access_token: "access_token".to_string(),
                token_type: AccessTokenType::Bearer,
                issued_token_type: Some(IssuedTokenType::AccessToken),
                expires_in: 300,
                refresh_token: None,
                scope: BTreeSet::new(),
                id_token,
            }
        }

        /// Run the flow up to the token response, which carries `id_token`.
        fn submit_id_token(
            handler: &mut CredHandlerOAuth2Client,
            id_token: Option<String>,
        ) -> CredState {
            let state = handler.csrf_state.clone();
            let cred = AuthCredential::OAuth2AuthorisationResponse {
                code: "code".to_string(),
                state: Some(state),
                iss: None,
            };
            assert!(matches!(
                handler.validate(&cred, now()),
                CredState::External(AuthExternal::OAuth2AccessTokenRequest { .. })
            ));
            let cred = AuthCredential::OAuth2AccessTokenResponse {
                response: token_response(id_token),
            };
            handler.validate(&cred, now())
        }

        fn jwks(handler: &mut CredHandlerOAuth2Client, keys: Vec<Jwk>) -> CredState {
            handler.validate(&AuthCredential::OAuth2JwksResponse { keys }, now())
        }

        fn is_jwks_request(state: &CredState, expect_refresh: bool) -> bool {
            matches!(
                state,
                CredState::External(AuthExternal::OAuth2JwksRequest { jwks_uri, refresh, .. })
                    if jwks_uri.as_str() == JWKS_URI && *refresh == expect_refresh
            )
        }

        /// Claims valid for this handler's nonce.
        fn claims(handler: &CredHandlerOAuth2Client) -> serde_json::Value {
            claims_with(&json!({ "nonce": handler.nonce }))
        }

        /// The authorisation request asks for `openid` and carries the session nonce.
        /// An introspection federation sends no nonce and keeps its scopes.
        #[test]
        fn test_oauth2_client_id_token_auth_request() {
            let handler = handler(false);
            let (_, request) = handler.start_auth_request();
            assert_eq!(request.nonce.as_deref(), Some(handler.nonce.as_str()));
            assert!(!handler.nonce.is_empty());
            assert!(request.scope.contains("openid"));
            assert!(request.scope.contains("email"));

            // Every session has its own nonce.
            assert_ne!(handler.nonce, self::handler(false).nonce);

            let introspection = super::handler(Some(ISSUER));
            let (_, request) = introspection.start_auth_request();
            assert_eq!(request.nonce, None);
            assert_eq!(
                request.scope,
                BTreeSet::from(["openid".to_string()]),
                "the configured scopes are sent unchanged"
            );
        }

        #[test]
        fn test_oauth2_client_id_token_success() {
            let mut handler = handler(false);
            let signer = Signer::es256("key");
            let id_token = signer.sign_with_kid(&claims(&handler));

            let state = submit_id_token(&mut handler, Some(id_token));
            assert!(is_jwks_request(&state, false));
            assert!(matches!(
                jwks(&mut handler, vec![signer.jwk()]),
                CredState::Success { .. }
            ));
        }

        /// The token response must carry a valid id_token.
        #[test]
        fn test_oauth2_client_id_token_missing_or_malformed() {
            let hs256 = Signer::hs256().sign_with_kid(&test_idp::valid_claims());
            for id_token in [None, Some("not-a-jwt".to_string()), Some(hs256)] {
                let mut handler = handler(false);
                assert!(matches!(
                    submit_id_token(&mut handler, id_token),
                    CredState::Denied(BAD_OAUTH2_ID_TOKEN_MSG)
                ));
                assert!(matches!(handler.session_state, SessionState::Finished));
            }
        }

        /// An unknown key refreshes the JWKS once. Still unknown after the refresh: denied.
        #[test]
        fn test_oauth2_client_id_token_unknown_kid() {
            let signer = Signer::es256("new-key");
            let stale = Signer::es256("old-key");

            let mut handler = handler(false);
            let id_token = signer.sign_with_kid(&claims(&handler));
            assert!(is_jwks_request(
                &submit_id_token(&mut handler, Some(id_token)),
                false
            ));
            assert!(is_jwks_request(
                &jwks(&mut handler, vec![stale.jwk()]),
                true
            ));
            assert!(matches!(
                jwks(&mut handler, vec![stale.jwk()]),
                CredState::Denied(BAD_OAUTH2_ID_TOKEN_MSG)
            ));
            assert!(matches!(handler.session_state, SessionState::Finished));

            // The refreshed JWKS has the rotated key: accepted.
            let mut handler = self::handler(false);
            let id_token = signer.sign_with_kid(&claims(&handler));
            submit_id_token(&mut handler, Some(id_token));
            assert!(is_jwks_request(
                &jwks(&mut handler, vec![stale.jwk()]),
                true
            ));
            assert!(matches!(
                jwks(&mut handler, vec![stale.jwk(), signer.jwk()]),
                CredState::Success { .. }
            ));
        }

        /// A bad signature is not retried with a refreshed JWKS.
        #[test]
        fn test_oauth2_client_id_token_bad_signature() {
            let signer = Signer::es256("key");
            let impostor = Signer::es256("key");
            let mut handler = handler(false);
            let id_token = impostor.sign_with_kid(&claims(&handler));
            submit_id_token(&mut handler, Some(id_token));
            assert!(matches!(
                jwks(&mut handler, vec![signer.jwk()]),
                CredState::Denied(BAD_OAUTH2_ID_TOKEN_MSG)
            ));
        }

        /// The id_token must carry this session's nonce: one from another session (a
        /// replayed token) is denied.
        #[test]
        fn test_oauth2_client_id_token_nonce_mismatch() {
            let signer = Signer::es256("key");
            let other_session = handler(false);
            let mut handler = handler(false);
            let id_token = signer.sign_with_kid(&claims(&other_session));
            submit_id_token(&mut handler, Some(id_token));
            assert!(matches!(
                jwks(&mut handler, vec![signer.jwk()]),
                CredState::Denied(BAD_OAUTH2_ID_TOKEN_MSG)
            ));
        }

        #[test]
        fn test_oauth2_client_id_token_claims_denied() {
            let signer = Signer::es256("key");
            for (changes, msg) in [
                (json!({"sub": "attacker"}), BAD_OAUTH2_SUBJECT_MSG),
                (
                    json!({"iss": "https://evil.example.com"}),
                    BAD_OAUTH2_ID_TOKEN_MSG,
                ),
                (json!({"aud": "other"}), BAD_OAUTH2_ID_TOKEN_MSG),
                (json!({"exp": NOW - 3600}), BAD_OAUTH2_ID_TOKEN_MSG),
            ] {
                let mut handler = handler(false);
                let mut claims = claims(&handler);
                if let (Some(claims), Some(changes)) = (claims.as_object_mut(), changes.as_object())
                {
                    claims.extend(changes.clone());
                }
                submit_id_token(&mut handler, Some(signer.sign_with_kid(&claims)));
                assert!(
                    matches!(jwks(&mut handler, vec![signer.jwk()]), CredState::Denied(m) if m == msg),
                    "{changes} must be denied with {msg:?}"
                );
            }
        }

        /// With introspection configured too, both must pass.
        #[test]
        fn test_oauth2_client_id_token_and_introspection() {
            let signer = Signer::es256("key");
            let valid_introspection = OAuth2ClientIntrospectResponse {
                active: true,
                sub: Some(SUBJECT.to_string()),
                ..Default::default()
            };

            let mut handler = handler(true);
            let id_token = signer.sign_with_kid(&claims(&handler));
            submit_id_token(&mut handler, Some(id_token));
            assert!(matches!(
                jwks(&mut handler, vec![signer.jwk()]),
                CredState::External(AuthExternal::OAuth2AccessTokenIntrospectionRequest {
                    introspection_url,
                    ..
                }) if introspection_url.as_str() == INTROSPECT_URL
            ));
            let mut failed = handler.clone();
            assert!(matches!(
                handler.validate(
                    &AuthCredential::OAuth2AccessTokenIntrospectResponse {
                        response: valid_introspection.clone()
                    },
                    now()
                ),
                CredState::Success { .. }
            ));
            assert!(matches!(
                failed.validate(
                    &AuthCredential::OAuth2AccessTokenIntrospectResponse {
                        response: OAuth2ClientIntrospectResponse {
                            sub: Some("attacker".to_string()),
                            ..valid_introspection.clone()
                        }
                    },
                    now()
                ),
                CredState::Denied(BAD_OAUTH2_SUBJECT_MSG)
            ));

            // A bad id_token is denied before introspection.
            let mut handler = self::handler(true);
            let id_token = signer.sign_with_kid(&claims_with(&json!({"nonce": "wrong"})));
            submit_id_token(&mut handler, Some(id_token));
            assert!(matches!(
                jwks(&mut handler, vec![signer.jwk()]),
                CredState::Denied(BAD_OAUTH2_ID_TOKEN_MSG)
            ));
        }

        /// Without an account, the id_token says who it is. With introspection too, both have to
        /// name the same person.
        #[test]
        fn test_oauth2_client_id_token_provider_sign_in() {
            let signer = Signer::es256("key");
            for (introspection, expected) in [
                (None, Ok(SUBJECT)),
                (Some(SUBJECT), Ok(SUBJECT)),
                (Some("attacker"), Err(BAD_OAUTH2_SUBJECT_MSG)),
            ] {
                let mut sign_in = ProviderSignIn::new(&provider(introspection.is_some()));
                let id_token = signer.sign_with_kid(&claims(&sign_in.handler));
                assert!(is_jwks_request(
                    &submit_id_token(&mut sign_in.handler, Some(id_token)),
                    false
                ));
                let keys = AuthCredential::OAuth2JwksResponse {
                    keys: vec![signer.jwk()],
                };
                let mut step = sign_in.validate(&keys, now());
                if let Some(sub) = introspection {
                    assert!(matches!(
                        step,
                        ProviderSignInStep::External(
                            AuthExternal::OAuth2AccessTokenIntrospectionRequest { .. }
                        )
                    ));
                    let response = AuthCredential::OAuth2AccessTokenIntrospectResponse {
                        response: OAuth2ClientIntrospectResponse {
                            active: true,
                            sub: Some(sub.to_string()),
                            ..Default::default()
                        },
                    };
                    step = sign_in.validate(&response, now());
                }
                let result = match &step {
                    ProviderSignInStep::Verified(subject) => Ok(subject.subject()),
                    ProviderSignInStep::Denied(reason) => Err(*reason),
                    ProviderSignInStep::External(_) => panic!("not finished"),
                };
                assert_eq!(result, expected);
            }
        }

        /// The longest flow: an unknown key, a JWKS refresh that has it, then
        /// introspection. Four external steps before the result (the login view allows
        /// for them).
        #[test]
        fn test_oauth2_client_id_token_refresh_then_introspection() {
            let signer = Signer::es256("rotated");
            let stale = Signer::es256("old");
            let mut handler = handler(true);
            let id_token = signer.sign_with_kid(&claims(&handler));

            assert!(is_jwks_request(
                &submit_id_token(&mut handler, Some(id_token)),
                false
            ));
            assert!(is_jwks_request(
                &jwks(&mut handler, vec![stale.jwk()]),
                true
            ));
            assert!(matches!(
                jwks(&mut handler, vec![stale.jwk(), signer.jwk()]),
                CredState::External(AuthExternal::OAuth2AccessTokenIntrospectionRequest { .. })
            ));
            assert!(matches!(
                handler.validate(
                    &AuthCredential::OAuth2AccessTokenIntrospectResponse {
                        response: OAuth2ClientIntrospectResponse {
                            active: true,
                            sub: Some(SUBJECT.to_string()),
                            ..Default::default()
                        }
                    },
                    now()
                ),
                CredState::Success { .. }
            ));
        }

        /// A token signed by provider A's key is never accepted by a session of provider
        /// B: B asks for its own JWKS, and A's key is not in it, whatever the `kid`.
        #[test]
        fn test_oauth2_client_id_token_other_provider_key() {
            let key_a = Signer::es256("key-a");
            let key_b = Signer::es256("key-b");
            let colliding_a = Signer::es256("key-b");

            let mut handler_b = handler(false);
            let provider_b = handler_b.provider_id;
            assert_ne!(provider_b, handler(false).provider_id);

            // A's kid: unknown to B, refreshed once, then denied.
            let id_token = key_a.sign_with_kid(&claims(&handler_b));
            let state = submit_id_token(&mut handler_b, Some(id_token));
            assert!(matches!(
                state,
                CredState::External(AuthExternal::OAuth2JwksRequest { provider_id, .. })
                    if provider_id == provider_b
            ));
            assert!(is_jwks_request(
                &jwks(&mut handler_b, vec![key_b.jwk()]),
                true
            ));
            assert!(matches!(
                jwks(&mut handler_b, vec![key_b.jwk()]),
                CredState::Denied(BAD_OAUTH2_ID_TOKEN_MSG)
            ));

            // A's key with B's kid: B's key is tried, and the signature fails.
            let mut handler_b = handler(false);
            let id_token = colliding_a.sign_with_kid(&claims(&handler_b));
            submit_id_token(&mut handler_b, Some(id_token));
            assert!(matches!(
                jwks(&mut handler_b, vec![key_b.jwk()]),
                CredState::Denied(BAD_OAUTH2_ID_TOKEN_MSG)
            ));
        }

        /// The JWKS can not be submitted out of order, and an introspection federation
        /// ignores an id_token entirely.
        #[test]
        fn test_oauth2_client_id_token_out_of_order() {
            let signer = Signer::es256("key");
            let mut handler = handler(false);
            assert!(matches!(
                jwks(&mut handler, vec![signer.jwk()]),
                CredState::Denied(BAD_AUTH_TYPE_MSG)
            ));

            let mut introspection = super::handler(Some(ISSUER));
            let id_token = signer.sign_with_kid(&test_idp::valid_claims());
            assert!(matches!(
                submit_id_token(&mut introspection, Some(id_token)),
                CredState::External(AuthExternal::OAuth2AccessTokenIntrospectionRequest { .. })
            ));
        }
    }
}
