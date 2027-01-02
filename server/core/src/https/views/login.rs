use super::{
    admin::unlock_return_path,
    band::Band,
    constants::Urls,
    cookies, empty_string_as_none,
    failure::{Denial, SIGN_IN_GONE},
    signin::{method_text, Ask, SignInStep},
    signin_policy::{begin_with, too_weak_text},
    UnrecoverableErrorView,
};
use crate::https::{
    extractors::{DomainInfo, DomainInfoRead, VerifiedClientInformation},
    middleware::KOpId,
    oauth2_client_http::{submit_access_token_introspect_request, submit_access_token_request},
    views::errors::HtmxError,
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Query, State},
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
    Extension, Form,
};
use axum_extra::extract::cookie::{CookieJar, SameSite};
use base64::{engine::general_purpose, Engine as _};
use kubidm_proto::{
    internal::{
        COOKIE_AUTH_SESSION_ID, COOKIE_BEARER_TOKEN, COOKIE_CU_SESSION_TOKEN, COOKIE_OAUTH2_REQ,
        COOKIE_USERNAME,
    },
    v1::{AuthAllowed, AuthIssueSession, AuthMech},
};
use kubidmd_lib::{
    idm::{
        authentication::{AuthCredential, AuthExternal, AuthState, AuthStep, ReauthRequest},
        event::AuthResult,
        provider_sign_in::SignInProvider,
    },
    prelude::{OperationError, *},
    value::CredentialType,
};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr, time::Instant};
use url::Url;
use webauthn_rs::prelude::PublicKeyCredential;

#[derive(Default, Serialize, Deserialize)]
struct SessionContext {
    #[serde(rename = "u")]
    username: String,

    #[serde(rename = "r")]
    remember_me: bool,

    #[serde(rename = "i", default, skip_serializing_if = "Option::is_none")]
    id: Option<Uuid>,
    #[serde(rename = "p", default, skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    #[serde(rename = "t", default, skip_serializing_if = "Option::is_none")]
    totp: Option<String>,

    #[serde(rename = "a", default, skip_serializing_if = "Option::is_none")]
    after_auth_loc: Option<String>,

    // Kubidm: the sign-in began with the button of a provider, so there is no username.
    #[serde(rename = "b", default, skip_serializing_if = "std::ops::Not::not")]
    by_provider: bool,

    // Kubidm: this step was chosen from a list. It stays out of the cookie.
    #[serde(skip)]
    chosen: bool,
}

#[derive(Clone)]
pub enum ReauthPurpose {
    ProfileSettings,
    // Kubidm: what the decision is on, see `requests.rs`.
    Decision(&'static str),
    OAuth2 { client_name: String },
}

#[derive(Clone)]
pub enum LoginError {
    InvalidUsername,
    SessionExpired,
    // Kubidm: this server does not know the pending sign-in, see `sign_in_gone`.
    Gone,
    // Kubidm: a sign-in policy needs a stronger credential, see `signin_policy.rs`.
    TooWeak(CredentialType),
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUsername => write!(f, "No account has this username. Check the spelling."),
            Self::SessionExpired => write!(f, "Your session has ended. Please sign in again."),
            Self::Gone => write!(
                f,
                "We could not continue this sign-in. It may have taken too long. Please start again."
            ),
            Self::TooWeak(minimum) => f.write_str(&too_weak_text(*minimum)),
        }
    }
}
#[derive(Clone)]
pub struct Reauth {
    pub username: String,
    pub purpose: ReauthPurpose,
}
#[derive(Clone)]
pub struct Oauth2Ctx {
    pub client_name: String,
}

#[derive(Clone)]
pub struct LoginDisplayCtx {
    pub domain_info: DomainInfoRead,
    // We only need this on the first re-auth screen to indicate what we are doing
    pub reauth: Option<Reauth>,
    pub oauth2: Option<Oauth2Ctx>,
    pub error: Option<LoginError>,
}

#[derive(Template, WebTemplate)]
#[template(path = "login.html")]
pub(super) struct LoginView {
    pub(super) display_ctx: LoginDisplayCtx,
    pub(super) username: String,
    pub(super) remember_me: bool,
    // Kubidm: the buttons of outside identity providers, see `LoginView::new`.
    pub(super) providers: Vec<SignInProvider>,
}

pub struct Mech<'a> {
    name: AuthMech,
    title: &'static str,
    help: &'static str,
    value: &'a str,
    autofocus: bool,
}

#[derive(Template, WebTemplate)]
#[template(path = "login_mech_choose.html")]
struct LoginMechView<'a> {
    display_ctx: LoginDisplayCtx,
    step: SignInStep,
    mechs: Vec<Mech<'a>>,
}

#[derive(Default)]
pub(super) enum LoginTotpError {
    #[default]
    None,
    Syntax {
        typed: String,
    },
}

#[derive(Template, WebTemplate)]
#[template(path = "login_totp.html")]
struct LoginTotpView {
    display_ctx: LoginDisplayCtx,
    step: SignInStep,
    totp: String,
    errors: LoginTotpError,
}

#[derive(Template, WebTemplate)]
#[template(path = "login_password.html")]
struct LoginPasswordView {
    display_ctx: LoginDisplayCtx,
    step: SignInStep,
    password: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "login_backupcode.html")]
struct LoginBackupCodeView {
    display_ctx: LoginDisplayCtx,
    step: SignInStep,
}

#[derive(Template, WebTemplate)]
#[template(path = "login_webauthn.html")]
struct LoginWebauthnView {
    display_ctx: LoginDisplayCtx,
    step: SignInStep,
    // Control if we are rendering in security key or passkey mode.
    passkey: bool,
    // chal: RequestChallengeResponse,
    challenge: String,
}

#[derive(Template, WebTemplate)]
#[template(path = "login_denied.html")]
pub(super) struct LoginDeniedView {
    pub(super) display_ctx: LoginDisplayCtx,
    pub(super) reason: String,
    pub(super) operation_id: Uuid,
    // Kubidm: someone who confirms who they are stays signed in when that fails.
    pub(super) signed_in: bool,
}

impl LoginMechView<'_> {
    fn band(&self) -> Band {
        self.step.band(&self.display_ctx, Ask::Method)
    }
}

impl LoginTotpView {
    fn band(&self) -> Band {
        self.step.band(&self.display_ctx, Ask::Code)
    }
}

impl LoginPasswordView {
    fn band(&self) -> Band {
        self.step.band(&self.display_ctx, Ask::Password)
    }
}

impl LoginBackupCodeView {
    fn band(&self) -> Band {
        self.step.band(&self.display_ctx, Ask::BackupCode)
    }
}

impl LoginWebauthnView {
    fn band(&self) -> Band {
        let ask = if self.passkey {
            Ask::Passkey
        } else {
            Ask::SecurityKey
        };
        self.step.band(&self.display_ctx, ask)
    }
}

impl LoginDeniedView {
    fn band(&self) -> Band {
        Band::new(&self.display_ctx.domain_info).text(if self.signed_in {
            "We could not confirm that it is you"
        } else {
            "You are not signed in"
        })
    }

    fn denial(&self) -> Denial {
        Denial::new(&self.reason)
    }
}

pub async fn view_logout_get(
    State(state): State<ServerState>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    mut jar: CookieJar,
) -> Response {
    let response = if let Err(err_code) = state
        .qe_w_ref
        .handle_logout(client_auth_info, kopid.eventid)
        .await
    {
        UnrecoverableErrorView {
            err_code,
            operation_id: kopid.eventid,
            domain_info,
        }
        .into_response()
    } else {
        Redirect::to(Urls::Login.as_ref()).into_response()
    };

    // Always clear cookies even on an error.
    jar = cookies::destroy(jar, COOKIE_BEARER_TOKEN, &state);
    jar = cookies::destroy(jar, COOKIE_OAUTH2_REQ, &state);
    jar = cookies::destroy(jar, COOKIE_AUTH_SESSION_ID, &state);
    jar = cookies::destroy(jar, COOKIE_CU_SESSION_TOKEN, &state);

    (jar, response).into_response()
}

/// Kubidm: where to go after unlocking: to the page that had the link. Any site can link to
/// `/ui/unlock`, and a path like `//example.com` is an address on another server. So this is only
/// ever a page that has such a link, and never one that does something, such as signing out.
fn return_path_after_unlocking(headers: &HeaderMap) -> String {
    headers
        .get("Referer")
        .and_then(|hv| hv.to_str().ok())
        .and_then(|referer| Url::parse(referer).ok())
        .and_then(|from| unlock_return_path(&from))
        .unwrap_or_else(|| Urls::Apps.to_string())
}

pub async fn view_reauth_to_referer_get(
    State(state): State<ServerState>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Extension(kopid): Extension<KOpId>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Result<Response, HtmxError> {
    let session_md = client_auth_info
        .pre_validated_session_metadata()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    let redirect = return_path_after_unlocking(&headers);

    let display_ctx = LoginDisplayCtx {
        domain_info,
        oauth2: None,
        reauth: Some(Reauth {
            username: session_md.spn.clone(),
            purpose: ReauthPurpose::ProfileSettings,
        }),
        error: None,
    };

    Ok(view_reauth_get(
        state,
        client_auth_info,
        kopid,
        jar,
        &redirect,
        display_ctx,
        ReauthRequest::GrantReadWrite,
    )
    .await)
}

pub async fn view_reauth_get(
    state: ServerState,
    client_auth_info: ClientAuthInfo,
    kopid: KOpId,
    jar: CookieJar,
    return_location: &str,
    display_ctx: LoginDisplayCtx,
    reauth_req: ReauthRequest,
) -> Response {
    let session_valid_result = state
        .qe_r_ref
        .handle_auth_valid(client_auth_info.clone(), kopid.eventid)
        .await;

    match session_valid_result {
        Ok(()) => {
            let inter = state
                .qe_r_ref
                .handle_reauth(
                    client_auth_info.clone(),
                    AuthIssueSession::Cookie,
                    reauth_req,
                    kopid.eventid,
                )
                .await;

            // Now process the response if ok.
            match inter {
                Ok(ar) => {
                    let session_context = SessionContext {
                        id: Some(ar.sessionid),
                        username: "".to_string(),
                        password: None,
                        totp: None,
                        remember_me: false,
                        after_auth_loc: Some(return_location.to_string()),
                        by_provider: false,
                        chosen: false,
                    };

                    match view_login_step(
                        state,
                        kopid.clone(),
                        jar,
                        ar,
                        client_auth_info,
                        session_context,
                        display_ctx.clone(),
                    )
                    .await
                    {
                        Ok(r) => r,
                        // Okay, these errors are actually REALLY bad.
                        Err(err_code) => UnrecoverableErrorView {
                            err_code,
                            operation_id: kopid.eventid,
                            domain_info: display_ctx.clone().domain_info,
                        }
                        .into_response(),
                    }
                }
                // Probably needs to be way nicer on login, especially something like no matching users ...
                Err(err_code) => UnrecoverableErrorView {
                    err_code,
                    operation_id: kopid.eventid,
                    domain_info: display_ctx.domain_info,
                }
                .into_response(),
            }
        }
        Err(OperationError::NotAuthenticated) | Err(OperationError::SessionExpired) => {
            // cookie jar with remember me.

            let username = cookies::get_unsigned(&jar, COOKIE_USERNAME)
                .map(String::from)
                .unwrap_or_default();

            let remember_me = !username.is_empty();

            (
                jar,
                LoginView::new(&state, display_ctx, username, remember_me),
            )
                .into_response()
        }
        Err(err_code) => UnrecoverableErrorView {
            err_code,
            operation_id: kopid.eventid,
            domain_info: display_ctx.domain_info,
        }
        .into_response(),
    }
}

pub fn view_oauth2_get(
    state: &ServerState,
    jar: CookieJar,
    display_ctx: LoginDisplayCtx,
    login_hint: Option<String>,
) -> Response {
    let (username, remember_me) = if let Some(login_hint) = login_hint {
        (login_hint, false)
    } else if let Some(cookie_username) =
        // cookie jar with remember me.
        jar.get(COOKIE_USERNAME).map(|c| c.value().to_string())
    {
        (cookie_username, true)
    } else {
        (String::default(), false)
    };

    (
        jar,
        LoginView::new(state, display_ctx, username, remember_me),
    )
        .into_response()
}

pub async fn view_oauth2_reauth_get(
    state: ServerState,
    client_auth_info: ClientAuthInfo,
    kopid: KOpId,
    jar: CookieJar,
    display_ctx: LoginDisplayCtx,
) -> Response {
    view_reauth_get(
        state,
        client_auth_info,
        kopid,
        jar,
        Urls::Oauth2Resume.as_ref(),
        display_ctx,
        ReauthRequest::VerifyCredentials,
    )
    .await
}

pub async fn view_index_get(
    State(state): State<ServerState>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Extension(kopid): Extension<KOpId>,
    jar: CookieJar,
) -> Response {
    // If we are authenticated, redirect to the landing.
    let session_valid_result = state
        .qe_r_ref
        .handle_auth_valid(client_auth_info, kopid.eventid)
        .await;

    // No matter what, we always clear the stored oauth2 cookie to prevent
    // ui loops
    let jar = cookies::destroy(jar, COOKIE_OAUTH2_REQ, &state);

    match session_valid_result {
        Ok(()) => {
            // Send the user to the landing.
            (jar, Redirect::to(Urls::Apps.as_ref())).into_response()
        }
        Err(OperationError::NotAuthenticated) | Err(OperationError::SessionExpired) => {
            // cookie jar with remember me.
            let username = jar
                .get(COOKIE_USERNAME)
                .map(|c| c.value().to_string())
                .unwrap_or_default();

            let remember_me = !username.is_empty();

            let error = if session_valid_result == Err(OperationError::SessionExpired) {
                Some(LoginError::SessionExpired)
            } else {
                None
            };

            let display_ctx = LoginDisplayCtx {
                domain_info,
                oauth2: None,
                reauth: None,
                error,
            };

            (
                jar,
                LoginView::new(&state, display_ctx, username, remember_me),
            )
                .into_response()
        }
        Err(err_code) => UnrecoverableErrorView {
            err_code,
            operation_id: kopid.eventid,
            domain_info,
        }
        .into_response(),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoginBeginForm {
    username: String,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    password: Option<String>,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    totp: Option<String>,
    #[serde(default)]
    remember_me: Option<u8>,
    // Kubidm: the button of the page asked for this method, see `signin_policy.rs`.
    #[serde(default)]
    mech: Option<AuthMech>,
}

pub async fn view_login_begin_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    Form(login_begin_form): Form<LoginBeginForm>,
) -> Response {
    let LoginBeginForm {
        username,
        password,
        totp,
        remember_me,
        mech,
    } = login_begin_form;

    trace!(?remember_me);

    // Init the login.
    let inter = state // This may change in the future ...
        .qe_r_ref
        .handle_auth(
            None,
            AuthStep::Init2 {
                username: username.clone(),
                issue: AuthIssueSession::Cookie,
                privileged: false,
            },
            kopid.eventid,
            client_auth_info.clone(),
        )
        .await;
    let inter = begin_with(&state, inter, mech, kopid.eventid, &client_auth_info).await;

    let remember_me = remember_me.is_some();

    let session_context = SessionContext {
        id: None,
        username: username.clone(),
        password,
        totp,
        remember_me,
        after_auth_loc: None,
        by_provider: false,
        chosen: false,
    };

    let mut display_ctx = LoginDisplayCtx {
        domain_info: domain_info.clone(),
        oauth2: None,
        reauth: None,
        error: None,
    };

    // Now process the response if ok.
    match inter {
        Ok(ar) => {
            match view_login_step(
                state,
                kopid.clone(),
                jar,
                ar,
                client_auth_info,
                session_context,
                display_ctx,
            )
            .await
            {
                Ok(r) => r,
                // Okay, these errors are actually REALLY bad.
                Err(err_code) => UnrecoverableErrorView {
                    err_code,
                    operation_id: kopid.eventid,
                    domain_info,
                }
                .into_response(),
            }
        }
        // Probably needs to be way nicer on login, especially something like no matching users ...
        Err(err_code) => match err_code {
            OperationError::NoMatchingEntries => {
                display_ctx.error = Some(LoginError::InvalidUsername);
                LoginView::new(&state, display_ctx, username, remember_me).into_response()
            }
            _ => UnrecoverableErrorView {
                err_code,
                operation_id: kopid.eventid,
                domain_info,
            }
            .into_response(),
        },
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoginMechForm {
    mech: AuthMech,
}

pub async fn view_login_mech_choose_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    Form(login_mech_form): Form<LoginMechForm>,
) -> Response {
    let mut session_context =
        cookies::get_signed::<SessionContext>(&state, &jar, COOKIE_AUTH_SESSION_ID)
            .unwrap_or_default();
    session_context.chosen = true;

    debug!("Session ID: {:?}", session_context.id);

    let LoginMechForm { mech } = login_mech_form;

    let inter = state // This may change in the future ...
        .qe_r_ref
        .handle_auth(
            session_context.id,
            AuthStep::Begin(mech),
            kopid.eventid,
            client_auth_info.clone(),
        )
        .await;

    let display_ctx = LoginDisplayCtx {
        domain_info: domain_info.clone(),
        oauth2: None,
        reauth: None,
        error: None,
    };

    // Now process the response if ok.
    match inter {
        Ok(ar) => {
            match view_login_step(
                state,
                kopid.clone(),
                jar,
                ar,
                client_auth_info,
                session_context,
                display_ctx,
            )
            .await
            {
                Ok(r) => r,
                // Okay, these errors are actually REALLY bad.
                Err(err_code) => UnrecoverableErrorView {
                    err_code,
                    operation_id: kopid.eventid,
                    domain_info,
                }
                .into_response(),
            }
        }
        // Kubidm: this server does not know the pending sign-in.
        Err(OperationError::InvalidSessionState) => sign_in_gone(
            || state.qe_r_ref.sign_in_providers(),
            display_ctx,
            session_context,
            &client_auth_info,
            kopid.eventid,
        ),
        // Probably needs to be way nicer on login, especially something like no matching users ...
        Err(err_code) => UnrecoverableErrorView {
            err_code,
            operation_id: kopid.eventid,
            domain_info,
        }
        .into_response(),
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoginTotpForm {
    #[serde(default, deserialize_with = "empty_string_as_none")]
    password: Option<String>,
    totp: String,
    // Kubidm: the method was chosen from a list, see SignInStep.
    #[serde(default)]
    chosen: Option<u8>,
}

pub async fn view_login_totp_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    mut jar: CookieJar,
    Form(login_totp_form): Form<LoginTotpForm>,
) -> Response {
    let chosen = login_totp_form.chosen.is_some();
    // trim leading and trailing white space.
    let totp = match u32::from_str(login_totp_form.totp.trim()) {
        Ok(val) => val,
        Err(_) => {
            let display_ctx = LoginDisplayCtx {
                domain_info,
                oauth2: None,
                reauth: None,
                error: None,
            };
            let session_context =
                cookies::get_signed::<SessionContext>(&state, &jar, COOKIE_AUTH_SESSION_ID)
                    .unwrap_or_default();
            let step = SignInStep::new(
                &display_ctx,
                &session_context.username,
                &client_auth_info,
                &jar,
            )
            .choice(chosen, session_context.remember_me);
            let typed = login_totp_form.totp.trim().to_string();
            // If not an int, we need to re-render with an error
            return LoginTotpView {
                display_ctx,
                step,
                totp: typed.clone(),
                errors: LoginTotpError::Syntax { typed },
            }
            .into_response();
        }
    };

    // In some flows the PW manager may not have autocompleted the pw until
    // this point. This could be due to a re-auth flow which skips the username
    // prompt, the use of remember-me+return which then skips the autocomplete.
    //
    // In the case the pw *is* bg filled, we need to add it to the session context
    // here.
    //
    // It's probably not "optimal" to be getting the context out and signing it
    // here to re-add it, but it also helps keep the flow neater in general.

    if let Some(password_autofill) = login_totp_form.password {
        let mut session_context =
            cookies::get_signed::<SessionContext>(&state, &jar, COOKIE_AUTH_SESSION_ID)
                .unwrap_or_default();

        session_context.password = Some(password_autofill);

        // If we can't write this back to the jar, we warn and move on.
        if let Ok(update_jar) = add_session_cookie(&state, jar.clone(), &session_context) {
            jar = update_jar;
        } else {
            warn!("Unable to update session_context, ignoring...");
        }
    }

    let auth_cred = AuthCredential::Totp(totp);
    credential_step(
        state,
        kopid,
        jar,
        client_auth_info,
        auth_cred,
        domain_info,
        chosen,
    )
    .await
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoginPwForm {
    password: String,
}

pub async fn view_login_pw_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    Form(login_pw_form): Form<LoginPwForm>,
) -> Response {
    let auth_cred = AuthCredential::Password(login_pw_form.password);
    credential_step(
        state,
        kopid,
        jar,
        client_auth_info,
        auth_cred,
        domain_info,
        false,
    )
    .await
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoginBackupCodeForm {
    backupcode: String,
    // Kubidm: as in LoginTotpForm.
    #[serde(default)]
    chosen: Option<u8>,
}

pub async fn view_login_backupcode_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    Form(login_bc_form): Form<LoginBackupCodeForm>,
) -> Response {
    // People (like me) may copy-paste the bc with whitespace that causes issues. Trim it now.
    let trimmed = login_bc_form.backupcode.trim().to_string();
    let auth_cred = AuthCredential::BackupCode(trimmed);
    credential_step(
        state,
        kopid,
        jar,
        client_auth_info,
        auth_cred,
        domain_info,
        login_bc_form.chosen.is_some(),
    )
    .await
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JsonedPublicKeyCredential {
    cred: String,
}

pub async fn view_login_passkey_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    Form(assertion): Form<JsonedPublicKeyCredential>,
) -> Response {
    let result = serde_json::from_str::<Box<PublicKeyCredential>>(assertion.cred.as_str());
    match result {
        Ok(pkc) => {
            let auth_cred = AuthCredential::Passkey(pkc);
            credential_step(
                state,
                kopid,
                jar,
                client_auth_info,
                auth_cred,
                domain_info,
                false,
            )
            .await
        }
        Err(e) => {
            error!(err = ?e, "Unable to deserialize credential submission");
            HtmxError::new(&kopid, OperationError::SerdeJsonError, domain_info).into_response()
        }
    }
}

pub async fn view_login_seckey_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    // Kubidm: pkhtml.js submits the same form for a security key as for a passkey, not JSON.
    Form(assertion): Form<JsonedPublicKeyCredential>,
) -> Response {
    let result = serde_json::from_str::<Box<PublicKeyCredential>>(assertion.cred.as_str());
    match result {
        Ok(pkc) => {
            let auth_cred = AuthCredential::SecurityKey(pkc);
            credential_step(
                state,
                kopid,
                jar,
                client_auth_info,
                auth_cred,
                domain_info,
                false,
            )
            .await
        }
        Err(e) => {
            error!(err = ?e, "Unable to deserialize credential submission");
            HtmxError::new(&kopid, OperationError::SerdeJsonError, domain_info).into_response()
        }
    }
}

/// Kubidm: the button of an outside identity provider.
#[derive(Debug, Clone, Deserialize)]
pub struct LoginProviderForm {
    provider: Uuid,
}

/// Kubidm: go to a provider without a username, see `provider_sign_in.rs` in `kubidmd_lib`. Nobody
/// is known until the provider has answered, so nothing here or on the way there names an account.
pub async fn view_login_provider_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    Form(LoginProviderForm { provider }): Form<LoginProviderForm>,
) -> Response {
    let inter = state
        .qe_r_ref
        .handle_auth(
            None,
            AuthStep::InitProvider {
                provider,
                issue: AuthIssueSession::Cookie,
            },
            kopid.eventid,
            client_auth_info.clone(),
        )
        .await;

    let result = match inter {
        Ok(ar) => {
            let display_ctx = LoginDisplayCtx {
                domain_info: domain_info.clone(),
                oauth2: None,
                reauth: None,
                error: None,
            };
            // Nothing of the form goes into the context. So the place to go to after this sign-in is
            // never an address that somebody sent.
            view_login_step(
                state,
                kopid.clone(),
                jar,
                ar,
                client_auth_info,
                SessionContext {
                    by_provider: true,
                    ..Default::default()
                },
                display_ctx,
            )
            .await
        }
        Err(err_code) => Err(err_code),
    };

    result.unwrap_or_else(|err_code| {
        UnrecoverableErrorView {
            err_code,
            operation_id: kopid.eventid,
            domain_info,
        }
        .into_response()
    })
}

// Kubidm: a provider can answer with an `error` and no code, and say which one it is in `iss`.
#[derive(Deserialize)]
pub struct Oauth2AuthorisationResponse {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    iss: Option<String>,
}

impl From<Oauth2AuthorisationResponse> for AuthCredential {
    fn from(response: Oauth2AuthorisationResponse) -> Self {
        let Oauth2AuthorisationResponse {
            code,
            state,
            error,
            iss,
        } = response;
        // Some providers send every field, also the empty ones.
        let error = error.filter(|error| !error.is_empty());
        match (error, code) {
            (None, Some(code)) => Self::OAuth2AuthorisationResponse { code, state, iss },
            // An answer with neither of them is as good as an error.
            (error, _) => Self::OAuth2AuthorisationRefused {
                error: error.unwrap_or_default(),
                state,
            },
        }
    }
}

pub async fn view_login_oauth2_landing(
    State(app_state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    Query(response): Query<Oauth2AuthorisationResponse>,
) -> Response {
    // Kubidm: a browser without the cookie of a sign-in did not start one here.
    if cookies::get_signed::<SessionContext>(&app_state, &jar, COOKIE_AUTH_SESSION_ID)
        .is_none_or(|session_context| session_context.id.is_none())
    {
        let display_ctx = LoginDisplayCtx {
            domain_info,
            oauth2: None,
            reauth: None,
            error: None,
        };
        return sign_in_gone(
            || app_state.qe_r_ref.sign_in_providers(),
            display_ctx,
            SessionContext::default(),
            &client_auth_info,
            kopid.eventid,
        );
    }

    credential_step(
        app_state,
        kopid,
        jar,
        client_auth_info,
        response.into(),
        domain_info,
        false,
    )
    .await
}

/// Kubidm: this server does not know the pending sign-in. It keeps them in memory and drops them after
/// a while, but we can't tell that this is the cause, so the page does not claim it. Offer to start
/// again.
fn sign_in_gone(
    providers: impl FnOnce() -> Vec<SignInProvider>,
    mut display_ctx: LoginDisplayCtx,
    session_context: SessionContext,
    client_auth_info: &ClientAuthInfo,
    operation_id: Uuid,
) -> Response {
    let signed_in = client_auth_info.pre_validated_session_metadata().is_ok();
    if signed_in && session_context.username.is_empty() {
        // They only confirm who they are, and stay signed in.
        return LoginDeniedView {
            display_ctx,
            reason: SIGN_IN_GONE.to_string(),
            operation_id,
            signed_in,
        }
        .into_response();
    }
    display_ctx.error = Some(LoginError::Gone);
    LoginView::with_providers(
        providers,
        display_ctx,
        session_context.username,
        session_context.remember_me,
    )
    .into_response()
}

async fn credential_step(
    state: ServerState,
    kopid: KOpId,
    jar: CookieJar,
    client_auth_info: ClientAuthInfo,
    auth_cred: AuthCredential,
    domain_info: DomainInfoRead,
    chosen: bool,
) -> Response {
    let mut session_context =
        cookies::get_signed::<SessionContext>(&state, &jar, COOKIE_AUTH_SESSION_ID)
            .unwrap_or_default();
    session_context.chosen = chosen;

    let display_ctx = LoginDisplayCtx {
        domain_info: domain_info.clone(),
        oauth2: None,
        reauth: None,
        error: None,
    };

    let inter = state // This may change in the future ...
        .qe_r_ref
        .handle_auth(
            session_context.id,
            AuthStep::Cred(auth_cred),
            kopid.eventid,
            client_auth_info.clone(),
        )
        .await;

    // Now process the response if ok.
    match inter {
        Ok(ar) => {
            match view_login_step(
                state,
                kopid.clone(),
                jar,
                ar,
                client_auth_info,
                session_context,
                display_ctx.clone(),
            )
            .await
            {
                Ok(r) => r,
                // Okay, these errors are actually REALLY bad.
                Err(err_code) => UnrecoverableErrorView {
                    err_code,
                    operation_id: kopid.eventid,
                    domain_info: display_ctx.domain_info,
                }
                .into_response(),
            }
        }
        // Kubidm: this server does not know the pending sign-in.
        Err(OperationError::InvalidSessionState) => sign_in_gone(
            || state.qe_r_ref.sign_in_providers(),
            display_ctx,
            session_context,
            &client_auth_info,
            kopid.eventid,
        ),
        // Probably needs to be way nicer on login, especially something like no matching users ...
        Err(err_code) => UnrecoverableErrorView {
            err_code,
            operation_id: kopid.eventid,
            domain_info,
        }
        .into_response(),
    }
}

async fn view_login_step(
    state: ServerState,
    kopid: KOpId,
    mut jar: CookieJar,
    auth_result: AuthResult,
    client_auth_info: ClientAuthInfo,
    mut session_context: SessionContext,
    display_ctx: LoginDisplayCtx,
) -> Result<Response, OperationError> {
    trace!(?auth_result);

    let AuthResult {
        state: mut auth_state,
        sessionid,
    } = auth_result;
    session_context.id = Some(sessionid);
    let step = SignInStep::new(
        &display_ctx,
        &session_context.username,
        &client_auth_info,
        &jar,
    )
    .choice(session_context.chosen, session_context.remember_me);

    // This lets us break out the loop in case of a fault. Take that halting problem!
    // Kubidm: a federation login takes up to five steps (the token exchange, the JWKS, a
    // JWKS refresh, the introspection, and the result). Leave some headroom.
    let mut safety = 8;

    // Unlike the api version, only set the cookie.
    let response = loop {
        if safety == 0 {
            error!("loop safety triggered - auth state was unable to resolve. This should NEVER HAPPEN.");
            debug_assert!(false);
            return Err(OperationError::InvalidSessionState);
        }
        // The slow march to the heat death of the loop.
        safety -= 1;

        match auth_state {
            AuthState::Choose(mut allowed) => {
                debug!("🧩 -> AuthState::Choose");

                jar = add_session_cookie(&state, jar, &session_context)?;

                let res = match allowed.len() {
                    // Should never happen.
                    0 => {
                        error!("auth state choose allowed mechs is empty");
                        UnrecoverableErrorView {
                            err_code: OperationError::InvalidState,
                            operation_id: kopid.eventid,
                            domain_info: display_ctx.domain_info,
                        }
                        .into_response()
                    }
                    1 => {
                        #[allow(clippy::indexing_slicing)]
                        // Length checked correctly.
                        let mech = allowed[0].clone();
                        // submit the choice and then loop updating our auth_state.
                        let inter = state // This may change in the future ...
                            .qe_r_ref
                            .handle_auth(
                                Some(sessionid),
                                AuthStep::Begin(mech),
                                kopid.eventid,
                                client_auth_info.clone(),
                            )
                            .await?;

                        // Set the state now for the next loop.
                        auth_state = inter.state;

                        // Autoselect was hit.
                        continue;
                    }

                    // Render the list of options.
                    _ => {
                        allowed.sort_unstable();
                        // Put strongest first.
                        allowed.reverse();

                        let mechs: Vec<_> = allowed
                            .into_iter()
                            .enumerate()
                            .map(|(i, m)| Mech {
                                value: m.to_value(),
                                title: method_text(&m).0,
                                help: method_text(&m).1,
                                name: m,
                                // Auto focus the first item, it's the strongest
                                // mechanism and the one we should optimise for.
                                autofocus: i == 0,
                            })
                            .collect();

                        LoginMechView {
                            display_ctx,
                            step,
                            mechs,
                        }
                        .into_response()
                    }
                };
                // break acts as return in a loop.
                break res;
            }
            AuthState::Continue(allowed) => {
                // Reauth inits its session here so we need to be able to add it's cookie here.
                jar = add_session_cookie(&state, jar, &session_context)?;

                let res = match allowed.len() {
                    // Shouldn't be possible.
                    0 => {
                        error!("auth state continued allowed mechs is empty");
                        UnrecoverableErrorView {
                            err_code: OperationError::InvalidState,
                            operation_id: kopid.eventid,
                            domain_info: display_ctx.domain_info,
                        }
                        .into_response()
                    }
                    1 => {
                        #[allow(clippy::indexing_slicing)]
                        // Length checked correctly.
                        let auth_allowed = allowed[0].clone();

                        match auth_allowed {
                            AuthAllowed::Totp => LoginTotpView {
                                display_ctx,
                                step,
                                totp: session_context.totp.clone().unwrap_or_default(),
                                errors: LoginTotpError::default(),
                            }
                            .into_response(),
                            AuthAllowed::Password => LoginPasswordView {
                                display_ctx,
                                step,
                                password: session_context.password.clone().unwrap_or_default(),
                            }
                            .into_response(),
                            AuthAllowed::BackupCode => {
                                LoginBackupCodeView { display_ctx, step }.into_response()
                            }
                            AuthAllowed::SecurityKey(chal) => {
                                let chal_json = serde_json::to_vec(&chal)
                                    .map(|data| general_purpose::STANDARD.encode(data))
                                    .map_err(|_| OperationError::SerdeJsonError)?;
                                LoginWebauthnView {
                                    display_ctx,
                                    step,
                                    passkey: false,
                                    challenge: chal_json,
                                }
                                .into_response()
                            }
                            AuthAllowed::Passkey(chal) => {
                                let chal_json = serde_json::to_vec(&chal)
                                    .map(|data| general_purpose::STANDARD.encode(data))
                                    .map_err(|_| OperationError::SerdeJsonError)?;
                                LoginWebauthnView {
                                    display_ctx,
                                    step,
                                    passkey: true,
                                    challenge: chal_json,
                                }
                                .into_response()
                            }
                            _ => return Err(OperationError::InvalidState),
                        }
                    }
                    _ => {
                        // We have changed auth session to only ever return one possibility, and
                        // that one option encodes the possible challenges.
                        return Err(OperationError::InvalidState);
                    }
                };

                // break acts as return in a loop.
                break res;
            }
            AuthState::External(external) => {
                debug!("🧩 -> AuthState::External");
                match external {
                    AuthExternal::OAuth2AuthorisationRequest {
                        mut authorisation_url,
                        request,
                    } => {
                        // Encode the request
                        let Ok(encoded) = serde_urlencoded::to_string(&request) else {
                            error!("Unable to encode request, THIS IS A BUG!!!");
                            return Err(OperationError::InvalidState);
                        };

                        authorisation_url.set_query(Some(&encoded));

                        // Kubidm: the button of a provider starts here, without a step before it.
                        jar = add_session_cookie(&state, jar, &session_context)?;
                        jar = keep_app_request(&state, jar);

                        let res = Redirect::to(authorisation_url.as_str()).into_response();
                        break res;
                    }
                    AuthExternal::OAuth2AccessTokenRequest {
                        token_url,
                        client_id,
                        client_secret,
                        request,
                    } => {
                        let response = submit_access_token_request(
                            &state.oauth2_client_http,
                            token_url,
                            client_id,
                            client_secret,
                            request,
                        )
                        .await?;

                        let auth_cred = AuthCredential::OAuth2AccessTokenResponse { response };

                        // submit the choice and then loop updating our auth_state.
                        let inter = state // This may change in the future ...
                            .qe_r_ref
                            .handle_auth(
                                Some(sessionid),
                                AuthStep::Cred(auth_cred),
                                kopid.eventid,
                                client_auth_info.clone(),
                            )
                            .await?;

                        // Set the state now for the next loop.
                        auth_state = inter.state;
                        continue;
                    }
                    AuthExternal::OAuth2AccessTokenIntrospectionRequest {
                        introspection_url,
                        client_id,
                        client_secret,
                        request,
                    } => {
                        let response = submit_access_token_introspect_request(
                            &state.oauth2_client_http,
                            introspection_url,
                            client_id,
                            client_secret,
                            request,
                        )
                        .await?;

                        let auth_cred =
                            AuthCredential::OAuth2AccessTokenIntrospectResponse { response };

                        // submit the choice and then loop updating our auth_state.
                        let inter = state // This may change in the future ...
                            .qe_r_ref
                            .handle_auth(
                                Some(sessionid),
                                AuthStep::Cred(auth_cred),
                                kopid.eventid,
                                client_auth_info.clone(),
                            )
                            .await?;

                        // Set the state now for the next loop.
                        auth_state = inter.state;
                        continue;
                    }
                    // Kubidm: the provider's JWKS, to verify the id_token.
                    AuthExternal::OAuth2JwksRequest {
                        provider_id,
                        jwks_uri,
                        refresh,
                    } => {
                        let keys = state
                            .oauth2_client_http
                            .provider_jwks(provider_id, jwks_uri, refresh, Instant::now())
                            .await?;

                        let auth_cred = AuthCredential::OAuth2JwksResponse { keys };

                        let inter = state
                            .qe_r_ref
                            .handle_auth(
                                Some(sessionid),
                                AuthStep::Cred(auth_cred),
                                kopid.eventid,
                                client_auth_info.clone(),
                            )
                            .await?;

                        auth_state = inter.state;
                        continue;
                    }
                }
            }
            AuthState::Success(token, issue) => {
                debug!("🧩 -> AuthState::Success");

                match issue {
                    AuthIssueSession::Token => {
                        error!(
                            "Impossible state, should not receive token in a htmx view auth flow"
                        );
                        return Err(OperationError::InvalidState);
                    }
                    AuthIssueSession::Cookie => {
                        // Update jar
                        let token_str = token.to_string();

                        // Important - this can be make unsigned as token_str has its own
                        // signatures.
                        let mut bearer_cookie =
                            cookies::make_unsigned(&state, COOKIE_BEARER_TOKEN, token_str.clone());
                        // Important - can be permanent as the token has its own expiration time internally
                        bearer_cookie.make_permanent();

                        jar = if session_context.remember_me {
                            // Important - can be unsigned as username is just for remember
                            // me and no other purpose.
                            let mut username_cookie = cookies::make_unsigned(
                                &state,
                                COOKIE_USERNAME,
                                session_context.username.clone(),
                            );
                            username_cookie.make_permanent();
                            jar.add(username_cookie)
                        } else if session_context.by_provider {
                            // Kubidm: nobody typed a username, so the remembered one stays.
                            jar
                        } else {
                            cookies::destroy(jar, COOKIE_USERNAME, &state)
                        };

                        jar = jar.add(bearer_cookie);

                        jar = cookies::destroy(jar, COOKIE_AUTH_SESSION_ID, &state);

                        // Now, we need to decided where to go.
                        let res = if jar.get(COOKIE_OAUTH2_REQ).is_some() {
                            Redirect::to(Urls::Oauth2Resume.as_ref()).into_response()
                        } else if let Some(auth_loc) = session_context.after_auth_loc {
                            Redirect::to(auth_loc.as_str()).into_response()
                        } else {
                            Redirect::to(Urls::Apps.as_ref()).into_response()
                        };

                        break res;
                    }
                }
            }
            AuthState::Denied(reason) => {
                debug!("🧩 -> AuthState::Denied");
                jar = cookies::destroy(jar, COOKIE_AUTH_SESSION_ID, &state);

                break LoginDeniedView {
                    display_ctx,
                    reason,
                    operation_id: kopid.eventid,
                    signed_in: client_auth_info.pre_validated_session_metadata().is_ok(),
                }
                .into_response();
            }
        }
    };

    Ok((jar, response).into_response())
}

/// Kubidm: a browser doesn't send a strict cookie when another site sends the person back. Without
/// this the application that waits for the sign-in is forgotten at the provider. The request itself
/// is no secret, and it is signed: `/ui/oauth2` takes the same one from any site.
fn keep_app_request(state: &ServerState, jar: CookieJar) -> CookieJar {
    let Some(request) = cookies::get_unsigned(&jar, COOKIE_OAUTH2_REQ).map(str::to_string) else {
        return jar;
    };
    let mut cookie = cookies::make_unsigned(state, COOKIE_OAUTH2_REQ, request);
    cookie.set_same_site(SameSite::Lax);
    cookie.set_max_age(time::Duration::minutes(15));
    jar.add(cookie)
}

fn add_session_cookie(
    state: &ServerState,
    jar: CookieJar,
    session_context: &SessionContext,
) -> Result<CookieJar, OperationError> {
    cookies::make_signed(state, COOKIE_AUTH_SESSION_ID, session_context)
        .map(|mut cookie| {
            // Needs to be lax now for when we come back from an oauth2 trust
            cookie.set_same_site(SameSite::Lax);
            jar.add(cookie)
        })
        .ok_or(OperationError::InvalidSessionState)
}

// Kubidm: the pages of the sign-in steps.
#[cfg(test)]
#[path = "login_tests.rs"]
mod tests;
