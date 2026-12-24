use super::{
    band::Band,
    consent::ConsentView,
    constants::Urls,
    cookies,
    login::{LoginDisplayCtx, Oauth2Ctx},
    signin_policy::{stronger_sign_in, SignInDeniedView},
    UnrecoverableErrorView,
};
use crate::https::{
    extractors::{DomainInfo, DomainInfoRead, VerifiedClientInformation},
    middleware::KOpId,
    views::{
        errors::HtmxError,
        login::{Reauth, ReauthPurpose},
    },
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Query, State},
    http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
    response::{IntoResponse, Redirect, Response},
    Extension, Form,
};
use axum_extra::extract::cookie::{CookieJar, SameSite};
use axum_htmx::HX_REDIRECT;
use kubidm_proto::internal::COOKIE_OAUTH2_REQ;
use kubidmd_lib::{
    idm::{
        oauth2::{
            AuthorisationRequest, AuthorisationRequestContext, AuthoriseResponse, Oauth2Error,
        },
        signin_policy::{ExplainedAuthorisation, SignInCause},
    },
    prelude::*,
};
use serde::Deserialize;

#[cfg(feature = "dev-oauth2-device-flow")]
use axum::http::StatusCode;

#[derive(Template, WebTemplate)]
#[template(path = "oauth2_access_denied.html")]
struct AccessDeniedView {
    domain_info: DomainInfoRead,
    operation_id: Uuid,
}

impl AccessDeniedView {
    fn band(&self) -> Band {
        Band::new(&self.domain_info)
            .text("You can't open this app")
            .focus()
    }
}

#[derive(Default)]
enum AuthReqState {
    #[default]
    None,
    Initial(AuthorisationRequest),
    Resumed(AuthorisationRequest),
}

pub async fn view_index_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    Query(auth_req): Query<AuthorisationRequest>,
) -> Response {
    oauth2_auth_req(
        state,
        kopid,
        client_auth_info,
        domain_info,
        jar,
        AuthReqState::Initial(auth_req),
    )
    .await
}

pub async fn view_resume_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
) -> Response {
    let maybe_auth_req =
        cookies::get_signed::<AuthorisationRequest>(&state, &jar, COOKIE_OAUTH2_REQ)
            .map(AuthReqState::Resumed)
            .unwrap_or_default();

    oauth2_auth_req(
        state,
        kopid,
        client_auth_info,
        domain_info,
        jar,
        maybe_auth_req,
    )
    .await
}

async fn oauth2_auth_req(
    state: ServerState,
    kopid: KOpId,
    client_auth_info: ClientAuthInfo,
    domain_info: DomainInfoRead,
    jar: CookieJar,
    auth_req: AuthReqState,
) -> Response {
    // No matter what, we always clear the stored oauth2 cookie to prevent
    // ui loops
    let jar = cookies::destroy(jar, COOKIE_OAUTH2_REQ, &state);

    // If the auth_req was cross-signed, old, or just bad, error. But we have *cleared* it
    // from the cookie which means we won't see it again.

    let (auth_req, auth_req_ctx) = match auth_req {
        AuthReqState::Initial(ar) => (ar, AuthorisationRequestContext::default()),
        AuthReqState::Resumed(ar) => (ar, AuthorisationRequestContext::resumed_session()),
        AuthReqState::None => {
            error!("unable to resume session, no valid auth_req was found in the cookie. This cookie has been removed.");
            return (
                jar,
                UnrecoverableErrorView {
                    err_code: OperationError::UI0003InvalidOauth2Resume,
                    operation_id: kopid.eventid,
                    domain_info,
                },
            )
                .into_response();
        }
    };

    // Kubidm: with the cause if the sign-in policies stopped the person. It is only for the pages
    // of this person: never put it into a redirect, which the client would read.
    let ExplainedAuthorisation { answer: res, cause } = state
        .qe_r_ref
        .handle_oauth2_authorise_explained(
            client_auth_info.clone(),
            &auth_req,
            &auth_req_ctx,
            kopid.eventid,
        )
        .await;
    let denied = matches!(res, Err(Oauth2Error::AccessDenied));
    if let Some(cause) = cause.filter(|c| denied || *c == SignInCause::SessionPending) {
        let view = SignInDeniedView::new(domain_info, kopid.eventid, cause, &auth_req);
        return (jar, view).into_response();
    }

    match res {
        Ok(AuthoriseResponse::Permitted(success)) => {
            let redirect_uri = success.build_redirect_uri();
            (
                jar,
                [
                    (HX_REDIRECT, redirect_uri.as_str().to_string()),
                    (
                        ACCESS_CONTROL_ALLOW_ORIGIN,
                        redirect_uri.origin().ascii_serialization(),
                    ),
                ],
                Redirect::to(redirect_uri.as_str()),
            )
                .into_response()
        }
        Ok(AuthoriseResponse::ConsentRequested {
            client_name: _,
            scopes,
            pii_scopes: _,
            consent_token,
        }) => {
            // Kubidm: the consent token has everything we need to proceed, the details are what
            // we tell the user about it.
            match state
                .qe_r_ref
                .handle_oauth2_consent_details(
                    client_auth_info,
                    &auth_req.client_id,
                    &auth_req.redirect_uri,
                    &scopes,
                    kopid.eventid,
                )
                .await
            {
                Ok(details) => (
                    jar,
                    ConsentView {
                        domain_info,
                        details,
                        consent_token,
                    },
                )
                    .into_response(),
                Err(err) => {
                    error!(?err, eventid = ?kopid.eventid, "Unable to describe a consent request");
                    (
                        jar,
                        UnrecoverableErrorView {
                            err_code: OperationError::InvalidState,
                            operation_id: kopid.eventid,
                            domain_info,
                        },
                    )
                        .into_response()
                }
            }
        }
        Ok(AuthoriseResponse::ReauthenticationRequired { client_name }) => {
            // Sign the auth req and hide it in our cookie - we'll come back for
            // you later.
            let maybe_jar = cookies::make_signed(&state, COOKIE_OAUTH2_REQ, &auth_req)
                .map(|mut cookie| {
                    cookie.set_same_site(SameSite::Strict);
                    // Expire at the end of the session.
                    cookie.set_expires(None);
                    // Could experiment with this to a shorter value, but session should be enough.
                    cookie.set_max_age(time::Duration::minutes(15));
                    jar.clone().add(cookie)
                })
                .ok_or(OperationError::InvalidSessionState);

            let new_jar = match maybe_jar {
                Ok(jar) => jar,
                Err(err_code) => {
                    return (
                        jar,
                        UnrecoverableErrorView {
                            err_code,
                            operation_id: kopid.eventid,
                            domain_info,
                        },
                    )
                        .into_response();
                }
            };

            let session_md = match client_auth_info.pre_validated_session_metadata() {
                Ok(session_md) => session_md,
                Err(op_err) => {
                    return HtmxError::new(&kopid, op_err, domain_info.clone()).into_response()
                }
            };

            let display_ctx = LoginDisplayCtx {
                domain_info,
                oauth2: None,
                reauth: Some(Reauth {
                    username: session_md.spn.clone(),
                    purpose: ReauthPurpose::OAuth2 { client_name },
                }),
                error: None,
            };

            super::login::view_oauth2_reauth_get(
                state,
                client_auth_info,
                kopid,
                new_jar,
                display_ctx,
            )
            .await
        }
        Ok(AuthoriseResponse::AuthenticationRequired {
            client_name,
            login_hint,
        }) => {
            // Sign the auth req and hide it in our cookie - we'll come back for
            // you later.
            let maybe_jar = cookies::make_signed(&state, COOKIE_OAUTH2_REQ, &auth_req)
                .map(|mut cookie| {
                    cookie.set_same_site(SameSite::Strict);
                    // Expire at the end of the session.
                    cookie.set_expires(None);
                    // Could experiment with this to a shorter value, but session should be enough.
                    cookie.set_max_age(time::Duration::minutes(15));
                    jar.clone().add(cookie)
                })
                .ok_or(OperationError::InvalidSessionState);

            match maybe_jar {
                Ok(new_jar) => {
                    let display_ctx = LoginDisplayCtx {
                        domain_info,
                        oauth2: Some(Oauth2Ctx { client_name }),
                        reauth: None,
                        error: None,
                    };

                    // Kubidm: say why someone who is signed in has to sign in again.
                    if let Some(SignInCause::Credential(minimum)) = cause {
                        return stronger_sign_in(new_jar, display_ctx, minimum, &client_auth_info);
                    }

                    super::login::view_oauth2_get(new_jar, display_ctx, login_hint)
                }
                Err(err_code) => (
                    jar,
                    UnrecoverableErrorView {
                        err_code,
                        operation_id: kopid.eventid,
                        domain_info,
                    },
                )
                    .into_response(),
            }
        }
        Ok(AuthoriseResponse::Reject(rejection)) => {
            let redirect_uri = rejection.build_redirect_uri();
            (
                jar,
                [
                    (HX_REDIRECT, redirect_uri.as_str().to_string()),
                    (
                        ACCESS_CONTROL_ALLOW_ORIGIN,
                        redirect_uri.origin().ascii_serialization(),
                    ),
                ],
                Redirect::to(redirect_uri.as_str()),
            )
                .into_response()
        }
        Err(Oauth2Error::AccessDenied) => {
            // If scopes are not available for this account.
            (
                jar,
                AccessDeniedView {
                    domain_info,
                    operation_id: kopid.eventid,
                },
            )
                .into_response()
        }
        /*
        RFC - If the request fails due to a missing, invalid, or mismatching
              redirection URI, or if the client identifier is missing or invalid,
              the authorization server SHOULD inform the resource owner of the
              error and MUST NOT automatically redirect the user-agent to the
              invalid redirection URI.
        */
        // To further this, it appears that a malicious client configuration can set a phishing
        // site as the redirect URL, and then use that to trigger certain types of attacks. Instead
        // we do NOT redirect in an error condition, and just render the error ourselves.
        Err(err_code) => {
            error!(
                "Unable to authorise - Error ID: {:?} error: {}",
                kopid.eventid,
                &err_code.to_string()
            );

            (
                jar,
                UnrecoverableErrorView {
                    err_code: OperationError::InvalidState,
                    operation_id: kopid.eventid,
                    domain_info,
                },
            )
                .into_response()
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConsentForm {
    consent_token: String,
    #[serde(default)]
    #[allow(dead_code)] // TODO: do something with this
    redirect: Option<String>,
}

pub async fn view_consent_post(
    State(server_state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    Form(consent_form): Form<ConsentForm>,
) -> Result<Response, UnrecoverableErrorView> {
    let res = server_state
        .qe_w_ref
        .handle_oauth2_authorise_permit(client_auth_info, consent_form.consent_token, kopid.eventid)
        .await;

    match res {
        Ok(success) => {
            let jar = cookies::destroy(jar, COOKIE_OAUTH2_REQ, &server_state);

            if let Some(redirect) = consent_form.redirect {
                Ok((
                    jar,
                    [
                        (HX_REDIRECT, success.redirect_uri.as_str().to_string()),
                        (
                            ACCESS_CONTROL_ALLOW_ORIGIN,
                            success.redirect_uri.origin().ascii_serialization(),
                        ),
                    ],
                    Redirect::to(&redirect),
                )
                    .into_response())
            } else {
                let redirect_uri = success.build_redirect_uri();
                Ok((
                    jar,
                    [
                        (HX_REDIRECT, redirect_uri.as_str().to_string()),
                        (
                            ACCESS_CONTROL_ALLOW_ORIGIN,
                            redirect_uri.origin().ascii_serialization(),
                        ),
                    ],
                    Redirect::to(redirect_uri.as_str()),
                )
                    .into_response())
            }
        }
        Err(err_code) => {
            error!(
                "Unable to authorise - Error ID: {:?} error: {}",
                kopid.eventid,
                &err_code.to_string()
            );

            Err(UnrecoverableErrorView {
                err_code: OperationError::InvalidState,
                operation_id: kopid.eventid,
                domain_info,
            })
        }
    }
}

#[derive(Template, Debug, Clone, WebTemplate)]
#[cfg(feature = "dev-oauth2-device-flow")]
#[template(path = "oauth2_device_login.html")]
pub struct Oauth2DeviceLoginView {
    domain_info: DomainInfoRead,
    user_code: String,
}

#[cfg(feature = "dev-oauth2-device-flow")]
impl Oauth2DeviceLoginView {
    fn band(&self) -> Band {
        Band::new(&self.domain_info).text("Enter the code from your other device")
    }
}

#[derive(Debug, Clone, Deserialize)]
#[cfg(feature = "dev-oauth2-device-flow")]
pub(crate) struct QueryUserCode {
    pub user_code: Option<String>,
}

#[axum::debug_handler(state = ServerState)]
#[cfg(feature = "dev-oauth2-device-flow")]
pub async fn view_device_get(
    DomainInfo(domain_info): DomainInfo,
    Query(user_code): Query<QueryUserCode>,
) -> Result<Oauth2DeviceLoginView, (StatusCode, String)> {
    // TODO: if we have a valid auth session and the user code is valid, prompt the user to allow the session to start
    Ok(Oauth2DeviceLoginView {
        domain_info,
        user_code: user_code.user_code.unwrap_or("".to_string()),
    })
}

#[derive(Deserialize)]
#[cfg(feature = "dev-oauth2-device-flow")]
pub struct Oauth2DeviceLoginForm {
    // Only read once the TODO of `view_device_post` is done.
    #[allow(dead_code)]
    user_code: String,
    confirm_login: bool,
}

#[cfg(feature = "dev-oauth2-device-flow")]
#[axum::debug_handler]
pub async fn view_device_post(
    State(_state): State<ServerState>,
    Extension(_kopid): Extension<KOpId>,
    VerifiedClientInformation(_client_auth_info): VerifiedClientInformation,
    Form(form): Form<Oauth2DeviceLoginForm>,
) -> Result<String, (StatusCode, &'static str)> {
    debug!("User confirmed: {}", form.confirm_login);

    // TODO: when the user POST's this form we need to check the user code and see if it's valid
    // then start a login flow which ends up authorizing the token at the end.
    Err((StatusCode::NOT_IMPLEMENTED, "Not implemented yet"))
}
