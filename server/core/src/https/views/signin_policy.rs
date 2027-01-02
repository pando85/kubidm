//! Kubidm: what a person sees when the sign-in policies of an application stop them.
//!
//! The words are general on purpose. They never have the networks, the times or the name of a
//! policy: `SignInCause` does not even carry them. The only thing they name is what the person has
//! to sign in with.

use super::{
    band::Band,
    constants::Urls,
    login::{LoginDisplayCtx, LoginError, LoginView},
};
use crate::https::{extractors::DomainInfoRead, ServerState};
use askama::Template;
use askama_web::WebTemplate;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::cookie::CookieJar;
use kubidm_proto::{internal::COOKIE_USERNAME, v1::AuthMech};
use kubidmd_lib::{
    idm::{
        authentication::{AuthState, AuthStep},
        event::AuthResult,
        oauth2::{AuthorisationRequest, AuthoriseResponse, Oauth2Error},
        signin_policy::SignInCause,
    },
    prelude::*,
    value::CredentialType,
};

/// The page of someone who can't open an application now.
#[derive(Template, WebTemplate)]
#[template(path = "kit/sign_in_denied.html")]
pub(super) struct SignInDeniedView {
    pub(super) domain_info: DomainInfoRead,
    pub(super) operation_id: Uuid,
    pub(super) cause: SignInCause,
    /// The same request again.
    pub(super) request_url: Option<String>,
}

/// What the page says about a cause.
struct Words {
    title: &'static str,
    statement: &'static str,
    what: &'static str,
    next: &'static str,
    /// The button that opens the application again, unless that can't help.
    again: Option<&'static str>,
}

struct Again<'a> {
    label: &'static str,
    url: &'a str,
}

fn words(cause: SignInCause) -> Words {
    match cause {
        SignInCause::BrokenRules => Words {
            title: "No access",
            statement: "This app can't let anyone in right now",
            what: "The sign-in rules of this app are broken. You did nothing wrong, and signing in again does not help.",
            next: "Tell the people who manage this app.",
            again: None,
        },
        SignInCause::AccountState => Words {
            title: "No access",
            statement: "You can't open this app right now",
            what: "Your account is not valid at the moment, or your session has ended.",
            next: "Sign in again. If that does not help, ask your administrator.",
            again: Some("Sign in again"),
        },
        SignInCause::Time => Words {
            title: "No access",
            statement: "You can't open this app at this time",
            what: "This app can only be opened at certain times.",
            next: "Try again later. If you need it now, ask the people who manage it.",
            again: Some("Try again"),
        },
        SignInCause::Network => Words {
            title: "No access",
            statement: "You can't open this app from this network",
            what: "This app can only be opened from certain networks.",
            next: "Connect to the network or VPN that you use for work, then try again.",
            again: Some("Try again"),
        },
        SignInCause::SessionPending => Words {
            title: "One moment",
            statement: "We are still finishing your sign-in",
            what: "This takes only a moment.",
            next: "Then open the app again.",
            again: Some("Try again"),
        },
        SignInCause::Credential(minimum) => Words {
            title: "Sign in again",
            statement: match minimum {
                CredentialType::Passkey => "This app needs a passkey",
                CredentialType::AttestedPasskey => "This app needs an approved passkey",
                _ => "This app needs a stronger sign-in",
            },
            what: match minimum {
                CredentialType::Passkey => "You are signed in, but not with a passkey.",
                CredentialType::AttestedPasskey => {
                    "You are signed in, but not with a passkey that your organisation approved."
                }
                _ => "You are signed in, but not in a way that is strong enough for this app.",
            },
            next: stronger_sign_in_text(minimum),
            again: Some("Sign in again"),
        },
        SignInCause::AuthAge => Words {
            title: "Sign in again",
            statement: "This app needs a recent sign-in",
            what: "It has been too long since you signed in.",
            next: "Confirm that it is you to continue.",
            again: Some("Sign in again"),
        },
    }
}

/// The cause that takes the place of the application: the person is denied, or has to wait a moment
/// before the server can tell whether they have to sign in again. In the other cases they are sent
/// to sign in.
pub(super) fn cause_to_show(
    answer: &Result<AuthoriseResponse, Oauth2Error>,
    cause: Option<SignInCause>,
) -> Option<SignInCause> {
    let denied = matches!(answer, Err(Oauth2Error::AccessDenied));
    cause.filter(|cause| denied || *cause == SignInCause::SessionPending)
}

/// What to sign in with.
fn stronger_sign_in_text(minimum: CredentialType) -> &'static str {
    match minimum {
        CredentialType::Passkey => "Sign in again and use your passkey.",
        CredentialType::AttestedPasskey => {
            "Sign in again and use a passkey that your organisation approved."
        }
        _ => "Sign in again with a passkey, or with your password and a second step, such as a code from your app.",
    }
}

impl SignInDeniedView {
    pub(super) fn new(
        domain_info: DomainInfoRead,
        operation_id: Uuid,
        cause: SignInCause,
        auth_req: &AuthorisationRequest,
    ) -> Self {
        SignInDeniedView {
            domain_info,
            operation_id,
            cause,
            request_url: request_url(auth_req),
        }
    }

    fn words(&self) -> Words {
        words(self.cause)
    }

    fn band(&self) -> Band {
        Band::new(&self.domain_info)
            .text(self.words().statement)
            .focus()
    }

    /// What someone needs who can't sign in as the application wants. An approved passkey is
    /// something to ask for first.
    fn can_add(&self) -> Option<&'static str> {
        match self.cause {
            SignInCause::Credential(CredentialType::AttestedPasskey) => None,
            SignInCause::Credential(CredentialType::Passkey) => Some("a passkey"),
            SignInCause::Credential(_) => Some("a passkey or an authenticator app"),
            _ => None,
        }
    }

    /// The button that asks for the application again.
    fn again(&self) -> Option<Again<'_>> {
        Some(Again {
            label: self.words().again?,
            url: self.request_url.as_deref()?,
        })
    }

    /// Nothing is wrong while the server finishes a sign-in.
    fn is_for_support(&self) -> bool {
        !matches!(self.cause, SignInCause::SessionPending)
    }
}

/// The address that asks for the same again. After a sign-in the page can't just be loaded again,
/// because its address does not have the request.
fn request_url(auth_req: &AuthorisationRequest) -> Option<String> {
    serde_urlencoded::to_string(auth_req)
        .inspect_err(|err| error!(?err, "Unable to encode an authorisation request"))
        .ok()
        .map(|query| format!("/ui/oauth2?{query}"))
}

/// The sign-in page for someone who is signed in, but not in a way that is strong enough for the
/// application. It says so, and knows who they are.
pub(super) fn stronger_sign_in(
    jar: CookieJar,
    mut display_ctx: LoginDisplayCtx,
    minimum: CredentialType,
    client_auth_info: &ClientAuthInfo,
) -> Response {
    display_ctx.error = Some(LoginError::TooWeak(minimum));
    let remember_me = jar.get(COOKIE_USERNAME).is_some();
    let username = client_auth_info
        .pre_validated_session_metadata()
        .ok()
        .and_then(|session| session.spn.split('@').next())
        .unwrap_or_default()
        .to_string();
    (
        jar,
        LoginView {
            display_ctx,
            username,
            remember_me,
            // A sign-in through a provider is never strong enough for this.
            providers: Vec::new(),
        },
    )
        .into_response()
}

/// Shown above the form of that page.
pub(super) fn too_weak_text(minimum: CredentialType) -> String {
    let needs = match minimum {
        CredentialType::Passkey => "a passkey",
        CredentialType::AttestedPasskey => "an approved passkey",
        _ => "a stronger sign-in",
    };
    format!(
        "You are signed in, but this app needs {needs}. {}",
        stronger_sign_in_text(minimum)
    )
}

impl LoginView {
    /// Only a passkey helps, so the button leads straight to it.
    pub(super) fn needs_passkey(&self) -> bool {
        matches!(
            self.display_ctx.error,
            Some(LoginError::TooWeak(
                CredentialType::Passkey | CredentialType::AttestedPasskey
            ))
        )
    }

    /// Shown to everybody, because nobody has signed in on this page yet: it must not tell whether
    /// the account has a passkey.
    pub(super) fn without_passkey(&self) -> Option<&'static str> {
        match self.display_ctx.error {
            Some(LoginError::TooWeak(CredentialType::Passkey)) => Some(
                "No passkey yet? Sign in the way you usually do. After that we show you how to add one.",
            ),
            Some(LoginError::TooWeak(CredentialType::AttestedPasskey)) => {
                Some("You don't have one? Ask your administrator how to get it.")
            }
            _ => None,
        }
    }

    /// Whether signing in without a passkey leads to a page that helps to add one.
    pub(super) fn can_add_passkey(&self) -> bool {
        matches!(
            self.display_ctx.error,
            Some(LoginError::TooWeak(CredentialType::Passkey))
        )
    }
}

/// Goes on with the method that the button of the page asked for. An account that does not have it
/// sees its own methods, as without that button.
pub(super) async fn begin_with(
    state: &ServerState,
    begun: Result<AuthResult, OperationError>,
    wanted: Option<AuthMech>,
    eventid: Uuid,
    client_auth_info: &ClientAuthInfo,
) -> Result<AuthResult, OperationError> {
    let begun = begun?;
    let wanted = wanted.filter(|wanted| match &begun.state {
        AuthState::Choose(allowed) => allowed.contains(wanted),
        _ => false,
    });
    let Some(wanted) = wanted else {
        return Ok(begun);
    };
    state
        .qe_r_ref
        .handle_auth(
            Some(begun.sessionid),
            AuthStep::Begin(wanted),
            eventid,
            client_auth_info.clone(),
        )
        .await
}

#[cfg(test)]
#[path = "signin_policy_tests.rs"]
mod tests;
