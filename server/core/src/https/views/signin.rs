//! Kubidm: what the sign-in steps say around their forms. The steps themselves are in `login.rs`.

use super::{
    band::Band,
    constants::Urls,
    login::{LoginDisplayCtx, LoginError, LoginTotpError, LoginView, ReauthPurpose},
};
use crate::https::ServerState;
use axum_extra::extract::cookie::CookieJar;
use kubidm_proto::{internal::COOKIE_OAUTH2_REQ, v1::AuthMech};
use kubidmd_lib::{idm::provider_sign_in::SignInProvider, prelude::ClientAuthInfo};
use std::borrow::Cow;

/// What a step asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ask {
    Method,
    Passkey,
    SecurityKey,
    Code,
    BackupCode,
    Password,
}

/// What the steps after the username have in common.
#[derive(Debug, Clone, Default)]
pub(super) struct SignInStep {
    /// The username as it was typed, or the name of the account that is signed in and confirms it.
    pub(super) who: Option<String>,
    /// This account is signed in already.
    pub(super) confirming: bool,
    /// The visitor chose this method from a list, so there is another one. An account with one
    /// method never sees the list, and this must not hint at it either.
    pub(super) other_method: bool,
    pub(super) remember_me: bool,
    /// An application waits for this sign-in.
    pub(super) app_waits: bool,
}

impl SignInStep {
    pub(super) fn new(
        display_ctx: &LoginDisplayCtx,
        username: &str,
        client_auth_info: &ClientAuthInfo,
        jar: &CookieJar,
    ) -> Self {
        // Only the steps of a confirmation have no username, as nobody typed one.
        let signed_in_as = match &display_ctx.reauth {
            Some(reauth) => Some(reauth.username.clone()),
            None if username.is_empty() => client_auth_info
                .pre_validated_session_metadata()
                .ok()
                .map(|session| session.spn.clone()),
            None => None,
        };
        let confirming = signed_in_as.is_some();
        SignInStep {
            who: signed_in_as
                .map(|spn| short_name(&spn).to_string())
                .or_else(|| (!username.is_empty()).then(|| username.to_string())),
            confirming,
            other_method: false,
            remember_me: false,
            app_waits: jar.get(COOKIE_OAUTH2_REQ).is_some(),
        }
    }

    pub(super) fn choice(mut self, other_method: bool, remember_me: bool) -> Self {
        self.other_method = other_method;
        self.remember_me = remember_me;
        self
    }

    /// Whether this confirmation lets the account change its own data for a while.
    pub(super) fn unlocks(&self, display_ctx: &LoginDisplayCtx) -> bool {
        matches!(
            &display_ctx.reauth,
            Some(reauth) if !matches!(reauth.purpose, ReauthPurpose::OAuth2 { .. })
        )
    }

    /// Where someone else can sign in. The way over the application keeps its request: the plain
    /// sign-in page forgets it.
    pub(super) fn change_account(&self) -> Urls {
        if self.app_waits {
            Urls::Oauth2Resume
        } else {
            Urls::Login
        }
    }

    pub(super) fn band(&self, display_ctx: &LoginDisplayCtx, ask: Ask) -> Band {
        let band = Band::new(&display_ctx.domain_info);

        // The first step of a confirmation says why we ask again.
        if let Some(reauth) = &display_ctx.reauth {
            let band = band
                .text("Confirm that you are still ")
                .person(short_name(&reauth.username));
            return match &reauth.purpose {
                ReauthPurpose::ProfileSettings => {
                    band.note("You are about to change your profile or settings.")
                }
                ReauthPurpose::Decision(what) => band.note(format!(
                    "You are about to decide on {what}. You see it again before you do."
                )),
                ReauthPurpose::OAuth2 { client_name } => band
                    .text(" to continue to ")
                    .app(client_name.clone(), None)
                    .note("This app needs a recent sign-in."),
            };
        }

        let (with_name, without_name) = match ask {
            Ask::Method => ("Choose how to sign in as ", "Choose how to sign in"),
            Ask::Passkey => (
                "Confirm with your passkey that you are ",
                "Confirm with your passkey that it is you",
            ),
            Ask::SecurityKey => (
                "Confirm with your security key that you are ",
                "Confirm with your security key that it is you",
            ),
            Ask::Password => ("Now the password for ", "Now your password"),
            Ask::Code => ("", "Enter the code from your authenticator app"),
            Ask::BackupCode => ("", "Enter one of your backup codes"),
        };
        let band = match &self.who {
            Some(who) if !with_name.is_empty() => band.text(with_name).person(who.clone()),
            _ => band.text(without_name),
        };
        match ask {
            Ask::Method | Ask::Passkey => band,
            Ask::SecurityKey | Ask::Code | Ask::BackupCode => {
                band.note("Your password comes next.")
            }
            Ask::Password => band.note("This is the last step."),
        }
    }
}

/// The part of an SPN before the domain.
fn short_name(spn: &str) -> &str {
    spn.split_once('@').map_or(spn, |(name, _)| name)
}

/// The sentence of the page that asks for the username. The heading of the branding settings
/// takes the place of the last one, but never of the name of a waiting application: people need to
/// see where they are going. The notice of the settings is in `templates/login.html`.
fn greeting(display_ctx: &LoginDisplayCtx) -> Band {
    let band = Band::new(&display_ctx.domain_info);
    match &display_ctx.oauth2 {
        // The images of applications are only served to people who are signed in.
        Some(oauth2) => band
            .text("Sign in to continue to ")
            .app(oauth2.client_name.clone(), None),
        None => {
            let heading = band.brand.login_heading.clone();
            band.text(heading.map_or("Sign in to continue".into(), Cow::Owned))
        }
    }
}

impl LoginView {
    /// The first page of a sign-in, with the button of each provider that has one.
    pub(super) fn new(
        state: &ServerState,
        display_ctx: LoginDisplayCtx,
        username: String,
        remember_me: bool,
    ) -> Self {
        let providers = || state.qe_r_ref.sign_in_providers();
        Self::with_providers(providers, display_ctx, username, remember_me)
    }

    /// The same, for the providers that the caller gives. They are only asked for if the page may have
    /// buttons.
    pub(super) fn with_providers(
        providers: impl FnOnce() -> Vec<SignInProvider>,
        display_ctx: LoginDisplayCtx,
        username: String,
        remember_me: bool,
    ) -> Self {
        // These pages may not send a form to another site, see the routes in `mod.rs`.
        let stays_here = matches!(
            &display_ctx.reauth,
            Some(reauth) if !matches!(reauth.purpose, ReauthPurpose::OAuth2 { .. })
        );
        let providers = if stays_here { Vec::new() } else { providers() };
        LoginView {
            display_ctx,
            username,
            remember_me,
            providers,
        }
    }

    pub(super) fn band(&self) -> Band {
        greeting(&self.display_ctx)
    }

    /// The error that belongs to the username, shown below it.
    pub(super) fn field_error(&self) -> Option<&LoginError> {
        self.display_ctx
            .error
            .as_ref()
            .filter(|error| matches!(error, LoginError::InvalidUsername))
    }

    /// Why someone who did nothing wrong has to sign in again, shown above the form.
    pub(super) fn notice(&self) -> Option<&LoginError> {
        self.display_ctx
            .error
            .as_ref()
            .filter(|error| !matches!(error, LoginError::InvalidUsername))
    }
}

/// The name of a method, and what to expect from it.
pub(super) fn method_text(mech: &AuthMech) -> (&'static str, &'static str) {
    match mech {
        AuthMech::Passkey => ("Passkey", "Quick, and fake sites cannot steal it."),
        AuthMech::PasswordSecurityKey => (
            "Password and security key",
            "Touch your key, then enter your password.",
        ),
        AuthMech::PasswordTotp => (
            "Password and authenticator code",
            "A 6-digit code from your app, then your password.",
        ),
        AuthMech::PasswordBackupCode => (
            "Password and backup code",
            "One of the codes you saved. Each works once.",
        ),
        AuthMech::Password => ("Password", "The password of this account."),
        AuthMech::OAuth2Trust => (
            "Another sign-in service",
            "You sign in there and then come back.",
        ),
        AuthMech::Anonymous => ("No account", "You see only what is public."),
    }
}

impl LoginTotpError {
    /// What is wrong with a code that is not a number.
    pub(super) fn text(&self) -> Option<String> {
        let LoginTotpError::Syntax { typed } = self else {
            return None;
        };
        Some(match typed.chars().find(|c| !c.is_ascii_digit()) {
            Some(letter) if letter.is_alphabetic() => {
                format!("A code has only numbers. You typed the letter {letter}.")
            }
            Some(space) if space.is_whitespace() => "Enter the code without spaces.".to_string(),
            Some(_) => "A code has only numbers.".to_string(),
            None => "This code is too long.".to_string(),
        })
    }
}
