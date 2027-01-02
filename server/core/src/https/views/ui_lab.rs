use super::{
    band::Band,
    constants::Urls,
    login::{LoginDeniedView, LoginDisplayCtx},
    navbar::{NavbarCtx, Page},
    signin_policy::SignInDeniedView,
};
use crate::https::extractors::DomainInfo;
use askama::Template;
use askama_web::WebTemplate;
use axum::{extract::Path, http::StatusCode};
use kubidmd_lib::{
    idm::{provider_sign_in::PROVIDER_SIGN_IN_REFUSED, signin_policy::SignInCause},
    prelude::Uuid,
    server::admin_pages::AdminPages,
    value::CredentialType,
};

#[derive(Template, WebTemplate)]
#[template(path = "ui_lab.html")]
pub(super) struct UiLabView;

pub(super) async fn view_lab_get() -> UiLabView {
    UiLabView
}

/// The band partials with every kind of name, one of them with markup.
fn example_band(domain_info: &kubidmd_lib::idm::server::DomainInfoRead) -> Band {
    Band::new(domain_info)
        .person("ines.varga")
        .text(" of ")
        .group("vpn_users")
        .text(" opens ")
        .app("<b>Team</b> Wiki", None)
        .text(" with ")
        .strong("3 rights")
        .note("One membership ends on 5 January 2027.")
}

#[derive(Template, WebTemplate)]
#[template(path = "kit/example_slim.html")]
pub(super) struct ExampleSlimView {
    navbar_ctx: NavbarCtx,
}

/// The slim band and the navigation, with every entry.
pub(super) async fn view_band_slim_get(DomainInfo(domain_info): DomainInfo) -> ExampleSlimView {
    let admin = AdminPages {
        people: true,
        groups: true,
        oauth2: true,
        providers: true,
        delegations: true,
        scim_targets: true,
        access_rules: true,
        sign_in_policies: true,
        server: true,
    };
    let spn = "ines.varga@idm.example.com";
    ExampleSlimView {
        navbar_ctx: NavbarCtx::from_parts(&domain_info, admin, spn, Page::People, 3)
            .say(|_| example_band(&domain_info)),
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "kit/example_facing.html")]
pub(super) struct ExampleFacingView {
    band: Band,
}

impl ExampleFacingView {
    fn band(&self) -> &Band {
        &self.band
    }
}

pub(super) async fn view_band_facing_get(DomainInfo(domain_info): DomainInfo) -> ExampleFacingView {
    ExampleFacingView {
        band: example_band(&domain_info),
    }
}

/// The page of someone whom a sign-in policy stopped, with each cause. Some can't be made with a
/// real policy: the server does not store a broken one.
pub(super) async fn view_sign_in_denied_get(
    DomainInfo(domain_info): DomainInfo,
    Path(cause): Path<String>,
) -> Result<SignInDeniedView, StatusCode> {
    let cause = match cause.as_str() {
        "rules" => SignInCause::BrokenRules,
        "account" => SignInCause::AccountState,
        "time" => SignInCause::Time,
        "network" => SignInCause::Network,
        "pending" => SignInCause::SessionPending,
        "stronger" => SignInCause::Credential(CredentialType::Mfa),
        "passkey" => SignInCause::Credential(CredentialType::Passkey),
        "approved-passkey" => SignInCause::Credential(CredentialType::AttestedPasskey),
        "recent" => SignInCause::AuthAge,
        _ => return Err(StatusCode::NOT_FOUND),
    };
    Ok(SignInDeniedView {
        domain_info,
        operation_id: Uuid::nil(),
        cause,
        request_url: Some(Urls::Apps.to_string()),
    })
}

/// The page of someone who signed in with their provider, and has no account here to open. A real
/// one needs a provider that answers.
pub(super) async fn view_provider_refused_get(
    DomainInfo(domain_info): DomainInfo,
) -> LoginDeniedView {
    LoginDeniedView {
        display_ctx: LoginDisplayCtx {
            domain_info,
            oauth2: None,
            reauth: None,
            error: None,
        },
        reason: PROVIDER_SIGN_IN_REFUSED.to_string(),
        operation_id: Uuid::nil(),
        signed_in: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_lab_template_renders_story_harness() {
        let html = UiLabView.render().expect("UI Lab template should render");

        assert!(html.contains("data-ui-lab"));
        assert!(html.contains("data-story=\"first-login\""));
        assert!(html.contains("ui-lab-preview"));
    }
}
