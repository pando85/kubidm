use crate::https::{
    middleware,
    views::admin::{admin_api_router, admin_router},
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    middleware::{from_fn, from_fn_with_state},
    response::Redirect,
    routing::{any, get, post},
    Router,
};
use axum_htmx::HxEvent;
use constants::Urls;
use kubidmd_lib::{
    idm::server::DomainInfoRead,
    prelude::{OperationError, Uuid},
};

mod access;
mod account;
mod admin;
mod apps;
pub(crate) mod band;
pub(crate) mod consent;
pub(crate) mod constants;
mod cookies;
mod csrf;
mod decisions;
mod enrol;
mod errors;
mod failure;
mod guard;
pub(crate) mod guide;
mod guide_choice;
pub(crate) mod guide_texts;
mod login;
mod navbar;
mod oauth2;
mod profile;
mod radius;
mod reauth;
mod recover;
mod requests;
mod reset;
mod reviews;
mod signin;
mod signin_policy;
mod signup;
#[cfg(debug_assertions)]
mod ui_lab;

// Kubidm: the rest of this page is in failure.rs.
#[derive(Template)]
#[template(path = "unrecoverable_error.html")]
struct UnrecoverableErrorView {
    err_code: OperationError,
    operation_id: Uuid,
    // This is an option because it's not always present in an "unrecoverable" situation
    domain_info: DomainInfoRead,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/error_toast.html")]
struct ErrorToastPartial {
    err_code: OperationError,
    operation_id: Uuid,
}

pub fn view_router(state: ServerState) -> Router<ServerState> {
    // These routes are special, and often need to redirect *out* of kubidm. We need to
    // allow this within CSP.
    let unguarded_csp_router = Router::new()
        .route("/oauth2/resume", get(oauth2::view_resume_get))
        .route("/oauth2/consent", post(oauth2::view_consent_post))
        .route("/oauth2/cancel", post(consent::view_cancel_post))
        .route("/oauth2", get(oauth2::view_index_get))
        // The login routes are htmx-free to make them simpler, which means
        // they need manual guarding for direct get requests which can occur
        // if a user attempts to reload the page.
        .route("/login", get(login::view_index_get))
        .route(
            "/login/passkey",
            post(login::view_login_passkey_post).get(|| async { Redirect::to("/ui") }),
        )
        .route(
            "/login/seckey",
            post(login::view_login_seckey_post).get(|| async { Redirect::to("/ui") }),
        )
        // Kubidm: no other site may begin a sign-in. This is only for the POST: applications send
        // people to the login page with a GET.
        .route(
            "/login/begin",
            post(login::view_login_begin_post)
                .route_layer(from_fn(guard::not_from_another_site))
                .get(|| async { Redirect::to("/ui") }),
        )
        // Kubidm: the button of an outside identity provider.
        .route(
            "/login/provider",
            post(login::view_login_provider_post)
                .route_layer(from_fn(guard::not_from_another_site))
                .get(|| async { Redirect::to("/ui") }),
        )
        .route(
            "/login/mech_choose",
            post(login::view_login_mech_choose_post).get(|| async { Redirect::to("/ui") }),
        )
        .route(
            "/login/backup_code",
            post(login::view_login_backupcode_post).get(|| async { Redirect::to("/ui") }),
        )
        .route(
            "/login/totp",
            post(login::view_login_totp_post).get(|| async { Redirect::to("/ui") }),
        )
        .route(
            "/login/pw",
            post(login::view_login_pw_post).get(|| async { Redirect::to("/ui") }),
        )
        .route(
            "/login/oauth2_landing",
            get(login::view_login_oauth2_landing),
        )
        .layer(from_fn_with_state(
            state.clone(),
            middleware::security_headers::csp_header_no_form_action_layer,
        ));

    // Kubidm: the pages with a guide.
    let own_pages = from_fn_with_state(state.clone(), guide_choice::own_pages_layer);
    let credentials_pages = from_fn_with_state(state.clone(), guide_choice::credentials_layer);

    // These will have the standard CSP headers applied.
    let unguarded_router = Router::new()
        .route(
            "/",
            get(|| async { Redirect::permanent(Urls::Login.as_ref()) }),
        )
        .route("/apps", get(apps::view_apps_get))
        .route("/access", get(access::view_access_get))
        .route("/decisions", get(decisions::view_decisions_get))
        .route("/decisions/request/{uuid}", get(requests::view_request_get))
        .route(
            "/decisions/request/{uuid}/confirm",
            get(requests::view_request_confirm_get),
        )
        .route("/decisions/reviews", get(reviews::view_reviews_get))
        .route("/decisions/review/{uuid}", get(reviews::view_review_get))
        .route(
            "/decisions/review/{uuid}/confirm",
            get(reviews::view_review_confirm_get),
        )
        .route(
            "/enrol",
            get(enrol::view_enrol_get).layer(own_pages.clone()),
        )
        .route(
            "/reset",
            get(reset::view_reset_get).layer(credentials_pages.clone()),
        )
        .route(
            "/recover",
            get(recover::view_recover_get).post(recover::view_recover_post),
        )
        .route(
            "/signup",
            get(signup::view_signup_get).post(signup::view_signup_post),
        )
        .route(
            "/signup/verify",
            get(signup::view_signup_verify_get).post(signup::view_signup_verify_post),
        )
        .route(
            "/revoke",
            get(reset::view_revoke_get).post(reset::view_revoke_post),
        )
        .route(
            "/update_credentials",
            get(reset::view_self_reset_get).layer(own_pages.clone()),
        )
        .route(
            "/profile",
            get(profile::view_profile_get).layer(own_pages.clone()),
        )
        .route(
            "/profile/diff",
            get(profile::view_profile_get).layer(own_pages.clone()),
        )
        .route(
            "/radius",
            get(radius::view_radius_get).layer(own_pages.clone()),
        )
        .route("/unlock", get(login::view_reauth_to_referer_get))
        .route("/logout", get(login::view_logout_get))
        // Kubidm: these pages show secrets and personal data.
        .layer(from_fn(middleware::caching::dont_cache_me));

    #[cfg(feature = "dev-oauth2-device-flow")]
    let unguarded_router = unguarded_router.route(
        kubidmd_lib::prelude::uri::OAUTH2_DEVICE_LOGIN,
        get(oauth2::view_device_get).post(oauth2::view_device_post),
    );

    // The UI Lab is deliberately absent from release builds and must also be
    // explicitly enabled in debug builds. It contains fixture states and must
    // never become a production or authenticated-account surface.
    #[cfg(debug_assertions)]
    let unguarded_router = if std::env::var_os("KUBIDM_UI_LAB").is_some() {
        unguarded_router
            .route("/_lab", get(ui_lab::view_lab_get))
            .route("/_lab/band_slim", get(ui_lab::view_band_slim_get))
            .route("/_lab/band_facing", get(ui_lab::view_band_facing_get))
            .route(
                "/_lab/sign_in_denied/{cause}",
                get(ui_lab::view_sign_in_denied_get),
            )
            .route(
                "/_lab/provider_refused",
                get(ui_lab::view_provider_refused_get),
            )
    } else {
        unguarded_router
    };

    // The webauthn post is unguarded because it's not a htmx event.

    // Anything that is a partial only works if triggered from htmx
    // Kubidm: the steps of the credentials page.
    let credentials_router = Router::new()
        .route("/reset/add_totp", post(reset::view_new_totp))
        .route("/reset/add_password", post(reset::view_new_pwd))
        .route("/reset/change_password", post(reset::view_new_pwd))
        .route("/reset/add_passkey", post(reset::view_new_passkey))
        .route("/reset/set_unixcred", post(reset::view_set_unixcred))
        .route(
            "/reset/add_ssh_publickey",
            post(reset::view_add_ssh_publickey),
        )
        .route(
            "/api/check_password_strength",
            post(reset::check_pwd_strength),
        )
        .route("/api/delete_alt_creds", post(reset::remove_alt_creds))
        .route("/api/delete_unixcred", post(reset::remove_unixcred))
        .route("/api/add_totp", post(reset::add_totp))
        .route("/api/remove_totp", post(reset::remove_totp))
        .route("/api/remove_passkey", post(reset::remove_passkey))
        .route("/api/finish_passkey", post(reset::finish_passkey))
        .route("/api/cancel_mfareg", post(reset::cancel_mfareg))
        .route(
            "/api/remove_ssh_publickey",
            post(reset::remove_ssh_publickey),
        )
        .route("/api/cu_cancel", post(reset::cancel_cred_update))
        .route("/api/cu_commit", post(reset::commit))
        .layer(from_fn_with_state(
            state.clone(),
            account::session_gone_layer,
        ))
        .layer(credentials_pages);

    let guarded_router = Router::new()
        .merge(credentials_router)
        .route(
            "/radius/generate",
            post(radius::view_radius_post).layer(own_pages.clone()),
        )
        .route("/api/guide", post(guide_choice::view_choice_post))
        // Plain forms, which work without scripts.
        .route(
            "/decisions/request/{uuid}",
            post(requests::view_request_post),
        )
        .route("/decisions/review/{uuid}", post(reviews::view_review_post))
        .route(
            "/api/user_settings/add_email",
            get(profile::view_new_email_entry_partial),
        )
        .route(
            "/api/user_settings/edit_profile",
            post(profile::view_profile_diff_start_save_post).layer(own_pages),
        )
        .route(
            "/api/user_settings/confirm_profile",
            post(profile::view_profile_diff_confirm_save_post),
        )
        // Kubidm: in place of HxRequestGuardLayer, which runs the handler before it refuses.
        .layer(from_fn(guard::own_pages_only))
        .layer(from_fn(middleware::caching::dont_cache_me));

    let admin_router = admin_router();
    let admin_api_router = admin_api_router();
    Router::new()
        .merge(unguarded_csp_router)
        .merge(unguarded_router)
        .merge(guarded_router)
        .nest("/admin", admin_router)
        .nest("/api/admin", admin_api_router)
        // Kubidm: pages for refused and unknown addresses.
        .route("/{*path}", any(failure::not_found))
        .layer(from_fn_with_state(state, failure::refused_page_layer))
}

/// Serde deserialization decorator to map empty Strings to None,
fn empty_string_as_none<'de, D, T>(de: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    use serde::Deserialize;
    use std::str::FromStr;

    let opt = Option::<String>::deserialize(de)?;
    match opt.as_deref() {
        None | Some("") => Ok(None),
        Some(s) => FromStr::from_str(s)
            .map_err(serde::de::Error::custom)
            .map(Some),
    }
}

/// Used for creating hx events
pub(crate) enum KubidmHxEventName {
    AddEmailSwapped,
    AddTotpSwapped,
    AddPasskeySwapped,
    AddPasswordSwapped,
    PermissionDenied,
}

impl From<KubidmHxEventName> for HxEvent {
    fn from(event_name: KubidmHxEventName) -> Self {
        match event_name {
            KubidmHxEventName::AddEmailSwapped => HxEvent::new("addEmailSwapped"),
            KubidmHxEventName::AddTotpSwapped => HxEvent::new("addTotpSwapped"),
            KubidmHxEventName::AddPasskeySwapped => HxEvent::new("addPasskeySwapped"),
            KubidmHxEventName::AddPasswordSwapped => HxEvent::new("addPasswordSwapped"),
            KubidmHxEventName::PermissionDenied => HxEvent::new("permissionDenied"),
        }
    }
}

#[cfg(test)]
mod tests {

    use axum::response::IntoResponse;

    use super::*;
    #[tokio::test]
    async fn test_unrecoverableerrorview() {
        let domain_info = kubidmd_lib::server::DomainInfo::new_test();

        let view = UnrecoverableErrorView {
            err_code: OperationError::InvalidState,
            operation_id: Uuid::new_v4(),
            domain_info: domain_info.read(),
        };

        let error_html = view.render().expect("Failed to render");

        assert!(error_html.contains(domain_info.read().display_name()));

        let response = view.into_response();

        // TODO: this really should be an error code :(
        assert_eq!(response.status(), 200);
    }
}
