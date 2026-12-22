#![allow(clippy::result_large_err)]

use crate::{
    actors::models::OAuth2RS,
    https::{
        extractors::{DomainInfo, VerifiedClientInformation},
        middleware::KOpId,
        views::{
            errors::HtmxError,
            navbar::{NavbarCtx, Page},
            Urls,
        },
        ServerState,
    },
};

use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Extension,
};
use kubidm_proto::scim_v1::server::ScimEffectiveAccess;

// Kubidm: our own template, with the list only. The links and forms of upstream's template lead to
// addresses that don't exist.
#[derive(Template, WebTemplate)]
#[template(path = "admin/oauth2.html")]
struct OAuthView {
    navbar_ctx: NavbarCtx,
    resources: Vec<(OAuth2RS, ScimEffectiveAccess)>,
}

pub async fn view_oauth2_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    DomainInfo(domain_info): DomainInfo,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
) -> axum::response::Result<Response> {
    let resources = state
        .qe_r_ref
        .get_oauth2_rs_list(kopid.eventid, client_auth_info.clone())
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    let navbar_ctx = NavbarCtx::new(&state, &kopid, &client_auth_info, domain_info, Page::OAuth2)
        .await
        .say(|band| match resources.len() {
            0 => band.text("You can see ").strong("no OAuth2 clients"),
            1 => band.strong("1 OAuth2 client").text(" signs people in here"),
            clients => band
                .strong(format!("{clients} OAuth2 clients"))
                .text(" sign people in here"),
        });
    Ok(OAuthView {
        navbar_ctx,
        resources,
    }
    .into_response())
}
