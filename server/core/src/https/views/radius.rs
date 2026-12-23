#![allow(clippy::result_large_err)]

use super::{
    constants::Urls,
    guide::{self, TipView},
    guide_texts::Moment,
    navbar::{NavbarCtx, Page},
};
use crate::https::{
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::KOpId,
    views::{
        errors::HtmxError,
        login::ReauthPurpose,
        reauth::{render_readonly, render_reauth},
    },
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Extension,
};
use axum_extra::extract::CookieJar;
use kubidmd_lib_bindings::session::PrivilegeDecision;

#[derive(Template, WebTemplate)]
#[template(path = "user_settings.html")]
pub(crate) struct ProfileView {
    navbar_ctx: NavbarCtx,
    profile_partial: RadiusPartialView,
}

#[derive(Template, Clone, WebTemplate)]
#[template(path = "radius.html")]
pub(crate) struct RadiusPartialView {
    radius_password: Option<String>,
    /// It was made just now.
    is_new: bool,
}

impl RadiusPartialView {
    fn tip(&self) -> Option<TipView> {
        let moment = if self.radius_password.is_some() {
            Moment::Wifi
        } else {
            Moment::WifiNone
        };
        guide::tip_after(moment, self.is_new)
    }
}

pub(crate) async fn view_radius_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
) -> axum::response::Result<Response> {
    let session_md = client_auth_info
        .pre_validated_session_metadata()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    match session_md.privilege_decision() {
        PrivilegeDecision::Proceed => {}
        PrivilegeDecision::ReauthRequired => {
            return render_reauth(
                state,
                jar,
                domain_info,
                client_auth_info,
                kopid,
                ReauthPurpose::ProfileSettings,
                Urls::Radius,
            )
            .await
        }
        PrivilegeDecision::ReadOnly => {
            return render_readonly(domain_info, session_md, kopid).await
        }
    };

    let radius_password = state
        .qe_r_ref
        .handle_internalradiusread(
            client_auth_info.clone(),
            session_md.spn.clone(),
            kopid.eventid,
        )
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    Ok(ProfileView {
        navbar_ctx: NavbarCtx::new(&state, &kopid, &client_auth_info, domain_info, Page::Radius)
            .await,
        profile_partial: RadiusPartialView {
            radius_password,
            is_new: false,
        },
    }
    .into_response())
}

pub(crate) async fn view_radius_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    let session_md = client_auth_info
        .pre_validated_session_metadata()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    let session_uuid = session_md.uuid;

    let radius_password = state
        .qe_w_ref
        .handle_regenerateradius(client_auth_info, session_uuid.to_string(), kopid.eventid)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;

    Ok(RadiusPartialView {
        radius_password: Some(radius_password),
        is_new: true,
    }
    .into_response())
}
