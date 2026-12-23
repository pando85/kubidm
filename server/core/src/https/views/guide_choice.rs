//! Kubidm: who sees the guide, and what happens when somebody turns it off or on.
//!
//! A person's choice is stored on their account. The server reads it before it renders a page, so
//! nothing appears and disappears again. If it can't be saved, for example on a server in
//! maintenance, a cookie keeps it for this account in this browser.
//!
//! Behind a reset link nobody has to be signed in, and whoever is may be somebody else. So a choice
//! made there never goes to an account, only to a cookie of this browser. Nobody who signs in later
//! gets it.

use super::{
    constants::Urls,
    guide::{self, GuidedUiMode, TipView, TipsOffView, TipsSwitchView, Visitor, VISITOR},
    guide_texts::Moment,
};
use crate::https::{extractors::VerifiedClientInformation, middleware::KOpId, ServerState};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{FromRequestParts, Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
    Extension, Form,
};
use axum_extra::extract::{
    cookie::{Cookie, SameSite},
    CookieJar,
};
use axum_htmx::HxRequest;
use kubidm_proto::internal::{CUSessionToken, COOKIE_CU_SESSION_TOKEN};
use kubidmd_lib::prelude::ClientAuthInfo;
use serde::Deserialize;
use uuid::Uuid;

/// The choice of one account, if it could not be saved: its ID, and `off` or `on`.
const COOKIE_ACCOUNT: &str = "kubidm-guide";
const ACCOUNT_DAYS: i64 = 365;
/// Turned off behind a reset link. Not for long: the next link in this browser can be for somebody
/// else, for example at a help desk.
const COOKIE_RESET_LINK: &str = "kubidm-guide-link";
const RESET_LINK_DAYS: i64 = 30;
/// Only the pages need the cookies, and no other host.
const COOKIE_PATH: &str = "/ui";

fn keep(
    jar: CookieJar,
    state: &ServerState,
    name: &'static str,
    value: String,
    days: i64,
) -> CookieJar {
    jar.add(
        Cookie::build((name, value))
            .path(COOKIE_PATH)
            .secure(state.secure_cookies)
            // Strict would not send it with a link in a mail.
            .same_site(SameSite::Lax)
            .http_only(true)
            .max_age(time::Duration::days(days))
            .build(),
    )
}

fn forget(jar: CookieJar, name: &'static str) -> CookieJar {
    jar.remove(Cookie::build((name, "")).path(COOKIE_PATH).build())
}

fn account_value(account: Uuid, hidden: bool) -> String {
    format!("{account}.{}", if hidden { "off" } else { "on" })
}

/// Whether this browser remembers that `account` turned the guide off, or on.
fn kept_for(jar: &CookieJar, account: Uuid) -> Option<bool> {
    let value = jar.get(COOKIE_ACCOUNT)?.value();
    [true, false]
        .into_iter()
        .find(|hidden| value == account_value(account, *hidden))
}

/// Whether the signed in person turned the guide off. `None` if nobody is signed in, or if it is
/// not known now. That can change, so every request asks again.
async fn hidden_by(
    state: &ServerState,
    kopid: &KOpId,
    jar: &CookieJar,
    signed_in: &ClientAuthInfo,
) -> Option<bool> {
    let account = signed_in.pre_validated_session_metadata().ok()?.uuid;
    match kept_for(jar, account) {
        Some(hidden) => Some(hidden),
        None => state
            .qe_r_ref
            .handle_ui_guide_hidden(signed_in.clone(), kopid.eventid)
            .await
            .ok()
            .flatten(),
    }
}

/// Are the credentials that are being changed those of the person who is signed in?
async fn changes_own_credentials(
    state: &ServerState,
    kopid: &KOpId,
    jar: &CookieJar,
    signed_in: &ClientAuthInfo,
) -> bool {
    let (Ok(session), Some(cookie)) = (
        signed_in.pre_validated_session_metadata(),
        jar.get(COOKIE_CU_SESSION_TOKEN),
    ) else {
        return false;
    };
    let token = CUSessionToken {
        token: cookie.value().to_string(),
    };
    state
        .qe_r_ref
        .handle_idmcredentialupdatestatus(token, kopid.eventid)
        .await
        .is_ok_and(|status| status.spn == session.spn)
}

/// For the pages of the signed in person. Pages without one of these two layers have no guide.
pub(super) async fn own_pages_layer(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    jar: CookieJar,
    request: Request,
    next: Next,
) -> Response {
    visit(state, kopid, jar, request, next, false).await
}

/// For the pages and steps that change credentials, which reset links use too.
pub(super) async fn credentials_layer(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    jar: CookieJar,
    request: Request,
    next: Next,
) -> Response {
    visit(state, kopid, jar, request, next, true).await
}

async fn visit(
    state: ServerState,
    kopid: KOpId,
    jar: CookieJar,
    request: Request,
    next: Next,
    may_be_reset_link: bool,
) -> Response {
    if guide::guided_ui_mode() == GuidedUiMode::Off {
        return next.run(request).await;
    }
    // Who asks can be read only once from a request, and the request itself needs it.
    let (parts, body) = request.into_parts();
    let mut same_parts = parts.clone();
    let request = Request::from_parts(parts, body);

    let signed_in = VerifiedClientInformation::from_request_parts(&mut same_parts, &state)
        .await
        .ok()
        .map(|VerifiedClientInformation(client_auth_info)| client_auth_info);
    let (hidden, is_own) = match &signed_in {
        Some(signed_in) => (
            hidden_by(&state, &kopid, &jar, signed_in).await,
            !may_be_reset_link || changes_own_credentials(&state, &kopid, &jar, signed_in).await,
        ),
        None => (None, !may_be_reset_link),
    };
    let visitor = Visitor {
        // Behind a reset link, either choice counts: nobody sees again what they turned off.
        wants_tips: !hidden.unwrap_or_default() && (is_own || jar.get(COOKIE_RESET_LINK).is_none()),
        is_reset_link: !is_own,
        account: signed_in
            .as_ref()
            .filter(|_| is_own)
            .and_then(|signed_in| signed_in.pre_validated_session_metadata().ok())
            .map(|session| session.uuid),
    };
    VISITOR.scope(visitor, next.run(request)).await
}

#[derive(Deserialize)]
pub(crate) struct ChoiceForm {
    /// `on`. Anything else is off: a switch that is off sends nothing.
    #[serde(default)]
    tips: String,
    /// What the page explains.
    #[serde(default)]
    moment: String,
    /// From the switch in the profile, and not from a message.
    #[serde(default)]
    switch: bool,
    /// From a page behind a reset link.
    #[serde(default)]
    link: bool,
}

/// What takes the place of the message or of the switch that was used. In the profile, the other one
/// of the two changes with it.
#[derive(Template, WebTemplate)]
#[template(path = "guide/answer.html")]
struct Answer {
    from_switch: bool,
    tip: Option<TipView>,
    off: Option<TipsOffView>,
    switch: Option<TipsSwitchView>,
}

impl Answer {
    fn new(moment: Option<Moment>, on: bool, from_switch: bool, is_reset_link: bool) -> Self {
        Answer {
            from_switch,
            tip: moment
                .filter(|_| on)
                .and_then(|moment| guide::view_tip(moment, is_reset_link, !from_switch)),
            off: moment
                .filter(|_| !on && !from_switch)
                .map(|moment| TipsOffView::new(moment, is_reset_link)),
            switch: moment
                .filter(|moment| moment.is_beside_switch())
                .map(|moment| TipsSwitchView::new(moment, on, !from_switch)),
        }
    }
}

/// Turns the guide off or on. The guard of the routes refuses this from other sites.
pub(super) async fn view_choice_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    HxRequest(is_htmx): HxRequest,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    mut jar: CookieJar,
    Form(form): Form<ChoiceForm>,
) -> Response {
    if guide::guided_ui_mode() == GuidedUiMode::Off {
        return StatusCode::NOT_FOUND.into_response();
    }
    let on = form.tips == "on";

    if form.link {
        jar = if on {
            forget(jar, COOKIE_RESET_LINK)
        } else {
            let off = "off".to_string();
            keep(jar, &state, COOKIE_RESET_LINK, off, RESET_LINK_DAYS)
        };
    } else {
        let Ok(account) = client_auth_info
            .pre_validated_session_metadata()
            .map(|session| session.uuid)
        else {
            return StatusCode::UNAUTHORIZED.into_response();
        };
        let saved = state
            .qe_w_ref
            .handle_ui_guide_set_hidden(client_auth_info, !on, kopid.eventid)
            .await;
        jar = match saved {
            Ok(()) => forget(jar, COOKIE_ACCOUNT),
            Err(err) => {
                info!(?err, "The choice about the guide stays in this browser");
                let value = account_value(account, !on);
                keep(jar, &state, COOKIE_ACCOUNT, value, ACCOUNT_DAYS)
            }
        };
    }

    if !is_htmx {
        let page = if form.link {
            Urls::CredReset
        } else {
            Urls::Profile
        };
        return (jar, Redirect::to(page.as_ref())).into_response();
    }
    let moment = Moment::from_id(&form.moment);
    (jar, Answer::new(moment, on, form.switch, form.link)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{header::COOKIE, HeaderMap, HeaderValue};

    fn jar(cookies: &str) -> CookieJar {
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, HeaderValue::from_str(cookies).expect("a cookie"));
        CookieJar::from_headers(&headers)
    }

    #[test]
    fn a_kept_choice_is_only_for_its_account() {
        let account = Uuid::new_v4();
        for hidden in [true, false] {
            let kept = jar(&format!(
                "{COOKIE_ACCOUNT}={}",
                account_value(account, hidden)
            ));
            assert_eq!(kept_for(&kept, account), Some(hidden));
            assert_eq!(kept_for(&kept, Uuid::new_v4()), None);
        }
        for other in [
            format!("{COOKIE_ACCOUNT}=off"),
            format!("{COOKIE_ACCOUNT}={account}"),
            format!("{COOKIE_RESET_LINK}={}", account_value(account, true)),
        ] {
            assert_eq!(kept_for(&jar(&other), account), None, "{other}");
        }
    }

    fn answer(moment: Moment, on: bool, from_switch: bool, is_reset_link: bool) -> String {
        Answer::new(Some(moment), on, from_switch, is_reset_link)
            .render()
            .expect("Failed to render")
    }

    #[test]
    fn a_message_goes_and_says_where_to_find_it() {
        let html = answer(Moment::AddApp, false, false, false);
        assert!(html.contains("You can turn them back on in your profile."));
        assert!(html.contains(r#"name="tips" value="on""#));
        assert!(html.contains("autofocus"));
        // There is no switch on this page.
        assert!(!html.contains("hx-swap-oob"));
        assert!(!html.contains("crab"));
        assert!(!html.contains(r#"name="link""#));

        let html = answer(Moment::AddApp, false, false, true);
        assert!(html.contains("Tips are off for reset links in this browser."));
        assert!(!html.contains("profile"));
        assert!(html.contains(r#"name="link" value="true""#));
    }

    #[test]
    fn message_and_switch_change_together() {
        let html = answer(Moment::ProfileEdit, false, false, false);
        assert!(html.contains(r#"id="tips" hx-swap-oob="true""#));
        assert!(!html.contains(" checked"));

        let html = answer(Moment::ProfileEdit, false, true, false);
        assert!(html.contains(r#"id="tips">"#), "{html}");
        assert!(html.contains(r#"<div id="guide-tip-place" hx-swap-oob="innerHTML"></div>"#));
        assert!(!html.contains(" checked"));
        assert!(!html.contains("autofocus"));

        let html = answer(Moment::ProfileEdit, true, true, false);
        assert!(html.contains(" checked"));
    }

    #[test]
    fn the_crab_comes_back_with_the_guide() {
        // No page is rendered here. Without these, the script would find no message to say.
        for from_switch in [false, true] {
            let html = answer(Moment::ProfileEdit, true, from_switch, false);
            assert!(html.contains("data-crab-why=\"explain\""), "{html}");
        }
    }
}
