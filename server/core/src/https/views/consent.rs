//! Kubidm: the page that asks whether an application may know who the user is, and its Cancel
//! button. Allow is `view_consent_post` in `oauth2.rs`.

use super::{band::Band, cookies, UnrecoverableErrorView};
use crate::https::{
    extractors::{DomainInfo, DomainInfoRead, VerifiedClientInformation},
    middleware::KOpId,
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::State,
    http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
    response::{IntoResponse, Redirect, Response},
    Extension, Form,
};
use axum_extra::extract::cookie::CookieJar;
use axum_htmx::HX_REDIRECT;
use kubidm_proto::internal::{OperationError, COOKIE_OAUTH2_REQ};
use kubidmd_lib::idm::oauth2::consent::{
    ConsentDestination, ConsentDetails, ConsentReason, ReleasedData, ReleasedGroups,
};
use serde::Deserialize;

/// Longer lists show this many values, and the others after a click.
const FIRST_VALUES: usize = 6;

#[derive(Template, WebTemplate)]
#[template(path = "oauth2_consent_request.html")]
pub(super) struct ConsentView {
    pub(super) domain_info: DomainInfoRead,
    pub(super) details: ConsentDetails,
    pub(super) consent_token: String,
}

/// The values of one row.
struct Values {
    first: String,
    more: Option<(usize, String)>,
}

impl Values {
    /// `first` is how many values may be shown at first.
    fn new(values: &[String], first: usize) -> Self {
        // One hidden value would take as much space as the link to it.
        let shown = if values.len() > first + 1 {
            first
        } else {
            values.len()
        };
        let (first, more) = values.split_at(shown);
        Values {
            first: first.join(", "),
            more: (!more.is_empty()).then(|| (more.len(), more.join(", "))),
        }
    }
}

impl ConsentView {
    fn band(&self) -> Band {
        let details = &self.details;
        let image = details
            .client_has_image
            .then(|| format!("/ui/images/oauth2/{}", details.client_id));
        Band::new(&self.domain_info)
            .app(details.client_name.clone(), image)
            .text(" wants to know who you are")
            .note(match details.reason {
                ConsentReason::FirstTime => "You are asked once, the first time you open it.",
                ConsentReason::ScopesChanged => {
                    "You allowed it before. What it asks for has changed."
                }
                ConsentReason::EveryTime => {
                    "You are asked each time, because it runs on your device."
                }
            })
            // The page follows a sign-in or a link in another application. The focus is on the
            // sentence and not on the button, so that a second Enter does not allow anything.
            .focus()
    }

    fn released(&self) -> &ReleasedData {
        &self.details.released
    }

    fn identity(&self) -> String {
        let released = self.released();
        [released.name.as_deref(), released.username.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn values(&self, values: impl AsRef<[String]>) -> Values {
        Values::new(values.as_ref(), FIRST_VALUES)
    }

    /// The groups that every installation has say little to the user. They come after a click, unless
    /// there are no others.
    fn groups(&self, groups: &ReleasedGroups) -> Values {
        let first = match groups.own {
            0 => FIRST_VALUES,
            own => own.min(FIRST_VALUES),
        };
        Values::new(&groups.names, first)
    }

    fn scopes(&self) -> Vec<String> {
        self.released().scopes.iter().cloned().collect()
    }
}

// No other field: where the browser goes is in the token, which only this server can make.
#[derive(Deserialize)]
pub(super) struct CancelForm {
    consent_token: String,
}

/// The user does not allow the application. The token has to belong to the session that asks, as for
/// Allow. Nothing is issued or stored.
pub(super) async fn view_cancel_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    jar: CookieJar,
    Form(form): Form<CancelForm>,
) -> Result<Response, UnrecoverableErrorView> {
    let rejection = state
        .qe_r_ref
        .handle_oauth2_authorise_reject(client_auth_info, form.consent_token, kopid.eventid)
        .await
        .map_err(|err| {
            error!(?err, eventid = ?kopid.eventid, "Unable to cancel an authorisation");
            UnrecoverableErrorView {
                err_code: OperationError::InvalidState,
                operation_id: kopid.eventid,
                domain_info,
            }
        })?;

    let jar = cookies::destroy(jar, COOKIE_OAUTH2_REQ, &state);
    let redirect_uri = rejection.build_redirect_uri();
    Ok((
        jar,
        [
            (HX_REDIRECT, redirect_uri.to_string()),
            (
                ACCESS_CONTROL_ALLOW_ORIGIN,
                redirect_uri.origin().ascii_serialization(),
            ),
        ],
        Redirect::to(redirect_uri.as_str()),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubidmd_lib::prelude::Uuid;
    use std::collections::{BTreeMap, BTreeSet};

    const EVIL: &str = r#""><script>alert(1)</script>"#;

    fn view(text: &str) -> ConsentView {
        let text = text.to_string();
        ConsentView {
            domain_info: kubidmd_lib::server::DomainInfo::new_test().read(),
            details: ConsentDetails {
                client_id: "wiki".to_string(),
                client_name: text.clone(),
                client_has_image: false,
                username: text.clone(),
                destination: ConsentDestination::Site(text.clone()),
                reason: ConsentReason::FirstTime,
                released: ReleasedData {
                    account_id: Uuid::new_v4(),
                    name: Some(text.clone()),
                    username: Some(text.clone()),
                    email: Some(Some(text.clone())),
                    groups: Some(ReleasedGroups {
                        names: vec![text.clone(); 9],
                        own: 9,
                        with_ids: true,
                    }),
                    ssh_keys: Some(vec![text.clone()]),
                    updated_at: true,
                    sign_in_method: true,
                    claims: BTreeMap::from([(text.clone(), vec![text.clone()])]),
                    scopes: BTreeSet::from([text.clone()]),
                },
            },
            consent_token: text,
        }
    }

    fn render(view: &ConsentView) -> String {
        view.render().expect("Failed to render")
    }

    #[test]
    fn everything_is_escaped() {
        for destination in [
            ConsentDestination::Site(EVIL.to_string()),
            ConsentDestination::Loopback(EVIL.to_string()),
            ConsentDestination::App(EVIL.to_string()),
        ] {
            let mut view = view(EVIL);
            view.details.destination = destination;
            let html = render(&view);
            assert!(!html.contains("<script>alert"), "{html}");
            assert!(!html.contains(r#"value="">"#), "{html}");
            // The client in the sentence, the heading and below its scope; name and username, address,
            // 9 groups, key, claim name and value, scope, token, account, destination.
            assert_eq!(html.matches("alert(1)").count(), 22, "{html}");
        }
    }

    #[test]
    fn one_form_with_two_answers() {
        let html = render(&view("Team Wiki"));
        for once in [
            "<h1",
            "<main",
            "<form",
            r#"<form id="login" action="/ui/oauth2/consent" method="post">"#,
            r#"name="consent_token""#,
            r#"formaction="/ui/oauth2/cancel""#,
        ] {
            assert_eq!(html.matches(once).count(), 1, "{once}: {html}");
        }
        // Enter means the first button of a form. The focus is not on it.
        assert!(html.find("Allow and continue") < html.find("formaction"));
        assert_eq!(html.matches("autofocus").count(), 1);
        assert!(html.contains(r#"<h1 tabindex="-1" autofocus>"#), "{html}");
        // Nothing here needs a script.
        assert!(!html.contains("data-guide"));
    }

    #[test]
    fn rows_for_what_is_released() {
        let mut view = view("x");
        let html = render(&view);
        assert!(html.contains("and 3 more</summary>"), "{html}");
        for title in [
            "Your name and username",
            "Your email address",
            "The groups you belong to, with their IDs",
            "Your public SSH keys",
            "Other permissions",
            "Your account ID",
            "Access while you are away",
        ] {
            assert!(html.contains(title), "{title}");
        }
        assert!(html.contains(
            ", and when and how you signed in and when your account last changed</small>"
        ));

        let released = &mut view.details.released;
        released.email = Some(None);
        released.groups = None;
        released.ssh_keys = Some(Vec::new());
        released.claims.clear();
        released.scopes.clear();
        released.updated_at = false;
        released.sign_in_method = false;
        let html = render(&view);
        assert!(html.contains(", and when you signed in</small>"));
        assert!(html.contains("Your email address"));
        assert!(html.contains("None yet"));
        assert!(html.contains("Your public SSH keys"));
        for title in [
            "The groups",
            "Other permissions",
            "Other data",
            "last changed",
        ] {
            assert!(!html.contains(title), "{title}");
        }
    }

    #[test]
    fn built_in_groups_come_after_a_click() {
        let names: Vec<_> = ["editors", "idm_a", "idm_b"].map(str::to_string).into();
        let view = view("x");
        for (own, first, more) in [
            (1, "editors", Some((2, "idm_a, idm_b".to_string()))),
            (2, "editors, idm_a, idm_b", None),
            (0, "editors, idm_a, idm_b", None),
        ] {
            let values = view.groups(&ReleasedGroups {
                names: names.clone(),
                own,
                with_ids: false,
            });
            assert_eq!(values.first, first);
            assert_eq!(values.more, more);
        }
    }

    #[test]
    fn the_image_comes_from_the_existing_route() {
        let mut view = view("Team Wiki");
        assert!(!render(&view).contains("/ui/images/oauth2/"));
        view.details.client_has_image = true;
        assert!(render(&view).contains(r#"<img src="/ui/images/oauth2/wiki" alt="">"#));
    }
}
