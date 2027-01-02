//! Kubidm: the error and denied pages.

use super::{band::Band, constants::Urls, UnrecoverableErrorView};
use crate::https::{extractors::DomainInfoRead, middleware::KOpId, ServerState};
use askama::Template;
use askama_web::{WebTemplate, WebTemplateExt};
use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_htmx::HX_REQUEST;
use kubidm_proto::internal::OperationError;
use kubidmd_lib::idm::provider_sign_in::PROVIDER_SIGN_IN_REFUSED;
use uuid::Uuid;

impl UnrecoverableErrorView {
    pub(super) fn is_unavailable(&self) -> bool {
        matches!(
            self.err_code,
            OperationError::MT0001NodeInMaintenance
                | OperationError::DatabaseLockAcquisitionTimeout
        )
    }

    pub(super) fn band(&self) -> Band {
        Band::new(&self.domain_info)
            .text(if self.is_unavailable() {
                "This service is not available right now"
            } else {
                "Something went wrong on our side"
            })
            .focus()
    }
}

impl IntoResponse for UnrecoverableErrorView {
    fn into_response(self) -> Response {
        // The page only shows the operation id: this ties it to the error code.
        warn!(err_code = ?self.err_code, operation_id = %self.operation_id, "showing an error page");
        self.into_web_template().into_response()
    }
}

/// The server does not know the pending sign-in, for whatever reason. Unlike the other reasons it does not come from
/// `kubidmd_lib`.
pub(super) const SIGN_IN_GONE: &str = "sign-in gone";

/// Why a sign-in ended, and what to do now.
pub(super) struct Denial {
    pub(super) what: String,
    pub(super) next: &'static str,
}

impl Denial {
    /// The reasons come from the authentication session in `kubidmd_lib`. One that has no better
    /// text here is shown as it is.
    pub(super) fn new(reason: &str) -> Self {
        let (what, next) = match reason {
            "incorrect password" | "incorrect totp" | "invalid backup code" => (
                "The password or the code was wrong.",
                "Check both, then start again.",
            ),
            "invalid webauthn authentication" => (
                "Your passkey or security key was not accepted.",
                "Start again, and use one that you added to this account.",
            ),
            "Account is temporarily locked" | "Credential is temporarily locked" => (
                "There were too many attempts.",
                "Wait a few minutes, then start again.",
            ),
            "account expired" => (
                "This account has expired, or can't be used yet.",
                "Ask your administrator.",
            ),
            "the credential no longer meets account policy requirements"
            | "password is in badlist" => (
                "What you signed in with is no longer allowed for this account.",
                "Ask your administrator for a link to set up something new.",
            ),
            // One text for every account that the provider can't open, so that it tells nothing.
            PROVIDER_SIGN_IN_REFUSED => (
                "You can't sign in with that service here.",
                "Start again with your username, or ask your administrator.",
            ),
            "oauth2 provider refused the login" => (
                "The other service did not sign you in.",
                "Start again, or choose another way to sign in.",
            ),
            "oauth2 session expired" => ("Signing in took too long.", "Start again."),
            SIGN_IN_GONE => (
                "We could not continue.",
                "It may have taken too long. Start again.",
            ),
            _ => {
                return Denial {
                    what: format!("Reason: {reason}"),
                    next: "Start again. If it does not help, ask your administrator.",
                }
            }
        };
        Denial {
            what: what.to_string(),
            next,
        }
    }
}

/// A page that is not there, or that this account may not open.
#[derive(Template, WebTemplate)]
#[template(path = "kit/refused.html")]
struct RefusedView {
    domain_info: DomainInfoRead,
    operation_id: Uuid,
    not_found: bool,
}

impl RefusedView {
    fn band(&self) -> Band {
        Band::new(&self.domain_info)
            .text(if self.not_found {
                "There is no page at this address"
            } else {
                "You can't open this page"
            })
            .focus()
    }
}

pub(super) async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "Route not found").into_response()
}

/// Marks an answer that explains itself. [`refused_page_layer`] leaves it alone.
#[derive(Clone, Copy)]
pub(super) struct Explained;

/// Handlers answer 403 and 404 with what htmx or a script needs: a toast, an error code or nothing.
/// When a browser opens such an address as a page, show a page. The status and the headers stay.
pub(super) async fn refused_page_layer(
    State(state): State<ServerState>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let opens_page = !headers.contains_key(HX_REQUEST)
        && headers
            .get_all(header::ACCEPT)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| value.contains("text/html"));
    let operation_id = request.extensions().get::<KOpId>().map(|k| k.eventid);

    let response = next.run(request).await;

    let not_found = response.status() == StatusCode::NOT_FOUND;
    let opens_page = opens_page && response.extensions().get::<Explained>().is_none();
    let Some(operation_id) = operation_id
        .filter(|_| opens_page && (not_found || response.status() == StatusCode::FORBIDDEN))
    else {
        return response;
    };

    let view = RefusedView {
        domain_info: state.qe_r_ref.domain_info_read(),
        operation_id,
        not_found,
    };
    let Ok(html) = view.render() else {
        return response;
    };

    let (mut parts, _) = response.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    Response::from_parts(parts, Body::from(html))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVIL: &str = "<script>alert(1)</script>";

    fn domain_info() -> DomainInfoRead {
        kubidmd_lib::server::DomainInfo::new_test().read()
    }

    fn error_page(err_code: OperationError) -> (String, Uuid) {
        let operation_id = Uuid::new_v4();
        let html = UnrecoverableErrorView {
            err_code,
            operation_id,
            domain_info: domain_info(),
        }
        .render()
        .expect("Failed to render");
        (html, operation_id)
    }

    #[test]
    fn error_page_shows_the_id_and_no_error_code() {
        let (html, operation_id) = error_page(OperationError::InvalidState);
        assert!(html.contains("<title>Something went wrong</title>"));
        assert!(html.contains("Something went wrong on our side</h1>"));
        assert!(html.contains(&operation_id.to_string()));
        assert!(!html.contains("InvalidState"));
        // One frame, not the frame of the older pages around it.
        for once in ["<h1", "<main", "<header", "<footer", "k-band"] {
            assert_eq!(html.matches(once).count(), 1, "{once}");
        }
    }

    #[test]
    fn maintenance_is_not_called_an_error() {
        let (html, _) = error_page(OperationError::MT0001NodeInMaintenance);
        assert!(html.contains("This service is not available right now</h1>"));
        assert!(!html.contains("went wrong"));
    }

    #[test]
    fn refused_pages() {
        for (not_found, sentence) in [
            (true, "There is no page at this address"),
            (false, "You can't open this page"),
        ] {
            let operation_id = Uuid::new_v4();
            let html = RefusedView {
                domain_info: domain_info(),
                operation_id,
                not_found,
            }
            .render()
            .expect("Failed to render");
            assert!(html.contains(&sentence.replace('\'', "&#39;")), "{html}");
            assert_eq!(html.contains(&operation_id.to_string()), !not_found);
        }
    }

    #[test]
    fn denial_reasons() {
        let known = Denial::new("incorrect totp");
        assert_eq!(known.what, "The password or the code was wrong.");
        // The same text whichever of the two was wrong.
        assert_eq!(known.what, Denial::new("incorrect password").what);

        // Nothing about the account: not that there is none, or why it may not sign in.
        let provider = Denial::new(PROVIDER_SIGN_IN_REFUSED);
        assert_eq!(provider.what, "You can't sign in with that service here.");
        for word in ["account", "linked", "expired"] {
            assert!(!format!("{} {}", provider.what, provider.next).contains(word));
        }
        let refused = Denial::new("oauth2 provider refused the login");
        assert_eq!(refused.what, "The other service did not sign you in.");

        let unknown = Denial::new(EVIL);
        assert_eq!(unknown.what, format!("Reason: {EVIL}"));

        // We don't know why it is gone, and don't claim to.
        let gone = Denial::new(SIGN_IN_GONE);
        assert_eq!(gone.what, "We could not continue.");
        assert_ne!(gone.what, Denial::new("oauth2 session expired").what);
    }
}
