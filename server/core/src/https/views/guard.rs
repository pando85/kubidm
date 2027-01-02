//! Kubidm: who may send the requests that change something.

use axum::{
    extract::Request,
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_htmx::HX_REQUEST;

/// Did one of our own pages send this? A form on another site can't set the header of htmx. For a form
/// that works without scripts, the browser says where it comes from, and no page can change that.
/// `same-site` is not enough: it is another host below our domain, which also gets the session cookie.
fn is_own_page(headers: &HeaderMap) -> bool {
    headers.contains_key(HX_REQUEST)
        || headers
            .get("sec-fetch-site")
            .is_some_and(|site| site == "same-origin")
}

/// Refuses a change that does not come from one of our own pages. `HxRequestGuardLayer` of
/// `axum_htmx` is not enough, because it runs the handler first and then replaces its answer.
pub(super) async fn own_pages_only(request: Request, next: Next) -> Response {
    if is_own_page(request.headers()) {
        next.run(request).await
    } else {
        StatusCode::FORBIDDEN.into_response()
    }
}

/// Did a page of another site send this, as far as the browser says? Another host below our domain
/// counts as another site.
fn is_from_another_site(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .is_some_and(|site| site == "cross-site" || site == "same-site")
}

/// Refuses to begin a sign-in that another site started in the browser of somebody. That person could
/// end up in an account, or at a provider, that they didn't choose. Unlike [`own_pages_only`] it
/// allows a browser that doesn't say where the request comes from: nobody is signed in yet, and old
/// browsers must be able to.
pub(super) async fn not_from_another_site(request: Request, next: Next) -> Response {
    if is_from_another_site(request.headers()) {
        StatusCode::FORBIDDEN.into_response()
    } else {
        next.run(request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_in_that_another_site_begins() {
        for (site, refused) in [
            ("cross-site", true),
            ("same-site", true),
            ("same-origin", false),
            ("none", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("sec-fetch-site", site.parse().expect("a header"));
            assert_eq!(is_from_another_site(&headers), refused, "{site}");
        }
        assert!(!is_from_another_site(&HeaderMap::new()));
    }

    #[test]
    fn only_our_own_pages() {
        for (header, value, own) in [
            ("hx-request", "true", true),
            ("sec-fetch-site", "same-origin", true),
            ("sec-fetch-site", "same-site", false),
            ("sec-fetch-site", "cross-site", false),
            ("sec-fetch-site", "none", false),
            ("origin", "https://idm.example.com", false),
            ("referer", "https://idm.example.com/ui", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header, value.parse().expect("a header"));
            assert_eq!(is_own_page(&headers), own, "{header} {value}");
        }
        assert!(!is_own_page(&HeaderMap::new()));
    }
}
