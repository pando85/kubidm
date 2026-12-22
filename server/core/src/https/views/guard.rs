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

#[cfg(test)]
mod tests {
    use super::*;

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
