//! Kubidm: who may send the requests that change something.

use axum::{
    extract::Request,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use axum_htmx::HX_REQUEST;

/// Refuses a change that does not come from one of our own pages: a form on another site can't set
/// this header. `HxRequestGuardLayer` of `axum_htmx` is not enough, because it runs the handler
/// first and then replaces its answer.
pub(super) async fn own_pages_only(request: Request, next: Next) -> Response {
    if request.headers().contains_key(HX_REQUEST) {
        next.run(request).await
    } else {
        StatusCode::FORBIDDEN.into_response()
    }
}
