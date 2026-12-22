//! Kubidm: the brand of this installation on the pages, and its files.
//!
//! Every page needs the brand, whatever its view holds: the base templates load the stylesheet and
//! the icon. So it is not a field of each view. [site_layer] sets it around a request to the web
//! UI, and templates read it with [site].

use crate::{
    branding::{Branding, Site},
    https::ServerState,
};
use axum::{
    extract::{Path, Request, State},
    http::{
        header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE},
        StatusCode,
    },
    middleware::Next,
    response::{IntoResponse, Response},
};
use kubidmd_lib::idm::server::DomainInfoRead;
use std::sync::Arc;

/// An SVG can hold scripts. As an image on a page they never run, and with this policy they do not
/// run either when somebody opens the file itself.
pub(crate) const IMAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; sandbox";

tokio::task_local! {
    static SITE: Arc<Site>;
}

/// The brand of the page that is being rendered.
pub(crate) fn site() -> Arc<Site> {
    SITE.try_with(Arc::clone).unwrap_or_else(|_| {
        // Only in unit tests, which render without a request.
        Arc::new(Site::from_parts(&Branding::default(), "Kubidm", None))
    })
}

/// The same for a view that knows the domain: it shows the right name without a request too.
pub(crate) fn site_of(domain_info: &DomainInfoRead) -> Arc<Site> {
    SITE.try_with(Arc::clone)
        .unwrap_or_else(|_| Arc::new(Site::new(&Branding::default(), domain_info)))
}

pub(crate) async fn site_layer(
    State(state): State<ServerState>,
    request: Request,
    next: Next,
) -> Response {
    let site = Site::new(&state.branding, &state.qe_r_ref.domain_info_read());
    SITE.scope(Arc::new(site), next.run(request)).await
}

/// The stylesheet and the images of the configuration. The name holds a hash of the content, so
/// browsers may keep the file for ever.
pub(crate) async fn asset_get(
    State(state): State<ServerState>,
    Path(name): Path<String>,
) -> Response {
    match state.branding.asset(&name) {
        Some(asset) => (
            [
                (CONTENT_TYPE, asset.content_type),
                (CONTENT_SECURITY_POLICY, IMAGE_CSP),
                (CACHE_CONTROL, "public, max-age=31536000, immutable"),
            ],
            asset.body.clone(),
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
