use crate::https::ServerState;
use axum::{
    routing::{get, post},
    Router,
};
use axum_htmx::HxRequestGuardLayer;

// Kubidm: the pages for people and groups are our own, in place of upstream's `persons` and
// `groups`. The addresses are the same.
pub(crate) mod group;
pub(crate) mod oauth2;
pub(crate) mod people;
pub(crate) mod persons;
mod shared;
pub(super) use shared::Pager;

pub fn admin_router() -> Router<ServerState> {
    let unguarded_router = Router::new()
        .route("/persons", get(people::list))
        .route("/person/new", get(people::new))
        .route("/person/{person_uuid}/view", get(people::view))
        .route("/groups", get(group::list))
        .route("/group/new", get(group::new))
        .route("/group/{group_uuid}/view", get(group::view))
        .route("/group/{group_uuid}/edit", get(group::edit))
        .route("/oauth2", get(oauth2::view_oauth2_get));
    let guarded_router = Router::new().layer(HxRequestGuardLayer::new("/ui"));

    Router::new().merge(unguarded_router).merge(guarded_router)
}

pub fn admin_api_router() -> Router<ServerState> {
    Router::new()
        .route("/person/create", post(people::create))
        .route("/person/{person_uuid}/remove", post(people::delete))
        .route("/group/create", post(group::create))
        .route("/group/{group_uuid}", post(group::save))
        .route("/group/{group_uuid}/remove", post(group::delete))
        .route("/group/{group_uuid}/add_member", post(group::add_member))
        .route(
            "/group/{group_uuid}/remove_member",
            post(group::remove_member),
        )
        .layer(axum::middleware::from_fn(super::guard::own_pages_only))
}
