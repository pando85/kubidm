use crate::https::{middleware::caching::dont_cache_me, ServerState};
use axum::{
    middleware::from_fn,
    routing::{get, post},
    Router,
};
use axum_htmx::HxRequestGuardLayer;

// Kubidm: the pages are our own, in place of upstream's `persons`, `groups` and `oauth2`. The
// addresses of the lists are the same.
pub(crate) mod access_rule;
pub(crate) mod delegation;
pub(crate) mod delegation_new;
#[cfg(test)]
mod example;
pub(crate) mod group;
mod length;
mod membership;
pub(crate) mod oauth2;
pub(crate) mod oauth2_new;
pub(crate) mod people;
pub(crate) mod persons;
pub(crate) mod provider;
pub(crate) mod provider_form;
mod rule;
pub(crate) mod rule_form;
pub(crate) mod scim_target;
pub(crate) mod server;
mod shared;
pub(crate) mod sign_in_policy;
pub(crate) mod sign_in_policy_form;
pub(super) use shared::{unlock_return_path, Pager};

pub fn admin_router() -> Router<ServerState> {
    let unguarded_router = Router::new()
        .route("/persons", get(people::list))
        .route("/person/new", get(people::new))
        .route("/person/{person_uuid}/view", get(people::view))
        .route("/groups", get(group::list))
        .route("/group/new", get(group::new))
        .route("/group/new/rule", get(rule_form::new))
        .route("/group/{group_uuid}/rule", get(rule_form::edit))
        .route("/group/{group_uuid}/view", get(group::view))
        .route("/group/{group_uuid}/edit", get(group::edit))
        .route("/oauth2", get(oauth2::list))
        .route("/oauth2/new", get(oauth2_new::new))
        .route("/oauth2/{client_uuid}/view", get(oauth2::view))
        .route("/delegations", get(delegation::list))
        .route("/delegation/new", get(delegation_new::new))
        .route("/delegation/{delegation_uuid}/view", get(delegation::view))
        .route("/access_rules", get(access_rule::list))
        .route("/access_rule/{rule_uuid}/view", get(access_rule::view))
        .route("/sign_in_policies", get(sign_in_policy::list))
        .route("/sign_in_policy/new", get(sign_in_policy_form::new))
        // In the path and not in the query, which is lost when they unlock the session there.
        .route(
            "/sign_in_policy/for/{client_name}",
            get(sign_in_policy_form::new_for_client),
        )
        .route(
            "/sign_in_policy/{policy_uuid}/view",
            get(sign_in_policy::view),
        )
        .route(
            "/sign_in_policy/{policy_uuid}/edit",
            get(sign_in_policy_form::edit),
        )
        .route("/providers", get(provider::list))
        .route("/provider/new", get(provider_form::new))
        .route("/provider/{provider_uuid}/view", get(provider::view))
        .route("/provider/{provider_uuid}/edit", get(provider_form::edit))
        .route("/scim_targets", get(scim_target::list))
        .route("/scim_target/{target_uuid}/view", get(scim_target::view))
        .route("/server", get(server::view));
    let guarded_router = Router::new().layer(HxRequestGuardLayer::new("/ui"));

    Router::new()
        .merge(unguarded_router)
        .merge(guarded_router)
        // Kubidm: these pages show personal data, and a reset link or the secret of a client until
        // the reader leaves.
        .layer(from_fn(dont_cache_me))
}

pub fn admin_api_router() -> Router<ServerState> {
    Router::new()
        .route("/person/create", post(people::create))
        .route("/person/{person_uuid}/remove", post(people::delete))
        .route("/person/{person_uuid}/add_group", post(people::add_group))
        .route("/person/{person_uuid}/reset_link", post(people::reset_link))
        .route("/person/{person_uuid}/link", post(people::link))
        .route("/person/{person_uuid}/unlink", post(people::unlink))
        .route("/group/create", post(group::create))
        .route("/group/create_by_rule", post(rule_form::create))
        .route("/group/{group_uuid}", post(group::save))
        .route("/group/{group_uuid}/rule", post(rule_form::save))
        .route("/group/{group_uuid}/remove", post(group::delete))
        .route("/group/{group_uuid}/add_member", post(group::add_member))
        .route(
            "/group/{group_uuid}/remove_member",
            post(group::remove_member),
        )
        .route("/delegation/create", post(delegation_new::create))
        .route("/delegation/{delegation_uuid}/end", post(delegation::end))
        .route(
            "/access_rule/{rule_uuid}/conditions",
            post(access_rule::conditions),
        )
        .route("/sign_in_policy/create", post(sign_in_policy_form::create))
        .route(
            "/sign_in_policy/{policy_uuid}/edit",
            post(sign_in_policy_form::save),
        )
        .route(
            "/sign_in_policy/{policy_uuid}/enforce",
            post(sign_in_policy::enforce),
        )
        .route(
            "/sign_in_policy/{policy_uuid}/report",
            post(sign_in_policy::report),
        )
        .route(
            "/sign_in_policy/{policy_uuid}/delete",
            post(sign_in_policy::delete),
        )
        .route("/provider/create", post(provider_form::create))
        .route("/provider/{provider_uuid}/edit", post(provider_form::save))
        .route("/provider/{provider_uuid}/secret", post(provider::secret))
        .route("/provider/{provider_uuid}/delete", post(provider::delete))
        .route("/scim_target/{target_uuid}/trial", post(scim_target::trial))
        .route(
            "/scim_target/{target_uuid}/enable",
            post(scim_target::enable),
        )
        .route(
            "/scim_target/{target_uuid}/disable",
            post(scim_target::disable),
        )
        .route(
            "/scim_target/{target_uuid}/reconcile",
            post(scim_target::reconcile),
        )
        .route("/oauth2/create", post(oauth2_new::create))
        .route("/oauth2/{client_uuid}/secret", post(oauth2::secret))
        .route("/oauth2/{client_uuid}/remove", post(oauth2::delete))
        .layer(from_fn(super::guard::own_pages_only))
        .layer(from_fn(dont_cache_me))
}
