#![allow(clippy::result_large_err)]
//! Kubidm: the list of the outside identity providers that sign people in to this server, and the
//! page of one: its settings, and the questions before its client secret is replaced and before it is
//! deleted. The form is in [`super::provider_form`]. How a person is linked to one is on the page of
//! the person, see [`super::people`].
//!
//! Nothing here ever shows a client secret.

use super::shared::{capitalized, count, go_to, Done, ListQuery, Refusal, Visit};
use crate::{
    actors::directory::DirectoryFederations,
    https::views::{
        band::Band,
        failure::Explained,
        navbar::{NavbarCtx, Page},
        Urls,
    },
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Form, Path, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension,
};
use kubidm_proto::internal::OperationError;
use kubidmd_lib::{
    prelude::Uuid,
    server::directory::federations::{
        DirectoryFederation, DirectoryFederationDetail, FederationChange, FederationChanged,
        FederationSettings, OAUTH2_CLIENT_AUTHORISATION_RESPONSE_PATH,
    },
};
use serde::Deserialize;
use url::Url;

pub(super) const LIST: &str = "/ui/admin/providers";

pub(super) fn path_of(uuid: &Uuid) -> String {
    format!("/ui/admin/provider/{uuid}/view")
}

/// Where a provider sends people back to. It has to know this address.
pub(super) fn redirect_address(origin: &Url) -> String {
    let mut address = origin.clone();
    address.set_path(OAUTH2_CLIENT_AUTHORISATION_RESPONSE_PATH);
    address.to_string()
}

fn people(number: usize) -> String {
    count(number, "person", "people")
}

/// "3 people sign in"
fn who_signs_in(linked: usize) -> String {
    let verb = if linked == 1 { "signs" } else { "sign" };
    format!("{} {verb} in", people(linked))
}

/// The button on the sign-in page. Without a display name there is none.
fn button_words(settings: &FederationSettings) -> Option<String> {
    settings
        .display_name
        .as_ref()
        .map(|name| format!("Sign in with {name}"))
}

/// A provider in the list.
struct Row {
    path: String,
    name: String,
    /// The host that people are sent to.
    host: String,
    button: Option<String>,
    people: String,
}

impl Row {
    fn new(provider: &DirectoryFederation) -> Self {
        let settings = &provider.settings;
        Row {
            path: path_of(&provider.uuid),
            name: settings.name.clone(),
            host: settings
                .authorisation_endpoint
                .as_ref()
                .or(settings.issuer.as_ref())
                .and_then(Url::host_str)
                .unwrap_or_default()
                .to_string(),
            button: button_words(settings),
            people: match provider.linked {
                0 => "Nobody yet".to_string(),
                linked => people(linked),
            },
        }
    }
}

/// The search looks at the names, the description and the issuer.
fn matches(provider: &DirectoryFederation, query: &str) -> bool {
    let query = query.to_lowercase();
    let has = |text: &str| text.to_lowercase().contains(&query);
    let settings = &provider.settings;
    has(&settings.name)
        || settings.display_name.as_deref().is_some_and(has)
        || settings.description.as_deref().is_some_and(has)
        || settings
            .issuer
            .as_ref()
            .is_some_and(|url| has(url.as_str()))
}

fn list_sentence(band: Band, all: &[DirectoryFederation]) -> Band {
    let linked: usize = all.iter().map(|provider| provider.linked).sum();
    let band = match all.len() {
        0 => return band.text("You can see ").strong("no identity providers"),
        1 => band
            .strong("1 identity provider")
            .text(" can sign people in"),
        providers => band
            .strong(format!("{providers} identity providers"))
            .text(" can sign people in"),
    };
    match linked {
        0 => band.note("Nobody is linked to one yet."),
        1 => band.note("1 person is linked to one."),
        linked => band.note(format!("{linked} people are linked to one.")),
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/providers.html")]
struct ProvidersView {
    navbar_ctx: NavbarCtx,
    rows: Vec<Row>,
    query: String,
    may_create: bool,
    may_see_more_unlocked: bool,
    done: Option<Done>,
}

pub(super) async fn load_all(visit: &Visit) -> Result<DirectoryFederations, Response> {
    visit
        .state
        .qe_r_ref
        .handle_directory_federations(visit.auth.clone(), visit.kopid.eventid)
        .await
        .map_err(|err| visit.error(err))
}

pub(crate) async fn list(
    visit: Visit,
    Query(query): Query<ListQuery>,
) -> Result<Response, Response> {
    let DirectoryFederations {
        federations,
        may_create,
        may_see_more_unlocked,
    } = load_all(&visit).await?;
    let words = query.q.trim().to_string();
    let navbar_ctx = visit
        .navbar(Page::Providers)
        .await
        .say(|band| list_sentence(band, &federations));
    Ok(ProvidersView {
        navbar_ctx,
        rows: federations
            .iter()
            .filter(|provider| matches(provider, &words))
            .map(Row::new)
            .collect(),
        query: words,
        may_create,
        may_see_more_unlocked,
        done: query.done,
    }
    .into_response())
}

/// A provider, and what the reader can do with it now.
struct ProviderPage {
    detail: DirectoryFederationDetail,
    privileged: bool,
    done: Option<Done>,
    redirect_address: String,
}

impl ProviderPage {
    fn provider(&self) -> &DirectoryFederation {
        &self.detail.shown
    }

    fn settings(&self) -> &FederationSettings {
        &self.detail.shown.settings
    }

    fn name(&self) -> &str {
        &self.settings().name
    }

    fn sentence(&self, band: Band) -> Band {
        match self.provider().linked {
            0 => band
                .text("Nobody signs in through ")
                .strong(self.name().to_string())
                .text(" yet"),
            linked => band
                .strong(who_signs_in(linked))
                .text(" through ")
                .strong(self.name().to_string()),
        }
    }

    fn button(&self) -> Option<String> {
        button_words(self.settings())
    }

    fn linked_words(&self) -> String {
        match self.provider().linked {
            0 => "Nobody".to_string(),
            linked => people(linked),
        }
    }

    /// The addresses at the provider that are set.
    fn addresses(&self) -> Vec<(&'static str, &Url)> {
        let settings = self.settings();
        [
            ("Issuer", &settings.issuer),
            ("Authorization endpoint", &settings.authorisation_endpoint),
            ("Token endpoint", &settings.token_endpoint),
            ("Keys", &settings.jwks_uri),
            ("Introspection endpoint", &settings.introspection_endpoint),
        ]
        .into_iter()
        .filter_map(|(label, url)| Some((label, url.as_ref()?)))
        .collect()
    }

    fn done_words(&self) -> Option<&'static str> {
        match self.done? {
            Done::Added => Some(
                "The identity provider was added. Now link people to it: each on their own page.",
            ),
            Done::Saved => Some("Saved."),
            _ => None,
        }
    }

    fn can_change(&self) -> bool {
        self.privileged && self.detail.change_now
    }

    fn can_replace_secret(&self) -> bool {
        self.privileged && self.detail.replace_secret_now
    }

    fn can_delete(&self) -> bool {
        self.privileged && self.detail.delete_now
    }

    fn has_aside(&self) -> bool {
        self.can_replace_secret() || self.can_delete()
    }

    /// Only the confirmation is missing.
    fn is_locked(&self) -> bool {
        (self.detail.may_change && !self.can_change())
            || (self.detail.may_replace_secret && !self.can_replace_secret())
            || (self.detail.may_delete && !self.can_delete())
    }

    /// Why it can't be deleted now. The server keeps a provider with people, because without it they
    /// have no way to sign in.
    fn linked_sentence(&self) -> Option<String> {
        match self.provider().linked {
            0 => None,
            linked => Some(linked_sentence(linked)),
        }
    }
}

fn linked_sentence(linked: usize) -> String {
    let who = who_signs_in(linked);
    let how = match linked {
        1 => "their link is taken away, on their page",
        _ => "their links are taken away, each on the page of the person",
    };
    format!("{who} through it. The server only deletes it after {how}.")
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/provider.html")]
struct ProviderView {
    navbar_ctx: NavbarCtx,
    page: ProviderPage,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/provider_missing.html")]
struct MissingView {
    navbar_ctx: NavbarCtx,
    may_see_more_unlocked: bool,
}

pub(super) async fn load(
    visit: &Visit,
    uuid: Uuid,
) -> Result<DirectoryFederationDetail, OperationError> {
    visit
        .state
        .qe_r_ref
        .handle_directory_federation(visit.auth.clone(), visit.kopid.eventid, uuid)
        .await
}

/// The same answer for a provider that is not there and one that they can't see.
pub(super) async fn missing(visit: &Visit) -> Result<Response, Response> {
    let may_see_more_unlocked = load_all(visit).await?.may_see_more_unlocked;
    let navbar_ctx = visit.navbar(Page::Providers).await.say(|band| {
        band.text("There is no identity provider here that ")
            .strong("you can see")
    });
    let view = MissingView {
        navbar_ctx,
        may_see_more_unlocked,
    };
    Ok((StatusCode::NOT_FOUND, Extension(Explained), view).into_response())
}

pub(crate) async fn view(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Query(query): Query<ListQuery>,
) -> Result<Response, Response> {
    let detail = match load(&visit, uuid).await {
        Err(OperationError::NoMatchingEntries) if !visit.is_htmx => return missing(&visit).await,
        loaded => loaded.map_err(|err| visit.error(err))?,
    };
    let page = ProviderPage {
        detail,
        privileged: visit.privileged,
        done: query.done,
        redirect_address: redirect_address(&visit.state.origin),
    };
    let navbar_ctx = visit
        .navbar(Page::Provider(page.name().to_string()))
        .await
        .say(|band| page.sentence(band));
    Ok(ProviderView { navbar_ctx, page }.into_response())
}

/// The reader decided on something else than what is there now.
pub(super) fn changed(uuid: &Uuid) -> Refusal {
    Refusal::new(
        StatusCode::CONFLICT,
        "Someone changed this identity provider in the meantime. Nothing was saved.",
    )
    .next("Look at it as it is now, and decide again.")
    .reopen(path_of(uuid))
}

/// Somebody was linked to it while the page was open.
pub(super) fn still_linked(uuid: &Uuid, linked: usize) -> Refusal {
    Refusal::new(StatusCode::CONFLICT, "It was not deleted.")
        .next(linked_sentence(linked))
        .reopen(path_of(uuid))
}

/// Why a change was refused, if no field is the reason.
pub(super) fn refusal(err: &OperationError) -> Refusal {
    match err {
        // The server says what is wrong, after the name of the attribute.
        OperationError::InvalidAttribute(message) => Refusal::new(
            StatusCode::BAD_REQUEST,
            "The server doesn't take these settings. Nothing was saved.",
        )
        .next(capitalized(message)),
        err => Refusal::from_error(err),
    }
}

/// What the button that deletes it sends.
#[derive(Deserialize, Debug, Default)]
#[serde(default)]
pub(crate) struct ActionForm {
    /// The [`DirectoryFederationDetail::seen`] of the page. Without it, nothing was seen.
    seen: String,
}

/// There is no `Debug`, because it has a secret.
#[derive(Deserialize, Default)]
#[serde(default)]
pub(crate) struct SecretForm {
    seen: String,
    client_secret: String,
}

async fn act(
    visit: Visit,
    uuid: Uuid,
    seen: &str,
    change: FederationChange,
    place: &str,
) -> Response {
    // The server refuses it too, but can't say that only the confirmation is missing.
    if !visit.privileged {
        return visit.refuse_locked(place);
    }
    let then = match change {
        FederationChange::Delete => format!("{LIST}?done=deleted"),
        FederationChange::Settings(_) | FederationChange::ClientSecret(_) => {
            format!("{}?done=saved", path_of(&uuid))
        }
    };
    let done = visit
        .state
        .qe_w_ref
        .handle_federation_change(visit.auth.clone(), uuid, seen, change, visit.kopid.eventid)
        .await;
    match done {
        Ok(FederationChanged::Done) => go_to(then),
        Ok(FederationChanged::Conflict) => visit.refuse(place, changed(&uuid)),
        Ok(FederationChanged::Linked(linked)) => visit.refuse(place, still_linked(&uuid, linked)),
        Err(err) => visit.refuse(place, refusal(&err)),
    }
}

/// Replace the client secret. Nobody can read the old one.
pub(crate) async fn secret(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<SecretForm>,
) -> Response {
    const PLACE: &str = "secret-refusal";
    let client_secret = form.client_secret.trim();
    if client_secret.is_empty() {
        let refusal = Refusal::new(StatusCode::BAD_REQUEST, "Enter the new client secret.");
        return visit.refuse(PLACE, refusal);
    }
    let change = FederationChange::ClientSecret(client_secret.to_string());
    act(visit, uuid, &form.seen, change, PLACE).await
}

pub(crate) async fn delete(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<ActionForm>,
) -> Response {
    let change = FederationChange::Delete;
    act(visit, uuid, &form.seen, change, "delete-refusal").await
}

#[cfg(test)]
#[path = "provider_tests.rs"]
mod tests;
