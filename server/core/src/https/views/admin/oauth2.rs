#![allow(clippy::result_large_err)]
//! Kubidm: the list of OAuth2 clients, and the page of one client: who can use it, its settings, its
//! secret for those who ask and may read it, and deleting it.

use super::people::RecordQuery;
use super::shared::{
    count, go_to, link_of, Done, ListQuery, ListView, Neighbours, Refusal, Results, ResultsView,
    Visit, RESULTS,
};
use super::sign_in_policy::{path_of_new_for, Row as PolicyRow};
use crate::{
    actors::directory::DirectoryClient,
    https::views::{
        band::Band,
        navbar::{NavbarCtx, Page},
        Urls,
    },
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Path, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use axum_htmx::HxTarget;
use kubidm_proto::internal::OperationError;
use kubidmd_lib::{
    constants::EntryClass,
    prelude::{Url, Uuid},
    server::directory::{
        oauth2::{OAuth2ClientDetail, OAuth2ClientType, OAuth2GroupClaim, OAuth2GroupScopes},
        DirectoryKind, DirectoryRecord,
    },
    valueset::AsymmetricAlg,
};
use std::collections::BTreeSet;

const KIND: DirectoryKind = DirectoryKind::Clients;

fn list_sentence(band: Band, clients: usize) -> Band {
    match clients {
        0 => band.text("You can see ").strong("no OAuth2 clients"),
        1 => band.strong("1 OAuth2 client").text(" signs people in here"),
        clients => band
            .strong(format!("{clients} OAuth2 clients"))
            .text(" sign people in here"),
    }
}

pub(crate) async fn list(
    visit: Visit,
    swapped: HxTarget,
    Query(query): Query<ListQuery>,
) -> Result<Response, Response> {
    let results = Results::load(&visit, KIND, &query.q, query.page()).await?;
    if swapped.0.as_deref() == Some(RESULTS) {
        return Ok(ResultsView { results }.into_response());
    }
    let navbar_ctx = visit.navbar(Page::OAuth2).await;
    let navbar_ctx = match results.count_all(&visit).await? {
        Some(clients) => navbar_ctx.say(|band| list_sentence(band, clients)),
        None => navbar_ctx,
    };
    Ok(ListView {
        navbar_ctx,
        may_create: visit.may_create(KIND).await?,
        done: query.done,
        results,
    }
    .into_response())
}

/// One setting in words.
#[derive(Debug, PartialEq, Eq)]
struct Setting {
    name: &'static str,
    value: String,
    /// Why the value is weaker than the default.
    warning: Option<&'static str>,
}

impl Setting {
    fn new(name: &'static str, value: impl Into<String>) -> Self {
        Setting {
            name,
            value: value.into(),
            warning: None,
        }
    }

    fn warn_if(mut self, weak: bool, warning: &'static str) -> Self {
        self.warning = weak.then_some(warning);
        self
    }
}

/// "16 hours", in the largest unit that is exact.
pub(super) fn duration_words(seconds: u32) -> String {
    match seconds {
        s if s >= 86_400 && s % 86_400 == 0 => count((s / 86_400) as usize, "day", "days"),
        s if s >= 3600 && s % 3600 == 0 => count((s / 3600) as usize, "hour", "hours"),
        s if s >= 60 && s % 60 == 0 => count((s / 60) as usize, "minute", "minutes"),
        s => count(s as usize, "second", "seconds"),
    }
}

/// Scopes or values, as in a sentence.
fn joined(values: &BTreeSet<String>) -> String {
    values
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// A client, and what the reader can do with it now.
struct ClientPage {
    record: DirectoryRecord,
    client: OAuth2ClientDetail,
    privileged: bool,
    /// Where an app finds the settings of this server.
    discovery: String,
}

impl ClientPage {
    fn new(
        record: DirectoryRecord,
        client: OAuth2ClientDetail,
        privileged: bool,
        origin: &Url,
    ) -> Self {
        let mut discovery = origin.clone();
        discovery.set_path(&format!(
            "/oauth2/openid/{}/.well-known/openid-configuration",
            record.row.name
        ));
        ClientPage {
            record,
            client,
            privileged,
            discovery: discovery.to_string(),
        }
    }

    fn name(&self) -> &str {
        let row = &self.record.row;
        row.displayname.as_deref().unwrap_or(&row.name)
    }

    fn sentence(&self, band: Band) -> Band {
        let image = self
            .client
            .has_image
            .then(|| format!("/ui/images/oauth2/{}", self.record.row.name));
        let band = band.app(self.name(), image);
        match self.client.scopes.as_ref().map(Vec::len) {
            None => band,
            Some(0) => band.text(" is open to ").strong("nobody yet"),
            Some(groups) => band
                .text(" is open to ")
                .strong(count(groups, "group", "groups")),
        }
    }

    fn type_words(&self) -> Option<(&'static str, &'static str)> {
        self.client.client_type.map(|kind| match kind {
            OAuth2ClientType::Confidential => ("Confidential", "The app has a secret."),
            OAuth2ClientType::Public => (
                "Public",
                "The app runs on the devices of people and can't keep a secret.",
            ),
        })
    }

    fn added_words(&self) -> &'static str {
        if self.can_show_secret() {
            "The client was added. Set up the app with its client ID and secret."
        } else {
            "The client was added. Set up the app with its client ID."
        }
    }

    fn has_groups(&self) -> bool {
        self.client
            .scopes
            .as_ref()
            .is_some_and(|groups| !groups.is_empty())
    }

    fn extra_scopes(&self) -> Option<&Vec<OAuth2GroupScopes>> {
        self.client
            .extra_scopes
            .as_ref()
            .filter(|groups| !groups.is_empty())
    }

    fn claims(&self) -> Option<&Vec<OAuth2GroupClaim>> {
        self.client
            .claims
            .as_ref()
            .filter(|claims| !claims.is_empty())
    }

    /// Only what the reader can read, and what this type of client has.
    fn settings(&self) -> Vec<Setting> {
        let settings = &self.client.settings;
        let pkce = settings.requires_pkce.map(|required| {
            Setting::new("PKCE", if required { "Required" } else { "Not required" }).warn_if(
                !required,
                "Someone who intercepts a sign-in could use it. Require it if the app supports it.",
            )
        });
        let consent = settings.asks_for_consent.map(|asks| {
            Setting::new(
                "Consent",
                if asks {
                    "People are asked before the app learns who they are"
                } else {
                    "People are not asked"
                },
            )
        });
        let localhost = settings.allows_localhost.map(|allowed| {
            Setting::new(
                "Programs on the person's device",
                if allowed {
                    "Can receive the sign-in"
                } else {
                    "Can't receive the sign-in"
                },
            )
        });
        let username = settings.short_username.map(|short| {
            Setting::new(
                "Username that the app gets",
                if short {
                    "Without the domain"
                } else {
                    "With the domain"
                },
            )
        });
        let signature = settings.signature.map(|algorithm| {
            Setting::new("Signature of ID tokens", algorithm.to_string()).warn_if(
                algorithm == AsymmetricAlg::RS256,
                "This is for old apps. Use ES256 if the app supports it.",
            )
        });
        let access = settings.readable_access_tokens.map(|readable| {
            Setting::new(
                "Access tokens without OpenID Connect",
                if readable {
                    "The app can read them (RFC 9068)"
                } else {
                    "Only this server can read them"
                },
            )
        });
        let refresh = settings
            .refresh_token_expiry
            .map(|seconds| Setting::new("Refresh tokens last", duration_words(seconds)));
        [
            pkce, consent, localhost, username, signature, access, refresh,
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// The command line tool can do more for them than this page.
    fn may_change(&self) -> bool {
        self.record.rights.name
    }

    fn can_show_secret(&self) -> bool {
        self.privileged && self.client.read_secret_now
    }

    fn may_delete(&self) -> bool {
        self.record.rights.delete && !self.record.synced && !self.record.builtin
    }

    fn can_delete(&self) -> bool {
        self.privileged && self.may_delete() && self.client.delete_now
    }

    fn has_aside(&self) -> bool {
        self.can_show_secret() || self.can_delete()
    }

    /// What could be done, but not before confirming that it is them. An access profile can ask for
    /// a confirmation that is more recent than the one that unlocked the session.
    fn locked_words(&self) -> Option<&'static str> {
        let secret = self.client.read_secret && !self.can_show_secret();
        let delete = self.may_delete() && !self.can_delete();
        match (secret, delete) {
            (true, true) => {
                Some("To see the secret or delete this client, first confirm that it's you.")
            }
            (true, false) => Some("To see the secret, first confirm that it's you."),
            (false, true) => Some("To delete this client, first confirm that it's you."),
            (false, false) => None,
        }
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/oauth2.html")]
struct ClientView {
    navbar_ctx: NavbarCtx,
    page: ClientPage,
    neighbours: Option<Neighbours>,
    done: Option<Done>,
    /// The sign-in policies for it that the reader can see.
    policies: Vec<PolicyRow>,
    /// Where they can add one, if they may.
    new_policy: Option<String>,
}

pub(crate) async fn view(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Query(query): Query<RecordQuery>,
) -> Result<Response, Response> {
    let loaded = visit
        .state
        .qe_r_ref
        .handle_directory_client(visit.auth.clone(), visit.kopid.eventid, uuid)
        .await;
    let DirectoryClient {
        record,
        client,
        position,
    } = match loaded {
        Err(OperationError::NoMatchingEntries) => return Ok(visit.missing(KIND).await),
        loaded => loaded.map_err(|err| visit.error(err))?,
    };
    let policies = visit
        .state
        .qe_r_ref
        .handle_directory_sign_in_policies(visit.auth.clone(), visit.kopid.eventid, Some(uuid))
        .await
        .map_err(|err| visit.error(err))?;
    let new_policy = policies
        .may_create
        .then(|| path_of_new_for(&record.row.name));
    let page = ClientPage::new(record, client, visit.privileged, &visit.state.origin);
    let navbar_ctx = visit
        .navbar(Page::Client(page.name().to_string()))
        .await
        .say(|band| page.sentence(band));
    Ok(ClientView {
        navbar_ctx,
        page,
        neighbours: position.map(|at| Neighbours::new(KIND, at)),
        done: query.done,
        policies: policies.policies.iter().map(PolicyRow::new).collect(),
        new_policy,
    }
    .into_response())
}

/// The secret of a client. It is only in this answer: nothing stores or logs it, so there is no
/// `Debug`.
#[derive(Template, WebTemplate)]
#[template(path = "admin/oauth2_secret.html")]
struct SecretView {
    secret: String,
}

pub(crate) async fn secret(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    const PLACE: &str = "secret-refusal";
    // The right to read is enough for the API. Here someone could sit down at a browser that was
    // left open, so the person confirms that it is them, as for a change.
    if !visit.privileged {
        return Ok(visit.refuse_locked(PLACE));
    }
    let secret = visit
        .state
        .qe_r_ref
        .handle_directory_client_secret(visit.auth.clone(), visit.kopid.eventid, uuid)
        .await;
    Ok(match secret {
        Ok(secret) => SecretView { secret }.into_response(),
        Err(OperationError::AccessDenied) => visit.refuse(
            PLACE,
            Refusal::new(
                StatusCode::FORBIDDEN,
                "Your account doesn't have the right to read the secret of this client.",
            )
            .unlock_or_ask(),
        ),
        Err(err) => visit.refuse(PLACE, Refusal::from_error(&err)),
    })
}

pub(crate) async fn delete(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    const PLACE: &str = "delete-refusal";
    // The server refuses it too, but can't say that only the confirmation is missing.
    if !visit.privileged {
        return Ok(visit.refuse_locked(PLACE));
    }
    let deleted = visit
        .state
        .qe_w_ref
        .scim_entry_id_delete(
            visit.auth.clone(),
            visit.kopid.eventid,
            uuid.to_string(),
            EntryClass::OAuth2ResourceServer,
        )
        .await;
    Ok(match deleted {
        Ok(()) => go_to("/ui/admin/oauth2?done=deleted".to_string()),
        Err(OperationError::AccessDenied | OperationError::SystemProtectedObject) => visit.refuse(
            PLACE,
            Refusal::new(
                StatusCode::FORBIDDEN,
                "Your account doesn't have the right to delete this client.",
            )
            .unlock_or_ask(),
        ),
        Err(err) => visit.refuse(PLACE, Refusal::from_error(&err)),
    })
}

#[cfg(test)]
#[path = "oauth2_tests.rs"]
mod tests;
