#![allow(clippy::result_large_err)]
//! Kubidm: adding an outside identity provider, and changing its settings.
//!
//! The server only says that a provider can't work after everything is written, and not why. So the
//! form checks the same before, and says it next to the field.
//!
//! The client secret is only in the form of a new provider. It never comes back from the server, also
//! not after an error in another field: the browser keeps what was typed.

use super::{
    provider::{changed, load, load_all, missing, path_of, redirect_address, refusal, LIST},
    shared::{go_to, Refusal, TextField, Visit},
};
use crate::https::views::{
    navbar::{NavbarCtx, Page},
    Urls,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Form, Path},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kubidm_proto::{
    attribute::Attribute,
    internal::{OperationError, SchemaError},
};
use kubidmd_lib::{
    prelude::Uuid,
    server::directory::federations::{
        endpoint_problem, DirectoryFederationDetail, EndpointProblem, FederationChange,
        FederationChanged, FederationSettings,
    },
};
use serde::Deserialize;
use std::collections::BTreeSet;
use url::Url;

const PLACE: &str = "form-refusal";

/// Every sign-in through the provider sends all of them.
const MOST_SCOPES: usize = 50;

/// The display name is on a button on the sign-in page, which everyone sees.
const LONGEST_DISPLAY_NAME: usize = 50;

/// There is no `Debug`, because it has a secret.
#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub(crate) struct ProviderForm {
    /// The [`DirectoryFederationDetail::seen`] of the page. A new provider has none.
    seen: String,
    name: String,
    display_name: String,
    description: String,
    client_id: String,
    /// Only for a new provider.
    client_secret: String,
    issuer: String,
    authorisation_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    introspection_endpoint: String,
    /// One on each line.
    scopes: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Name,
    DisplayName,
    Description,
    ClientId,
    ClientSecret,
    Issuer,
    AuthorisationEndpoint,
    TokenEndpoint,
    JwksUri,
    IntrospectionEndpoint,
    Scopes,
}

/// What is wrong with a field.
#[derive(Debug, PartialEq, Eq)]
struct Problem {
    field: Field,
    words: String,
}

impl Problem {
    fn new(field: Field, words: impl Into<String>) -> Self {
        Problem {
            field,
            words: words.into(),
        }
    }

    /// What the server found, if one field is the reason.
    fn of(err: &OperationError, form: &ProviderForm) -> Option<Self> {
        const PLAIN_TEXT: &str = "Enter a text without special characters.";
        match err {
            OperationError::AttributeUniqueness(attributes)
                if attributes.contains(&Attribute::Name) =>
            {
                Some(Problem::new(
                    Field::Name,
                    format!("Another entry already uses {}.", form.name.trim()),
                ))
            }
            OperationError::SchemaViolation(SchemaError::InvalidAttributeSyntax(attribute)) => [
                (
                    Attribute::Name,
                    Field::Name,
                    "This can't be the name of a provider. Use other characters.",
                ),
                (Attribute::OAuth2DisplayName, Field::DisplayName, PLAIN_TEXT),
                (Attribute::Description, Field::Description, PLAIN_TEXT),
                (Attribute::OAuth2ClientId, Field::ClientId, PLAIN_TEXT),
                (
                    Attribute::OAuth2ClientSecret,
                    Field::ClientSecret,
                    PLAIN_TEXT,
                ),
                (
                    Attribute::OAuth2RequestScopes,
                    Field::Scopes,
                    "A scope has letters, numbers and underscores, and can have dots, colons or dashes between them.",
                ),
            ]
            .into_iter()
            .find(|(attr, ..)| attribute == attr.as_str())
            .map(|(_, field, words)| Problem::new(field, words)),
            _ => None,
        }
    }
}

/// The browser makes one line of a text.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn not_empty(text: String) -> Option<String> {
    Some(text).filter(|text| !text.is_empty())
}

/// An address at the provider, or nothing if the field is empty.
fn address(field: Field, text: &str) -> Result<Option<Url>, Problem> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let url = Url::parse(text).map_err(|_| {
        Problem::new(
            field,
            "Enter a whole address, such as https://idp.example.com.",
        )
    })?;
    match endpoint_problem(&url) {
        None => Ok(Some(url)),
        Some(EndpointProblem::Credentials) => Err(Problem::new(
            field,
            "The address can't have a username or a password in it.",
        )),
        Some(EndpointProblem::NotHttps) => Err(Problem::new(
            field,
            "The address has to start with https://.",
        )),
    }
}

/// An address that the server needs.
fn needed_address(field: Field, text: &str) -> Result<Option<Url>, Problem> {
    match address(field, text)? {
        None => Err(Problem::new(field, "Enter an address.")),
        url => Ok(url),
    }
}

impl ProviderForm {
    fn of(detail: &DirectoryFederationDetail) -> Self {
        let settings = &detail.shown.settings;
        let text = |text: &Option<String>| one_line(text.as_deref().unwrap_or_default());
        let url = |url: &Option<Url>| url.as_ref().map(Url::to_string).unwrap_or_default();
        ProviderForm {
            seen: detail.seen.clone(),
            name: settings.name.clone(),
            display_name: text(&settings.display_name),
            description: text(&settings.description),
            client_id: settings.client_id.clone(),
            client_secret: String::new(),
            issuer: url(&settings.issuer),
            authorisation_endpoint: url(&settings.authorisation_endpoint),
            token_endpoint: url(&settings.token_endpoint),
            jwks_uri: url(&settings.jwks_uri),
            introspection_endpoint: url(&settings.introspection_endpoint),
            scopes: settings
                .scopes
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }

    /// What was entered, for a new provider or for a change of `current`. The first mistake wins, so
    /// this goes through the fields as the form does.
    fn entered(&self, current: Option<&FederationSettings>) -> Result<FederationSettings, Problem> {
        let name = self.name.trim().to_lowercase();
        if name.is_empty() {
            return Err(Problem::new(Field::Name, "Enter a name."));
        }
        // The form can't show a text of many lines, so it must not change one.
        let text = |entered: &str, old: fn(&FederationSettings) -> &Option<String>| {
            let entered = not_empty(one_line(entered));
            current
                .and_then(|settings| old(settings).clone())
                .filter(|old| entered.as_ref() == Some(&one_line(old)))
                .or(entered)
        };
        let display_name = text(&self.display_name, |settings| &settings.display_name);
        // One that is there already, maybe from the command line, can always be sent back.
        let is_new_name = current.is_none_or(|settings| settings.display_name != display_name);
        if is_new_name
            && display_name
                .as_ref()
                .is_some_and(|name| name.chars().count() > LONGEST_DISPLAY_NAME)
        {
            return Err(Problem::new(
                Field::DisplayName,
                format!(
                    "Enter at most {LONGEST_DISPLAY_NAME} characters. It has to fit on a button."
                ),
            ));
        }
        let description = text(&self.description, |settings| &settings.description);

        let client_id = self.client_id.trim().to_string();
        if client_id.is_empty() {
            return Err(Problem::new(Field::ClientId, "Enter a client ID."));
        }
        if current.is_none() && self.client_secret.trim().is_empty() {
            return Err(Problem::new(Field::ClientSecret, "Enter a client secret."));
        }

        let issuer = needed_address(Field::Issuer, &self.issuer)?;
        let authorisation_endpoint =
            needed_address(Field::AuthorisationEndpoint, &self.authorisation_endpoint)?;
        let token_endpoint = needed_address(Field::TokenEndpoint, &self.token_endpoint)?;
        let jwks_uri = address(Field::JwksUri, &self.jwks_uri)?;
        let introspection_endpoint =
            address(Field::IntrospectionEndpoint, &self.introspection_endpoint)?;
        if jwks_uri.is_none() && introspection_endpoint.is_none() {
            return Err(Problem::new(
                Field::JwksUri,
                "Enter this address or the introspection endpoint. Without one of them, the server can't check who signs in.",
            ));
        }

        let scopes: BTreeSet<String> = self
            .scopes
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect();
        let most = MOST_SCOPES.max(current.map_or(0, |settings| settings.scopes.len()));
        if scopes.len() > most {
            return Err(Problem::new(
                Field::Scopes,
                format!("Enter at most {most} lines."),
            ));
        }
        Ok(FederationSettings {
            name,
            display_name,
            description,
            client_id,
            issuer,
            authorisation_endpoint,
            token_endpoint,
            introspection_endpoint,
            jwks_uri,
            scopes,
        })
    }
}

/// A field that takes more than one value, for `admin/list_field.html`.
struct ListField<'a> {
    id: &'static str,
    label: &'static str,
    help: &'static str,
    value: &'a str,
    error: Option<&'a str>,
}

/// The form, with what was wrong with it.
struct Draft {
    /// `None` for a new provider.
    provider: Option<Uuid>,
    form: ProviderForm,
    problem: Option<Problem>,
}

impl Draft {
    fn is_new(&self) -> bool {
        self.provider.is_none()
    }

    /// Where the form goes.
    fn target(&self) -> String {
        match &self.provider {
            Some(uuid) => format!("/ui/api/admin/provider/{uuid}/edit"),
            None => "/ui/api/admin/provider/create".to_string(),
        }
    }

    fn cancel(&self) -> String {
        self.provider
            .as_ref()
            .map_or_else(|| LIST.to_string(), path_of)
    }

    fn error(&self, field: Field) -> Option<&str> {
        self.problem
            .as_ref()
            .filter(|problem| problem.field == field)
            .map(|problem| problem.words.as_str())
    }

    fn secret_error(&self) -> Option<&str> {
        self.error(Field::ClientSecret)
    }

    fn name_fields(&self) -> [TextField<'_>; 3] {
        let form = &self.form;
        let name_error = self.error(Field::Name);
        let display_name_error = self.error(Field::DisplayName);
        let description_error = self.error(Field::Description);
        [
            TextField {
                id: "name",
                label: "Name",
                help: "Small letters, numbers, dots, dashes and underscores. Administrators see it, and it is in the log of the server.",
                value: &form.name,
                required: true,
                literal: true,
                error: name_error,
                focus: name_error.is_some() || self.problem.is_none(),
            },
            TextField {
                id: "display_name",
                label: "Name on the sign-in page (optional)",
                help: "With a name, the sign-in page has a button “Sign in with” this name. Everyone who opens that page sees it. Without one, people type their username first.",
                value: &form.display_name,
                required: false,
                literal: false,
                error: display_name_error,
                focus: display_name_error.is_some(),
            },
            TextField {
                id: "description",
                label: "Description (optional)",
                help: "For administrators: what the provider is for.",
                value: &form.description,
                required: false,
                literal: false,
                error: description_error,
                focus: description_error.is_some(),
            },
        ]
    }

    fn client_id_field(&self) -> TextField<'_> {
        let error = self.error(Field::ClientId);
        TextField {
            id: "client_id",
            label: "Client ID",
            help: "The provider gives it to you when you register this server there.",
            value: &self.form.client_id,
            required: true,
            literal: true,
            error,
            focus: error.is_some(),
        }
    }

    fn address_fields(&self) -> [TextField<'_>; 5] {
        let form = &self.form;
        let field = |field: Field, id, label, help, value, required| {
            let error = self.error(field);
            TextField {
                id,
                label,
                help,
                value,
                required,
                literal: true,
                error,
                focus: error.is_some(),
            }
        };
        [
            field(
                Field::Issuer,
                "issuer",
                "Issuer",
                "In the document: issuer.",
                form.issuer.as_str(),
                true,
            ),
            field(
                Field::AuthorisationEndpoint,
                "authorisation_endpoint",
                "Authorization endpoint",
                "In the document: authorization_endpoint. People go there to sign in.",
                form.authorisation_endpoint.as_str(),
                true,
            ),
            field(
                Field::TokenEndpoint,
                "token_endpoint",
                "Token endpoint",
                "In the document: token_endpoint.",
                form.token_endpoint.as_str(),
                true,
            ),
            field(
                Field::JwksUri,
                "jwks_uri",
                "Keys",
                "In the document: jwks_uri. With these keys, the server checks who signed in.",
                form.jwks_uri.as_str(),
                false,
            ),
            field(
                Field::IntrospectionEndpoint,
                "introspection_endpoint",
                "Introspection endpoint (optional)",
                "In the document: introspection_endpoint. Only for a provider without keys, or to check a sign-in in both ways.",
                form.introspection_endpoint.as_str(),
                false,
            ),
        ]
    }

    fn scopes_field(&self) -> ListField<'_> {
        ListField {
            id: "scopes",
            label: "Scopes (optional)",
            help: "What the server asks the provider for, one on each line. openid is enough for most providers.",
            value: &self.form.scopes,
            error: self.error(Field::Scopes),
        }
    }
}

/// The page with the form, for a new provider and for a change.
#[derive(Template, WebTemplate)]
#[template(path = "admin/provider_edit.html")]
struct FormPageView {
    navbar_ctx: NavbarCtx,
    /// The last part of the breadcrumb.
    title: &'static str,
    /// The provider and its page. A new one has none.
    provider: Option<(String, String)>,
    /// The account has the right, maybe only after confirming that it is them.
    is_allowed: bool,
    can_write: bool,
    /// For the settings at the provider.
    redirect_address: String,
    draft: Draft,
}

/// The form alone, after an error in it.
#[derive(Template, WebTemplate)]
#[template(path = "admin/provider_form.html")]
struct FormView {
    draft: Draft,
}

pub(crate) async fn new(visit: Visit) -> Result<Response, Response> {
    let may_create = load_all(&visit).await?.may_create;
    let navbar_ctx = visit
        .navbar(Page::Provider("Add an identity provider".to_string()))
        .await
        .say(|band| {
            band.text("Add an ")
                .strong("identity provider")
                .note("People who are linked to it can then sign in there instead of here.")
        });
    Ok(FormPageView {
        navbar_ctx,
        title: "Add",
        provider: None,
        is_allowed: may_create,
        can_write: visit.privileged,
        redirect_address: redirect_address(&visit.state.origin),
        draft: Draft {
            provider: None,
            form: ProviderForm {
                scopes: "openid".to_string(),
                ..ProviderForm::default()
            },
            problem: None,
        },
    }
    .into_response())
}

pub(crate) async fn edit(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    let detail = match load(&visit, uuid).await {
        Err(OperationError::NoMatchingEntries) if !visit.is_htmx => return missing(&visit).await,
        loaded => loaded.map_err(|err| visit.error(err))?,
    };
    let name = detail.shown.settings.name.clone();
    let navbar_ctx = visit
        .navbar(Page::Provider(name.clone()))
        .await
        .say(|band| {
            let band = band.text("Change ").strong(name.clone());
            match detail.shown.linked {
                0 => band,
                1 => band.note("1 person signs in through it. With a wrong address, they can't."),
                linked => band.note(format!(
                    "{linked} people sign in through it. With a wrong address, they can't."
                )),
            }
        });
    Ok(FormPageView {
        navbar_ctx,
        title: "Change",
        provider: Some((name, path_of(&uuid))),
        is_allowed: detail.may_change,
        can_write: visit.privileged && detail.change_now,
        redirect_address: redirect_address(&visit.state.origin),
        draft: Draft {
            provider: Some(uuid),
            form: ProviderForm::of(&detail),
            problem: None,
        },
    }
    .into_response())
}

fn again(provider: Option<Uuid>, form: ProviderForm, problem: Problem) -> Response {
    FormView {
        draft: Draft {
            provider,
            form,
            problem: Some(problem),
        },
    }
    .into_response()
}

fn create_refusal(err: &OperationError) -> Refusal {
    match err {
        OperationError::AccessDenied => Refusal::new(
            StatusCode::FORBIDDEN,
            "Your account doesn't have the right to add an identity provider.",
        )
        .unlock_or_ask(),
        err => refusal(err),
    }
}

pub(crate) async fn create(visit: Visit, Form(form): Form<ProviderForm>) -> Response {
    if !visit.privileged {
        return visit.refuse_locked_form(PLACE);
    }
    let settings = match form.entered(None) {
        Ok(settings) => settings,
        Err(problem) => return again(None, form, problem),
    };
    let created = visit
        .state
        .qe_w_ref
        .handle_federation_create(
            visit.auth.clone(),
            settings,
            form.client_secret.trim(),
            visit.kopid.eventid,
        )
        .await;
    match created {
        Ok(uuid) => go_to(format!("{}?done=added", path_of(&uuid))),
        Err(err) => match Problem::of(&err, &form) {
            Some(problem) => again(None, form, problem),
            None => visit.refuse(PLACE, create_refusal(&err)),
        },
    }
}

pub(crate) async fn save(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<ProviderForm>,
) -> Response {
    // The server refuses it too, but can't say that only the confirmation is missing.
    if !visit.privileged {
        return visit.refuse_locked_form(PLACE);
    }
    let detail = match load(&visit, uuid).await {
        Ok(detail) => detail,
        Err(err) => return visit.refuse(PLACE, Refusal::from_error(&err)),
    };
    if !detail.change_now {
        return visit.refuse(PLACE, Refusal::from_error(&OperationError::AccessDenied));
    }
    if detail.seen != form.seen {
        return visit.refuse(PLACE, changed(&uuid));
    }
    let settings = match form.entered(Some(&detail.shown.settings)) {
        Ok(settings) => settings,
        Err(problem) => return again(Some(uuid), form, problem),
    };
    if settings == detail.shown.settings {
        return visit.refuse(
            PLACE,
            Refusal::new(StatusCode::BAD_REQUEST, "There is nothing to save.")
                .next("The identity provider already is like this."),
        );
    }
    let saved = visit
        .state
        .qe_w_ref
        .handle_federation_change(
            visit.auth.clone(),
            uuid,
            &form.seen,
            FederationChange::Settings(Box::new(settings)),
            visit.kopid.eventid,
        )
        .await;
    match saved {
        Ok(FederationChanged::Done) => go_to(format!("{}?done=saved", path_of(&uuid))),
        // Only deleting one asks who is linked.
        Ok(FederationChanged::Conflict | FederationChanged::Linked(_)) => {
            visit.refuse(PLACE, changed(&uuid))
        }
        Err(err) => match Problem::of(&err, &form) {
            Some(problem) => again(Some(uuid), form, problem),
            None => visit.refuse(PLACE, refusal(&err)),
        },
    }
}

#[cfg(test)]
#[path = "provider_form_tests.rs"]
mod tests;
