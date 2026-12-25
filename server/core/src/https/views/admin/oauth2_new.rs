#![allow(clippy::result_large_err)]
//! Kubidm: adding an OAuth2 client. One request makes the client with its addresses and the group
//! that can use it, so there is never half a client.

use super::shared::{go_to, path_of, Refusal, Visit};
use crate::https::views::{
    navbar::{NavbarCtx, Page},
    Urls,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::Form,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kubidm_proto::{
    attribute::Attribute,
    internal::{OperationError, SchemaError},
    scim_v1::{client::ScimEntryPostGeneric, JsonValue},
};
use kubidmd_lib::{
    constants::EntryClass,
    prelude::{Url, Uuid},
    server::directory::DirectoryKind,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use url::Host;

const KIND: DirectoryKind = DirectoryKind::Clients;

/// What most apps with OpenID Connect ask for. The first one is needed for it.
const USUAL_SCOPES: &str = "openid profile email";

#[derive(Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum NewClientType {
    #[default]
    Confidential,
    Public,
}

#[derive(Deserialize, Debug)]
pub(crate) struct NewClientForm {
    display_name: String,
    /// The client ID.
    name: String,
    #[serde(rename = "type")]
    client_type: NewClientType,
    landing: String,
    /// One on each line.
    #[serde(default)]
    redirects: String,
    /// The name of a group, or empty to decide later.
    #[serde(default)]
    group: String,
    /// Separated by spaces, for this group.
    #[serde(default)]
    scopes: String,
}

impl Default for NewClientForm {
    fn default() -> Self {
        NewClientForm {
            display_name: String::new(),
            name: String::new(),
            client_type: NewClientType::default(),
            landing: String::new(),
            redirects: String::new(),
            group: String::new(),
            scopes: USUAL_SCOPES.to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    DisplayName,
    Name,
    Landing,
    Redirects,
    Group,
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
    fn of(err: &OperationError, form: &NewClientForm) -> Option<Self> {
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
                    "This can't be a client ID. Use other characters.",
                ),
                (
                    Attribute::DisplayName,
                    Field::DisplayName,
                    "Enter a name without special characters.",
                ),
                (
                    Attribute::OAuth2RsScopeMap,
                    Field::Scopes,
                    "Use letters, numbers and underscores, with single colons, dots or dashes between them. Separate the scopes with spaces.",
                ),
            ]
            .into_iter()
            .find(|(attr, ..)| attribute == attr.as_str())
            .map(|(_, field, words)| Problem::new(field, words)),
            _ => None,
        }
    }
}

/// A field of the form that takes one line of text.
struct TextField<'a> {
    id: &'static str,
    label: &'static str,
    help: &'static str,
    value: &'a str,
    required: bool,
    /// Not words, so nothing should correct or capitalize it.
    literal: bool,
    error: Option<&'a str>,
    focus: bool,
}

/// The form, with what was wrong with it.
#[derive(Default)]
struct Draft {
    form: NewClientForm,
    problem: Option<Problem>,
}

impl Draft {
    fn error(&self, field: Field) -> Option<&str> {
        self.problem
            .as_ref()
            .filter(|problem| problem.field == field)
            .map(|problem| problem.words.as_str())
    }

    fn is_public(&self) -> bool {
        self.form.client_type == NewClientType::Public
    }

    fn redirects_error(&self) -> Option<&str> {
        self.error(Field::Redirects)
    }

    fn text(&self, field: Field) -> Option<TextField<'_>> {
        let form = &self.form;
        let (id, label, help, value) = match field {
            Field::DisplayName => (
                "display_name",
                "Name",
                "What people see on their apps page and when they sign in.",
                &form.display_name,
            ),
            Field::Name => (
                "name",
                "Client ID",
                "How the app names itself to this server. Small letters, numbers, dots, dashes and underscores. Capitals become small letters.",
                &form.name,
            ),
            Field::Landing => (
                "landing",
                "Website",
                "Where the apps page leads to, such as https://wiki.example.com",
                &form.landing,
            ),
            Field::Group => (
                "group",
                "Group that can use it (optional)",
                "Its members can sign in to the app. For everyone, enter idm_all_persons. Without a group, nobody can sign in yet.",
                &form.group,
            ),
            Field::Scopes => (
                "scopes",
                "Scopes for this group",
                "What the app can ask for, separated by spaces. It is refused if it asks for more.",
                &form.scopes,
            ),
            // It takes more than one line.
            Field::Redirects => return None,
        };
        let error = self.error(field);
        Some(TextField {
            id,
            label,
            help,
            value,
            required: matches!(field, Field::DisplayName | Field::Name | Field::Landing),
            literal: field != Field::DisplayName,
            error,
            focus: error.is_some() || (self.problem.is_none() && field == Field::DisplayName),
        })
    }

    fn first_fields(&self) -> impl Iterator<Item = TextField<'_>> {
        [Field::DisplayName, Field::Name]
            .into_iter()
            .filter_map(|field| self.text(field))
    }

    fn landing_field(&self) -> impl Iterator<Item = TextField<'_>> {
        self.text(Field::Landing).into_iter()
    }

    fn group_fields(&self) -> impl Iterator<Item = TextField<'_>> {
        [Field::Group, Field::Scopes]
            .into_iter()
            .filter_map(|field| self.text(field))
    }
}

/// A form without mistakes that can be seen without the server.
#[derive(Debug, PartialEq, Eq)]
struct NewClient {
    display_name: String,
    name: String,
    client_type: NewClientType,
    landing: Url,
    redirects: Vec<Url>,
    group: Option<String>,
    scopes: Vec<String>,
}

/// A redirect address as the server compares it at sign-in, with the scheme of the web or of an app.
fn redirect(line: &str) -> Option<Url> {
    let (scheme, rest) = line.split_once(':')?;
    // `localhost:3000/callback` reads as an address with the scheme `localhost`, and never matches.
    // `com.example.app:/callback` is one of an app.
    let is_host = scheme.eq_ignore_ascii_case("localhost")
        || rest.starts_with(|first: char| first.is_ascii_digit());
    // Not places that an app takes people back to.
    let never = ["about", "blob", "data", "file", "javascript", "vbscript"];
    Url::parse(line)
        .ok()
        .filter(|url| !is_host && !never.contains(&url.scheme()))
}

fn is_web(address: &Url) -> bool {
    matches!(address.scheme(), "https" | "http") && address.has_host()
}

/// The server takes `http` for this device also next to addresses with `https`.
fn is_this_device(address: &Url) -> bool {
    match address.host() {
        Some(Host::Domain(domain)) => domain == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

impl TryFrom<&NewClientForm> for NewClient {
    type Error = Problem;

    fn try_from(form: &NewClientForm) -> Result<Self, Problem> {
        let filled = |field, value: &str, missing: &str| match value.trim() {
            "" => Err(Problem::new(field, missing)),
            value => Ok(value.to_string()),
        };
        let display_name = filled(Field::DisplayName, &form.display_name, "Enter a name.")?;
        let name = filled(Field::Name, &form.name, "Enter a client ID.")?;
        let landing = filled(
            Field::Landing,
            &form.landing,
            "Enter the address of the app.",
        )?;
        // People open this one from the apps page.
        let landing = Url::parse(&landing).ok().filter(is_web).ok_or_else(|| {
            Problem::new(
                Field::Landing,
                "Enter a full address that starts with https://",
            )
        })?;

        let redirects = form
            .redirects
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| {
                redirect(line).ok_or_else(|| {
                    Problem::new(
                        Field::Redirects,
                        format!("{line} is not a full address. Start it with https://, and enter one on each line."),
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        // One address with https is enough for the server to refuse this at every sign-in.
        let is_secure = std::iter::once(&landing)
            .chain(&redirects)
            .any(|url| url.scheme() == "https");
        if let Some(open) = redirects
            .iter()
            .find(|url| is_secure && url.scheme() == "http" && !is_this_device(url))
        {
            return Err(Problem::new(
                Field::Redirects,
                format!("{open} has to start with https:// too, because another address does."),
            ));
        }

        let group = Some(form.group.trim())
            .filter(|group| !group.is_empty())
            .map(str::to_string);
        let scopes: Vec<_> = form.scopes.split_whitespace().map(str::to_string).collect();
        if group.is_some() && scopes.is_empty() {
            return Err(Problem::new(
                Field::Scopes,
                format!("Enter at least one scope. Most apps need {USUAL_SCOPES}."),
            ));
        }
        // The usual ones are there from the start. Others would be lost without a word.
        if group.is_none() && !scopes.is_empty() && form.scopes.trim() != USUAL_SCOPES {
            return Err(Problem::new(
                Field::Group,
                "Enter the group that gets the scopes below.",
            ));
        }
        Ok(NewClient {
            display_name,
            name,
            client_type: form.client_type,
            landing,
            redirects,
            group,
            scopes,
        })
    }
}

impl NewClient {
    fn classes(&self) -> [EntryClass; 3] {
        [
            EntryClass::Account,
            EntryClass::OAuth2ResourceServer,
            match self.client_type {
                NewClientType::Confidential => EntryClass::OAuth2ResourceServerBasic,
                NewClientType::Public => EntryClass::OAuth2ResourceServerPublic,
            },
        ]
    }

    /// `group` is the one with the name in the form.
    fn entry(self, group: Option<Uuid>) -> ScimEntryPostGeneric {
        let mut attrs = BTreeMap::from([
            (Attribute::Name, JsonValue::String(self.name)),
            (Attribute::DisplayName, JsonValue::String(self.display_name)),
            (
                Attribute::OAuth2RsOriginLanding,
                JsonValue::String(self.landing.into()),
            ),
            // As the command line tool does.
            (Attribute::OAuth2StrictRedirectUri, JsonValue::Bool(true)),
        ]);
        if !self.redirects.is_empty() {
            let redirects = self.redirects.into_iter().map(String::from).collect();
            attrs.insert(Attribute::OAuth2RsOrigin, redirects);
        }
        if let Some(group) = group {
            attrs.insert(
                Attribute::OAuth2RsScopeMap,
                serde_json::json!([{ "groupUuid": group, "scopes": self.scopes }]),
            );
        }
        ScimEntryPostGeneric { attrs }
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/oauth2_new.html")]
struct NewClientView {
    navbar_ctx: NavbarCtx,
    may_create: bool,
    privileged: bool,
    draft: Draft,
}

/// The form alone, after an error in it.
#[derive(Template, WebTemplate)]
#[template(path = "admin/oauth2_new_form.html")]
struct NewClientFormView {
    draft: Draft,
}

/// Why no client was made, if no field is the reason.
fn refusal(err: &OperationError) -> Refusal {
    match err {
        OperationError::AccessDenied => Refusal::new(
            StatusCode::FORBIDDEN,
            "Your account doesn't have the right to add a client with this type, group and scopes.",
        )
        .unlock_or_ask(),
        // The server reads the client that it made, and undoes everything if it can't.
        OperationError::NoMatchingEntries => Refusal::new(
            StatusCode::FORBIDDEN,
            "The client was not added, because your account doesn't have the right to see it.",
        )
        .next("Ask an administrator for the right to read OAuth2 clients."),
        err => Refusal::from_error(err),
    }
}

fn again(form: NewClientForm, problem: Problem) -> Response {
    let problem = Some(problem);
    NewClientFormView {
        draft: Draft { form, problem },
    }
    .into_response()
}

pub(crate) async fn new(visit: Visit) -> Result<Response, Response> {
    let navbar_ctx = visit
        .navbar(Page::Client("Add an OAuth2 client".to_string()))
        .await
        .say(|band| {
            band.text("Add a ")
                .strong("new OAuth2 client")
                .note("After that, you set up the app with its client ID.")
        });
    Ok(NewClientView {
        navbar_ctx,
        may_create: visit.may_create(KIND).await?,
        privileged: visit.privileged,
        draft: Draft::default(),
    }
    .into_response())
}

pub(crate) async fn create(
    visit: Visit,
    Form(form): Form<NewClientForm>,
) -> Result<Response, Response> {
    const PLACE: &str = "form-refusal";
    if !visit.privileged {
        return Ok(visit.refuse_locked_form(PLACE));
    }
    let client = match NewClient::try_from(&form) {
        Ok(client) => client,
        Err(problem) => return Ok(again(form, problem)),
    };
    let group = match &client.group {
        None => None,
        Some(name) => {
            let found = visit
                .state
                .qe_r_ref
                .handle_directory_client_group(visit.auth.clone(), visit.kopid.eventid, name)
                .await;
            match found {
                Ok(group) => Some(group),
                Err(OperationError::NoMatchingEntries) => {
                    let problem = Problem::new(Field::Group, "No group has this name.");
                    return Ok(again(form, problem));
                }
                Err(err) => return Ok(visit.refuse(PLACE, refusal(&err))),
            }
        }
    };
    let created = visit
        .state
        .qe_w_ref
        .scim_entry_create(
            visit.auth.clone(),
            visit.kopid.eventid,
            &client.classes(),
            client.entry(group),
        )
        .await;
    Ok(match created {
        Ok(entry) => go_to(format!("{}?done=added", path_of(KIND, &entry.header.id))),
        Err(err) => match Problem::of(&err, &form) {
            Some(problem) => again(form, problem),
            None => visit.refuse(PLACE, refusal(&err)),
        },
    })
}

#[cfg(test)]
#[path = "oauth2_new_tests.rs"]
mod tests;
