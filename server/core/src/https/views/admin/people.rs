#![allow(clippy::result_large_err)]
//! Kubidm: the list of people, the page of one person, and adding and deleting them.

use super::shared::{
    count, go_to, link_of, path_of, Done, ListQuery, ListView, Neighbours, Refusal, Results,
    ResultsView, Visit, RESULTS,
};
use crate::https::views::{
    band::Band,
    navbar::{NavbarCtx, Page},
    Urls,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Form, Path, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use axum_htmx::HxTarget;
use kubidm_proto::{
    attribute::Attribute,
    internal::{OperationError, SchemaError},
    scim_v1::{client::ScimEntryPostGeneric, JsonValue},
};
use kubidmd_lib::{
    constants::EntryClass,
    prelude::Uuid,
    server::directory::{DirectoryKind, DirectoryRecord, DirectoryRef},
};
use serde::Deserialize;
use std::collections::BTreeMap;

const KIND: DirectoryKind = DirectoryKind::People;

fn list_sentence(band: Band, people: usize) -> Band {
    match people {
        0 => band.text("You can see ").strong("no people"),
        1 => band.text("You can see ").strong("1 person"),
        people => band
            .strong(format!("{people} people"))
            .text(" have an account"),
    }
}

pub(crate) async fn list(
    visit: Visit,
    HxTarget(target): HxTarget,
    Query(query): Query<ListQuery>,
) -> Result<Response, Response> {
    let results = Results::load(&visit, KIND, &query.q, query.page()).await?;
    if target.as_deref() == Some(RESULTS) {
        return Ok(ResultsView { results }.into_response());
    }
    let navbar_ctx = visit.navbar(Page::People).await;
    let navbar_ctx = match results.count_all(&visit).await? {
        Some(people) => navbar_ctx.say(|band| list_sentence(band, people)),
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

#[derive(Template, WebTemplate)]
#[template(path = "admin/person.html")]
struct PersonView {
    navbar_ctx: NavbarCtx,
    name: String,
    person: DirectoryRecord,
    neighbours: Option<Neighbours>,
    privileged: bool,
    done: Option<Done>,
}

impl PersonView {
    fn new(
        navbar_ctx: NavbarCtx,
        person: DirectoryRecord,
        neighbours: Option<Neighbours>,
        privileged: bool,
        done: Option<Done>,
    ) -> Self {
        let name = shown_name(&person);
        let navbar_ctx = navbar_ctx.say(|band| match &person.groups {
            Some(groups) => band.person(&name).text(" belongs to ").strong(count(
                groups.len(),
                "group",
                "groups",
            )),
            None => band.person(&name),
        });
        PersonView {
            navbar_ctx,
            name,
            person,
            neighbours,
            privileged,
            done,
        }
    }

    /// Some groups have no link, because the reader can't open them.
    fn has_closed_groups(&self) -> bool {
        self.person
            .groups
            .iter()
            .flatten()
            .any(|group| group.entry.is_none())
    }

    /// What goes with the account, for the question before deleting it.
    fn loses(&self) -> String {
        match self.person.groups.as_ref().map(Vec::len) {
            None | Some(0) => "every app".to_string(),
            Some(groups) => format!("{} and every app", count(groups, "group", "groups")),
        }
    }
}

fn shown_name(person: &DirectoryRecord) -> String {
    person
        .row
        .displayname
        .clone()
        .unwrap_or_else(|| person.row.name.clone())
}

fn description_of(group: &DirectoryRef) -> Option<&str> {
    let (_, row) = group.entry.as_ref()?;
    row.description.as_deref()
}

#[derive(Deserialize)]
pub(crate) struct RecordQuery {
    done: Option<Done>,
}

pub(crate) async fn view(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Query(query): Query<RecordQuery>,
) -> Result<Response, Response> {
    let detail = match visit
        .state
        .qe_r_ref
        .handle_directory_detail(visit.auth.clone(), visit.kopid.eventid, KIND, uuid, 1, 1)
        .await
    {
        Err(OperationError::NoMatchingEntries) => return Ok(visit.missing(KIND).await),
        detail => detail.map_err(|err| visit.error(err))?,
    };
    let navbar_ctx = visit.navbar(Page::Person(shown_name(&detail.record))).await;
    Ok(PersonView::new(
        navbar_ctx,
        detail.record,
        detail.position.map(|at| Neighbours::new(KIND, at)),
        visit.privileged,
        query.done,
    )
    .into_response())
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/person_new.html")]
struct NewPersonView {
    navbar_ctx: NavbarCtx,
    may_create: bool,
    privileged: bool,
    form: NewPersonForm,
    problem: Option<Problem>,
}

/// The form alone, after an error in it.
#[derive(Template, WebTemplate)]
#[template(path = "admin/person_new_form.html")]
struct NewPersonFormView {
    form: NewPersonForm,
    problem: Option<Problem>,
}

#[derive(Deserialize, Default)]
pub(crate) struct NewPersonForm {
    name: String,
    display_name: String,
}

/// What is wrong with a field.
#[derive(Debug, PartialEq, Eq)]
enum Problem {
    Name(String),
    DisplayName(String),
}

impl Problem {
    fn name(problem: &Option<Self>) -> Option<&str> {
        match problem {
            Some(Problem::Name(words)) => Some(words),
            Some(Problem::DisplayName(_)) | None => None,
        }
    }

    fn display_name(problem: &Option<Self>) -> Option<&str> {
        match problem {
            Some(Problem::DisplayName(words)) => Some(words),
            Some(Problem::Name(_)) | None => None,
        }
    }

    fn of(err: &OperationError, form: &NewPersonForm) -> Option<Self> {
        match err {
            OperationError::AttributeUniqueness(attributes)
                if attributes.contains(&Attribute::Name) =>
            {
                Some(Problem::Name(format!(
                    "Someone already uses {}.",
                    form.name.trim()
                )))
            }
            OperationError::SchemaViolation(SchemaError::InvalidAttributeSyntax(attribute))
                if attribute == Attribute::Name.as_str() =>
            {
                Some(Problem::Name(
                    "This can't be a username. Use other characters.".to_string(),
                ))
            }
            OperationError::SchemaViolation(SchemaError::InvalidAttributeSyntax(attribute))
                if attribute == Attribute::DisplayName.as_str() =>
            {
                Some(Problem::DisplayName(
                    "Enter a name without special characters.".to_string(),
                ))
            }
            _ => None,
        }
    }
}

pub(crate) async fn new(visit: Visit) -> Result<Response, Response> {
    let navbar_ctx = visit
        .navbar(Page::Person("Add a person".to_string()))
        .await
        .say(|band| {
            band.text("Add a ")
                .strong("new person")
                .note("They set up their own credentials with a link you send.")
        });
    Ok(NewPersonView {
        navbar_ctx,
        may_create: visit.may_create(KIND).await?,
        privileged: visit.privileged,
        form: NewPersonForm::default(),
        problem: None,
    }
    .into_response())
}

pub(crate) async fn create(
    visit: Visit,
    Form(form): Form<NewPersonForm>,
) -> Result<Response, Response> {
    let missing = if form.name.trim().is_empty() {
        Some(Problem::Name("Enter a username.".to_string()))
    } else if form.display_name.trim().is_empty() {
        Some(Problem::DisplayName("Enter a display name.".to_string()))
    } else {
        None
    };
    if missing.is_some() {
        return Ok(NewPersonFormView {
            form,
            problem: missing,
        }
        .into_response());
    }

    let entry = ScimEntryPostGeneric {
        attrs: BTreeMap::from([
            (
                Attribute::Name,
                JsonValue::String(form.name.trim().to_string()),
            ),
            (
                Attribute::DisplayName,
                JsonValue::String(form.display_name.trim().to_string()),
            ),
        ]),
    };
    let created = visit
        .state
        .qe_w_ref
        .scim_entry_create(
            visit.auth.clone(),
            visit.kopid.eventid,
            &[EntryClass::Person, EntryClass::Account],
            entry,
        )
        .await;
    match created {
        Ok(entry) => Ok(go_to(format!(
            "{}?done=added",
            path_of(KIND, &entry.header.id)
        ))),
        Err(err) => Ok(match Problem::of(&err, &form) {
            Some(problem) => NewPersonFormView {
                form,
                problem: Some(problem),
            }
            .into_response(),
            None => visit.refuse("form-refusal", Refusal::from_error(&err)),
        }),
    }
}

pub(crate) async fn delete(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    let deleted = visit
        .state
        .qe_w_ref
        .scim_entry_id_delete(
            visit.auth.clone(),
            visit.kopid.eventid,
            uuid.to_string(),
            EntryClass::Person,
        )
        .await;
    Ok(match deleted {
        Ok(()) => go_to(format!("{}?done=deleted", Urls::Admin)),
        Err(OperationError::AccessDenied | OperationError::SystemProtectedObject) => visit.refuse(
            "delete-refusal",
            Refusal::new(
                StatusCode::FORBIDDEN,
                "Your account doesn't have the right to delete this person.",
            ),
        ),
        Err(err) => visit.refuse("delete-refusal", Refusal::from_error(&err)),
    })
}
