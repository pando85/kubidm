#![allow(clippy::result_large_err)]
//! Kubidm: the list of people, the page of one person, and adding and deleting them.

use super::{
    membership::{self, end_label, NewMember},
    shared::{
        count, go_to, link_of, path_of, Done, ListQuery, ListView, Neighbours, Refusal, Results,
        ResultsView, Visit, RESULTS,
    },
};
use crate::https::views::{
    band::Band,
    navbar::{NavbarCtx, Page},
    requests::at,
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
    server::directory::{
        federations::{
            DirectoryLink, DirectoryLinkTarget, DirectoryPersonLink, LinkChange, LinkChanged,
            NewLink,
        },
        DirectoryKind, DirectoryRecord, DirectoryRef,
    },
};
use serde::Deserialize;
use std::{collections::BTreeMap, time::Duration};
use time::OffsetDateTime;

const KIND: DirectoryKind = DirectoryKind::People;

/// How long a reset link works. The page says so before the link is made.
const RESET_LINK_TTL: Duration = Duration::from_secs(3600);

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
    swapped: HxTarget,
    Query(query): Query<ListQuery>,
) -> Result<Response, Response> {
    let results = Results::load(&visit, KIND, &query.q, query.page()).await?;
    if swapped.0.as_deref() == Some(RESULTS) {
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

/// A person, and what the reader can do for them now.
struct PersonPage {
    name: String,
    person: DirectoryRecord,
    privileged: bool,
    /// There is a group that the reader may add someone to.
    may_add_to_groups: bool,
    /// The outside identity provider that they are linked to. `None` if the reader can't see links.
    sign_in: Option<DirectoryPersonLink>,
    now: OffsetDateTime,
}

impl PersonPage {
    async fn load(visit: &Visit, uuid: Uuid) -> Result<Loaded, OperationError> {
        let detail = visit
            .state
            .qe_r_ref
            .handle_directory_detail(visit.auth.clone(), visit.kopid.eventid, KIND, uuid, 1, 1)
            .await?;
        Ok(Loaded {
            page: PersonPage {
                name: shown_name(&detail.record),
                person: detail.record,
                privileged: visit.privileged,
                may_add_to_groups: detail.may_add_to_groups,
                sign_in: detail.sign_in,
                now: detail.now,
            },
            neighbours: detail.position.map(|at| Neighbours::new(KIND, at)),
        })
    }

    fn sentence(&self, band: Band) -> Band {
        let band = band.person(&self.name);
        let band = match &self.person.groups {
            Some(groups) => {
                band.text(" belongs to ")
                    .strong(count(groups.len(), "group", "groups"))
            }
            None => band,
        };
        match membership::ends_note(&self.person.terms) {
            Some(note) => band.note(note),
            None => band,
        }
    }

    /// Without the groups on the page there is no place that shows the change.
    fn may_join(&self) -> bool {
        self.may_add_to_groups && self.person.groups.is_some()
    }

    fn can_join(&self) -> bool {
        self.privileged && self.may_join()
    }

    fn can_reset(&self) -> bool {
        self.privileged && self.person.rights.reset_credentials
    }

    fn may_delete(&self) -> bool {
        self.person.rights.delete && !self.person.synced && !self.person.builtin
    }

    fn can_delete(&self) -> bool {
        self.privileged && self.may_delete()
    }

    fn has_aside(&self) -> bool {
        self.can_reset() || self.can_delete() || self.person.synced
    }

    /// Something could be done, but not before confirming that it is them.
    fn is_locked(&self) -> bool {
        !self.privileged
            && (self.may_delete()
                || self.may_join()
                || self.may_link()
                || self.may_unlink()
                || self.person.rights.reset_credentials)
    }

    fn link(&self) -> Option<&DirectoryLink> {
        self.sign_in.as_ref()?.link.as_ref()
    }

    /// The server refuses to link a high privilege account, also if an access rule allows it.
    fn may_link(&self) -> bool {
        !self.person.high_privilege && self.sign_in.as_ref().is_some_and(|it| it.may_link)
    }

    fn may_unlink(&self) -> bool {
        self.sign_in.as_ref().is_some_and(|it| it.may_unlink)
    }

    /// The providers to choose from, if the reader can link the person to one now.
    fn targets(&self) -> &[DirectoryLinkTarget] {
        match &self.sign_in {
            Some(it) if self.privileged && self.may_link() && it.link_now => &it.targets,
            _ => &[],
        }
    }

    fn can_link(&self) -> bool {
        !self.targets().is_empty()
    }

    /// They could link the person, but there is nothing to link to.
    fn has_no_provider(&self) -> bool {
        self.privileged
            && self.may_link()
            && self
                .sign_in
                .as_ref()
                .is_some_and(|it| it.link_now && it.targets.is_empty())
    }

    fn can_unlink(&self) -> bool {
        self.privileged && self.sign_in.as_ref().is_some_and(|it| it.unlink_now)
    }

    /// The first day on which a membership can end, for a date field.
    fn today(&self) -> String {
        membership::field_value(self.now.date())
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

struct Loaded {
    page: PersonPage,
    neighbours: Option<Neighbours>,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/person.html")]
struct PersonView {
    navbar_ctx: NavbarCtx,
    page: PersonPage,
    neighbours: Option<Neighbours>,
    done: Option<Done>,
}

/// The groups after a change, with the new sentence for the band.
#[derive(Template, WebTemplate)]
#[template(path = "admin/person_groups_changed.html")]
struct GroupsChangedView {
    band: Band,
    page: PersonPage,
    /// What was done.
    changed: String,
}

/// A link with which someone else can take over the account. It is only in this answer: nothing
/// stores or logs it, so there is no `Debug`.
#[derive(Template, WebTemplate)]
#[template(path = "admin/reset_link.html")]
struct ResetLinkView {
    name: String,
    link: String,
    until: String,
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
    pub(super) done: Option<Done>,
}

pub(crate) async fn view(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Query(query): Query<RecordQuery>,
) -> Result<Response, Response> {
    let Loaded { page, neighbours } = match PersonPage::load(&visit, uuid).await {
        Err(OperationError::NoMatchingEntries) => return Ok(visit.missing(KIND).await),
        loaded => loaded.map_err(|err| visit.error(err))?,
    };
    let navbar_ctx = visit
        .navbar(Page::Person(page.name.clone()))
        .await
        .say(|band| page.sentence(band));
    Ok(PersonView {
        navbar_ctx,
        page,
        neighbours,
        done: query.done,
    }
    .into_response())
}

#[derive(Deserialize)]
pub(crate) struct JoinForm {
    /// A name or a uuid.
    group: String,
    /// The last day of the membership. Empty if it has no end.
    #[serde(default)]
    until: String,
}

/// A group that the reader can't see gets the same answer as one that is not there.
fn group_refusal(err: &OperationError) -> Refusal {
    match err {
        OperationError::NoMatchingEntries => {
            Refusal::new(StatusCode::NOT_FOUND, "No group has this name.")
                .next("Enter the name of a group that you can see.")
        }
        err => Refusal::from_error(err),
    }
}

pub(crate) async fn add_group(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<JoinForm>,
) -> Result<Response, Response> {
    const PLACE: &str = "add-group-refusal";
    let wanted = form.group.trim();
    if wanted.is_empty() {
        let refusal = Refusal::new(StatusCode::BAD_REQUEST, "Enter the name of a group.");
        return Ok(visit.refuse(PLACE, refusal));
    }
    let person = match PersonPage::load(&visit, uuid).await {
        Ok(loaded) => loaded.page,
        Err(err) => return Ok(visit.refuse(PLACE, Refusal::from_error(&err))),
    };
    let found = match visit.uuid_of(wanted).await {
        Ok(group) => {
            visit
                .state
                .qe_r_ref
                .handle_directory_detail(
                    visit.auth.clone(),
                    visit.kopid.eventid,
                    DirectoryKind::Groups,
                    group,
                    1,
                    1,
                )
                .await
        }
        Err(err) => Err(err),
    };
    let group = match found {
        Ok(detail) => detail.record,
        Err(err) => return Ok(visit.refuse(PLACE, group_refusal(&err))),
    };
    let added = NewMember {
        uuid,
        name: &person.name,
        until: &form.until,
    }
    .add_to(&visit, &group, person.now)
    .await;
    let until = match added {
        Ok(until) => until,
        Err(refusal) => return Ok(visit.refuse(PLACE, refusal)),
    };

    let page = match PersonPage::load(&visit, uuid).await {
        Ok(loaded) => loaded.page,
        Err(err) => return Err(visit.error(err)),
    };
    Ok(GroupsChangedView {
        band: page.sentence(Band::new(&visit.domain_info)),
        changed: format!(
            "{} was added to {}{}.",
            page.name,
            group.row.name,
            membership::until_words(until)
        ),
        page,
    }
    .into_response())
}

pub(crate) async fn reset_link(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    const PLACE: &str = "reset-refusal";
    let name = match PersonPage::load(&visit, uuid).await {
        Ok(loaded) => loaded.page.name,
        Err(err) => return Ok(visit.refuse(PLACE, Refusal::from_error(&err))),
    };
    let made = visit
        .state
        .qe_w_ref
        .handle_idmcredentialupdateintent(
            visit.auth.clone(),
            uuid.to_string(),
            Some(RESET_LINK_TTL),
            visit.kopid.eventid,
        )
        .await;
    Ok(match made {
        Ok(intent) => {
            let mut link = visit.state.origin.clone();
            link.set_path(Urls::CredReset.as_ref());
            link.set_query(Some(&format!("token={}", intent.token)));
            ResetLinkView {
                name,
                link: link.to_string(),
                until: at(intent.expiry_time),
            }
            .into_response()
        }
        Err(OperationError::AccessDenied | OperationError::NotAuthorised) => visit.refuse(
            PLACE,
            Refusal::new(
                StatusCode::FORBIDDEN,
                "Your account doesn't have the right to create a reset link for this person.",
            )
            .next(
                "If you confirmed that it was you a while ago, open this page again and unlock it.",
            ),
        ),
        Err(err) => visit.refuse(PLACE, Refusal::from_error(&err)),
    })
}

fn link_refusal(err: &OperationError) -> Refusal {
    match err {
        // The server only gives this reason in words, see `plugins::federation_link`.
        OperationError::InvalidAttribute(message) if message.contains("is high privilege") => {
            Refusal::new(StatusCode::FORBIDDEN, HIGH_PRIVILEGE_NO_LINK)
        }
        OperationError::SchemaViolation(SchemaError::InvalidAttributeSyntax(_)) => Refusal::new(
            StatusCode::BAD_REQUEST,
            "Enter a username and an ID without special characters.",
        ),
        err => Refusal::from_error(err),
    }
}

const HIGH_PRIVILEGE_NO_LINK: &str =
    "This account has high privilege, so it can't be linked. It only signs in with credentials of this server.";

async fn change_link(visit: Visit, uuid: Uuid, change: LinkChange, place: &str) -> Response {
    // The server refuses it too, but can't say that only the confirmation is missing.
    if !visit.privileged {
        return visit.refuse_locked(place);
    }
    let page = format!("{}?done=saved", path_of(KIND, &uuid));
    let changed = visit
        .state
        .qe_w_ref
        .handle_person_link_change(visit.auth.clone(), uuid, change, visit.kopid.eventid)
        .await;
    let refusal = match changed {
        Ok(LinkChanged::Done) => return go_to(page),
        Ok(LinkChanged::Conflict) => Refusal::new(
            StatusCode::CONFLICT,
            "Someone changed this link in the meantime. Nothing was saved.",
        )
        .next("Look at it as it is now, and decide again.")
        .reopen(path_of(KIND, &uuid)),
        Ok(LinkChanged::UnknownProvider) => Refusal::new(
            StatusCode::NOT_FOUND,
            "This identity provider is not there any more.",
        )
        .next("Open this page again and choose another one."),
        Ok(LinkChanged::SubjectTaken) => Refusal::new(
            StatusCode::CONFLICT,
            "Somebody else is already linked to this ID.",
        )
        .next("Check the ID. If two people are linked to the same account, the sign-in button refuses both."),
        Err(err) => link_refusal(&err),
    };
    visit.refuse(place, refusal)
}

#[derive(Deserialize, Debug, Default)]
#[serde(default)]
pub(crate) struct LinkForm {
    provider: String,
    login_name: String,
    subject: String,
}

impl LinkForm {
    fn entered(&self) -> Result<NewLink, &'static str> {
        let provider =
            Uuid::try_parse(self.provider.trim()).map_err(|_| "Choose an identity provider.")?;
        let login_name = self.login_name.trim().to_string();
        if login_name.is_empty() {
            return Err("Enter the username at the provider.");
        }
        let subject = self.subject.trim().to_string();
        if subject.is_empty() {
            return Err("Enter the ID at the provider.");
        }
        Ok(NewLink {
            provider,
            login_name,
            subject,
        })
    }
}

/// Link the person to an outside identity provider. This never replaces a link.
pub(crate) async fn link(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<LinkForm>,
) -> Response {
    const PLACE: &str = "link-refusal";
    match form.entered() {
        Ok(new) => change_link(visit, uuid, LinkChange::Link(new), PLACE).await,
        Err(words) => visit.refuse(PLACE, Refusal::new(StatusCode::BAD_REQUEST, words)),
    }
}

#[derive(Deserialize)]
pub(crate) struct UnlinkForm {
    /// The [`DirectoryLink::id`] that the page showed.
    link: Uuid,
}

pub(crate) async fn unlink(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<UnlinkForm>,
) -> Response {
    change_link(visit, uuid, LinkChange::Unlink(form.link), "unlink-refusal").await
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
            EntryClass::Person,
        )
        .await;
    Ok(match deleted {
        Ok(()) => go_to(format!("{}?done=deleted", Urls::Admin)),
        Err(OperationError::AccessDenied | OperationError::SystemProtectedObject) => visit.refuse(
            PLACE,
            Refusal::new(
                StatusCode::FORBIDDEN,
                "Your account doesn't have the right to delete this person.",
            )
            .unlock_or_ask(),
        ),
        Err(err) => visit.refuse(PLACE, Refusal::from_error(&err)),
    })
}

#[cfg(test)]
#[path = "people_tests.rs"]
mod tests;
