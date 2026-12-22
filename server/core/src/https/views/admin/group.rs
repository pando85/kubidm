#![allow(clippy::result_large_err)]
//! Kubidm: the list of groups, the page of one group with its members, and changing them.

use super::shared::{
    count, go_to, is_unknown_name, link_of, path_of, Done, ListQuery, ListView, Neighbours, Pager,
    Refusal, Results, ResultsView, Visit, PAGE_SIZE, RESULTS,
};
use crate::{
    actors::directory::DirectoryDetail,
    https::views::{
        band::Band,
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
};
use axum_htmx::HxTarget;
use kubidm_proto::{
    attribute::Attribute,
    internal::{OperationError, SchemaError},
    scim_v1::{
        client::{ScimEntryPostGeneric, ScimEntryPutKubidm},
        server::ScimValueKubidm,
        JsonValue,
    },
};
use kubidmd_lib::{
    constants::EntryClass,
    filter::{f_eq, Filter},
    prelude::Uuid,
    server::directory::{DirectoryKind, DirectoryRecord, DirectoryRef},
};
use serde::Deserialize;
use std::collections::BTreeMap;

const KIND: DirectoryKind = DirectoryKind::Groups;

fn list_sentence(band: Band, groups: usize) -> Band {
    match groups {
        0 => band.text("You can see ").strong("no groups"),
        1 => band.text("You can see ").strong("1 group"),
        groups => band
            .strong(format!("{groups} groups"))
            .text(" decide who can do what"),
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
    let navbar_ctx = visit.navbar(Page::Groups).await;
    let navbar_ctx = match results.count_all(&visit).await? {
        Some(groups) => navbar_ctx.say(|band| list_sentence(band, groups)),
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

/// The table of members, and what can be done with it.
struct Members {
    rows: Vec<DirectoryRef>,
    pager: Option<Pager>,
    page: usize,
}

/// A group, and what the reader can do to it now.
struct GroupPage {
    group: DirectoryRecord,
    /// `None` if the reader can't see them.
    members: Option<Members>,
    privileged: bool,
}

impl GroupPage {
    async fn load(visit: &Visit, uuid: Uuid, page: usize) -> Result<Loaded, OperationError> {
        let DirectoryDetail {
            record,
            position,
            members,
        } = visit
            .state
            .qe_r_ref
            .handle_directory_detail(
                visit.auth.clone(),
                visit.kopid.eventid,
                KIND,
                uuid,
                page,
                PAGE_SIZE,
            )
            .await?;
        Ok(Loaded {
            page: GroupPage {
                members: members.map(|list| Members {
                    pager: Pager::of(&list, &path_of(KIND, &uuid), ""),
                    page: list.page,
                    rows: list.rows,
                }),
                group: record,
                privileged: visit.privileged,
            },
            neighbours: position.map(|at| Neighbours::new(KIND, at)),
        })
    }

    fn sentence(&self, band: Band) -> Band {
        let band = band.group(&self.group.row.name);
        match &self.group.members {
            Some(members) => band
                .text(" has ")
                .strong(count(members.len(), "member", "members")),
            None => band,
        }
    }

    fn can_edit(&self) -> bool {
        let rights = &self.group.rights;
        rights.name || rights.description
    }

    /// The members can be changed, by someone with the rights for it.
    fn can_add(&self) -> bool {
        self.privileged && self.group.rights.add_members && !self.group.dynamic
    }

    fn can_remove(&self) -> bool {
        self.privileged && self.group.rights.remove_members && !self.group.dynamic
    }

    fn can_delete(&self) -> bool {
        self.privileged && self.group.rights.delete && self.fixed_group().is_none()
    }

    fn has_aside(&self) -> bool {
        self.can_delete() || self.fixed_group().is_some()
    }

    fn members_page(&self) -> usize {
        self.members.as_ref().map_or(1, |members| members.page)
    }

    /// Something could be changed, but not before confirming that it is them.
    fn is_locked(&self) -> bool {
        let rights = &self.group.rights;
        !self.privileged
            && (self.can_edit() || rights.add_members || rights.remove_members || rights.delete)
    }

    /// Why the members can't be changed here, whoever is asking.
    fn fixed_members(&self) -> Option<&'static str> {
        let group = &self.group;
        if group.dynamic {
            Some("A rule decides who is in this group, so nobody can be added or removed here.")
        } else if group.synced && !group.rights.add_members {
            Some("This group comes from an external sync. Change its members where it comes from.")
        } else if !group.rights.add_members && !group.rights.remove_members {
            Some("Your account can read this group, but not change its members.")
        } else if group.high_privilege {
            Some("This is a high privilege group. Someone else may have to approve new members first.")
        } else {
            None
        }
    }

    /// Why it can't be deleted, if that is not for a lack of rights.
    fn fixed_group(&self) -> Option<&'static str> {
        let group = &self.group;
        if group.synced {
            Some("It comes from an external sync, and goes away when it is deleted there.")
        } else if group.builtin {
            Some("It is part of every installation and can't be deleted.")
        } else {
            None
        }
    }
}

struct Loaded {
    page: GroupPage,
    neighbours: Option<Neighbours>,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/group.html")]
struct GroupView {
    navbar_ctx: NavbarCtx,
    page: GroupPage,
    neighbours: Option<Neighbours>,
    /// The details are fields.
    editing: bool,
    done: Option<Done>,
}

/// The members after a change, with the new sentence for the band.
#[derive(Template, WebTemplate)]
#[template(path = "admin/group_members_changed.html")]
struct MembersChangedView {
    band: Band,
    page: GroupPage,
    /// What was done, as a name and the words after it.
    changed: (String, &'static str),
}

#[derive(Deserialize)]
pub(crate) struct GroupQuery {
    #[serde(default)]
    page: Option<String>,
    done: Option<Done>,
}

async fn show(
    visit: Visit,
    uuid: Uuid,
    query: GroupQuery,
    editing: bool,
) -> Result<Response, Response> {
    let page = query.page.and_then(|page| page.parse().ok()).unwrap_or(1);
    let Loaded { page, neighbours } = match GroupPage::load(&visit, uuid, page).await {
        Err(OperationError::NoMatchingEntries) => return Ok(visit.missing(KIND).await),
        loaded => loaded.map_err(|err| visit.error(err))?,
    };
    let navbar_ctx = visit
        .navbar(Page::Group(page.group.row.name.clone()))
        .await
        .say(|band| page.sentence(band));
    Ok(GroupView {
        navbar_ctx,
        editing: editing && page.privileged && page.can_edit(),
        page,
        neighbours,
        done: query.done,
    }
    .into_response())
}

pub(crate) async fn view(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Query(query): Query<GroupQuery>,
) -> Result<Response, Response> {
    show(visit, uuid, query, false).await
}

pub(crate) async fn edit(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Query(query): Query<GroupQuery>,
) -> Result<Response, Response> {
    show(visit, uuid, query, true).await
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/group_new.html")]
struct NewGroupView {
    navbar_ctx: NavbarCtx,
    may_create: bool,
    privileged: bool,
    name: String,
    problem: Option<String>,
}

/// The form alone, after an error in it.
#[derive(Template, WebTemplate)]
#[template(path = "admin/group_new_form.html")]
struct NewGroupFormView {
    name: String,
    problem: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct NewGroupForm {
    name: String,
}

/// What is wrong with the name of a group, if that is the error.
fn name_problem(err: &OperationError, name: &str) -> Option<String> {
    match err {
        OperationError::AttributeUniqueness(attributes)
            if attributes.contains(&Attribute::Name) =>
        {
            Some(format!("Another entry already uses {}.", name.trim()))
        }
        OperationError::SchemaViolation(SchemaError::InvalidAttributeSyntax(attribute))
            if attribute == Attribute::Name.as_str() =>
        {
            Some("This can't be the name of a group. Use other characters.".to_string())
        }
        _ => None,
    }
}

pub(crate) async fn new(visit: Visit) -> Result<Response, Response> {
    let navbar_ctx = visit
        .navbar(Page::Group("Add a group".to_string()))
        .await
        .say(|band| {
            band.text("Add a ")
                .strong("new group")
                .note("You add its members and a description after that.")
        });
    Ok(NewGroupView {
        navbar_ctx,
        may_create: visit.may_create(KIND).await?,
        privileged: visit.privileged,
        name: String::new(),
        problem: None,
    }
    .into_response())
}

pub(crate) async fn create(
    visit: Visit,
    Form(NewGroupForm { name }): Form<NewGroupForm>,
) -> Result<Response, Response> {
    if name.trim().is_empty() {
        return Ok(NewGroupFormView {
            name,
            problem: Some("Enter a name.".to_string()),
        }
        .into_response());
    }
    let entry = ScimEntryPostGeneric {
        attrs: BTreeMap::from([(Attribute::Name, JsonValue::String(name.trim().to_string()))]),
    };
    let created = visit
        .state
        .qe_w_ref
        .scim_entry_create(
            visit.auth.clone(),
            visit.kopid.eventid,
            &[EntryClass::Group],
            entry,
        )
        .await;
    Ok(match created {
        Ok(entry) => go_to(format!("{}?done=added", path_of(KIND, &entry.header.id))),
        Err(err) => match name_problem(&err, &name) {
            Some(problem) => NewGroupFormView {
                name,
                problem: Some(problem),
            }
            .into_response(),
            None => visit.refuse("form-refusal", Refusal::from_error(&err)),
        },
    })
}

/// A field that is missing was not offered to the reader and stays as it is.
#[derive(Deserialize)]
pub(crate) struct EditGroupForm {
    name: Option<String>,
    description: Option<String>,
}

pub(crate) async fn save(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<EditGroupForm>,
) -> Result<Response, Response> {
    const PLACE: &str = "details-refusal";
    let group = match GroupPage::load(&visit, uuid, 1).await {
        Ok(loaded) => loaded.page.group,
        Err(err) => return Ok(visit.refuse(PLACE, Refusal::from_error(&err))),
    };

    // Only what changed: the reader may not have the right to write the rest.
    let mut attrs = BTreeMap::new();
    let name = form.name.map(|name| name.trim().to_string());
    if let Some(name) = name.clone().filter(|name| *name != group.row.name) {
        if name.is_empty() {
            let refusal = Refusal::new(StatusCode::BAD_REQUEST, "Enter a name.");
            return Ok(visit.refuse(PLACE, refusal));
        }
        attrs.insert(Attribute::Name, Some(ScimValueKubidm::String(name)));
    }
    if let Some(description) = form.description.map(|text| text.trim().to_string()) {
        if description != group.row.description.unwrap_or_default() {
            attrs.insert(
                Attribute::Description,
                (!description.is_empty()).then_some(ScimValueKubidm::String(description)),
            );
        }
    }

    if !attrs.is_empty() {
        let entry = ScimEntryPutKubidm { id: uuid, attrs }
            .try_into()
            .map_err(|_| visit.error(OperationError::Backend))?;
        let saved = visit
            .state
            .qe_w_ref
            .handle_scim_entry_put(visit.auth.clone(), visit.kopid.eventid, entry)
            .await;
        if let Err(err) = saved {
            let refusal = match name_problem(&err, name.as_deref().unwrap_or_default()) {
                Some(problem) => Refusal::new(StatusCode::BAD_REQUEST, problem),
                None => Refusal::from_error(&err),
            };
            return Ok(visit.refuse(PLACE, refusal));
        }
    }
    Ok(go_to(format!("{}?done=saved", path_of(KIND, &uuid))))
}

pub(crate) async fn delete(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    let deleted = visit
        .state
        .qe_w_ref
        .scim_entry_id_delete(
            visit.auth.clone(),
            visit.kopid.eventid,
            uuid.to_string(),
            EntryClass::Group,
        )
        .await;
    Ok(match deleted {
        Ok(()) => go_to("/ui/admin/groups?done=deleted".to_string()),
        Err(OperationError::AccessDenied | OperationError::SystemProtectedObject) => visit.refuse(
            "delete-refusal",
            Refusal::new(
                StatusCode::FORBIDDEN,
                "Your account doesn't have the right to delete this group.",
            ),
        ),
        Err(err) => visit.refuse("delete-refusal", Refusal::from_error(&err)),
    })
}

#[derive(Deserialize)]
pub(crate) struct MemberForm {
    /// A name or a uuid.
    member: String,
    /// The page of the table that the reader looks at.
    page: Option<usize>,
}

/// Why this member can't be added or removed.
fn member_refusal(err: &OperationError, group: &DirectoryRecord) -> Refusal {
    match err {
        // The approval gate. There is no way around it, here or elsewhere.
        OperationError::AP0002ApprovalRequired => Refusal::new(
            StatusCode::FORBIDDEN,
            "Someone else has to approve this first.",
        )
        .next(format!(
            "{} is a high privilege group, so nobody can be added to it directly. File a request with the command line tool, and carry it out once it is approved. Someone who needs the group only for a while can ask for it with the last command.",
            group.row.name
        ))
        .command(format!(
            "kubidm system approval request create --policy <policy> --operation group_membership_high_privilege --target {} --details '{{\"member\": \"<uuid of the new member>\"}}'",
            group.row.uuid
        ))
        .command("kubidm system approval request execute <uuid of the request>")
        .command(format!(
            "kubidm jit request {} --duration 1h --justification \"<why>\"",
            group.row.uuid
        )),
        OperationError::AccessDenied | OperationError::SystemProtectedObject => Refusal::new(
            StatusCode::FORBIDDEN,
            "Your account doesn't have the right to change the members of this group.",
        ),
        err if is_unknown_name(err) => Refusal::new(
            StatusCode::NOT_FOUND,
            "No person or group has this name.",
        )
        .next("Enter a username, the name of a group, or a UUID."),
        err => Refusal::from_error(err),
    }
}

pub(crate) async fn add_member(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<MemberForm>,
) -> Result<Response, Response> {
    const PLACE: &str = "add-member-refusal";
    let member = form.member.trim().to_string();
    if member.is_empty() {
        let refusal = Refusal::new(StatusCode::BAD_REQUEST, "Enter a name.");
        return Ok(visit.refuse(PLACE, refusal));
    }
    let before = match GroupPage::load(&visit, uuid, 1).await {
        Ok(loaded) => loaded.page.group,
        Err(err) => return Ok(visit.refuse(PLACE, Refusal::from_error(&err))),
    };

    let added = visit
        .state
        .qe_w_ref
        .handle_appendattribute(
            visit.auth.clone(),
            uuid.to_string(),
            Attribute::Member.to_string(),
            vec![member.clone()],
            filter_all!(f_eq(Attribute::Class, EntryClass::Group.into())),
            visit.kopid.eventid,
        )
        .await;
    if let Err(err) = added {
        return Ok(visit.refuse(PLACE, member_refusal(&err, &before)));
    }

    let page = match GroupPage::load(&visit, uuid, form.page.unwrap_or(1)).await {
        Ok(loaded) => loaded.page,
        Err(err) => return Err(visit.error(err)),
    };
    if page.group.members == before.members {
        let refusal = Refusal::new(
            StatusCode::CONFLICT,
            format!("{member} is already a member."),
        );
        return Ok(visit.refuse(PLACE, refusal));
    }
    Ok(MembersChangedView {
        band: page.sentence(Band::new(&visit.domain_info)),
        page,
        changed: (member, " was added."),
    }
    .into_response())
}

pub(crate) async fn remove_member(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<MemberForm>,
) -> Result<Response, Response> {
    const PLACE: &str = "remove-refusal";
    let before = match GroupPage::load(&visit, uuid, form.page.unwrap_or(1)).await {
        Ok(loaded) => loaded.page,
        Err(err) => return Ok(visit.refuse(PLACE, Refusal::from_error(&err))),
    };
    let removed = visit
        .state
        .qe_w_ref
        .handle_removeattributevalues(
            visit.auth.clone(),
            uuid.to_string(),
            Attribute::Member.to_string(),
            vec![form.member.clone()],
            filter_all!(f_eq(Attribute::Class, EntryClass::Group.into())),
            visit.kopid.eventid,
        )
        .await;
    if let Err(err) = removed {
        return Ok(visit.refuse(PLACE, member_refusal(&err, &before.group)));
    }

    // The name that the person saw in the row.
    let member = before
        .members
        .iter()
        .flat_map(|members| &members.rows)
        .find(|row| row.uuid.to_string() == form.member)
        .map_or(form.member, |row| shown_name(row).to_string());
    let page = match GroupPage::load(&visit, uuid, form.page.unwrap_or(1)).await {
        Ok(loaded) => loaded.page,
        Err(err) => return Err(visit.error(err)),
    };
    Ok(MembersChangedView {
        band: page.sentence(Band::new(&visit.domain_info)),
        page,
        changed: (member, " was removed."),
    }
    .into_response())
}

/// The display name if the reader can see it, else the name.
fn shown_name(member: &DirectoryRef) -> &str {
    member
        .entry
        .as_ref()
        .and_then(|(_, row)| row.displayname.as_deref())
        .unwrap_or(&member.name)
}

fn is_group(member: &DirectoryRef) -> bool {
    matches!(member.entry, Some((DirectoryKind::Groups, _)))
}
