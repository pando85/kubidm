#![allow(clippy::result_large_err)]
//! Kubidm: the list of groups, the page of one group with its members, and changing them.

use super::{
    delegation::Delegation,
    membership::{self, end_label, EndDate, NewMember},
    rule::{Fault, Part, Words},
    shared::{
        count, go_to, link_of, path_of, Done, ListQuery, ListView, Neighbours, Pager, Refusal,
        Results, ResultsView, Visit, PAGE_SIZE, RESULTS,
    },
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
    server::directory::{
        rules::DirectoryRule, DirectoryKind, DirectoryRecord, DirectoryRef, DirectoryTerm,
    },
};
use serde::Deserialize;
use std::collections::BTreeMap;
use time::OffsetDateTime;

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
    swapped: HxTarget,
    Query(query): Query<ListQuery>,
) -> Result<Response, Response> {
    let results = Results::load(&visit, KIND, &query.q, query.page()).await?;
    if swapped.0.as_deref() == Some(RESULTS) {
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
    /// Of a dynamic group.
    rule: Option<DirectoryRule>,
    privileged: bool,
    now: OffsetDateTime,
}

impl GroupPage {
    async fn load(visit: &Visit, uuid: Uuid, page: usize) -> Result<Loaded, OperationError> {
        let DirectoryDetail {
            record,
            position,
            members,
            rule,
            now,
            ..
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
                rule,
                privileged: visit.privileged,
                now,
            },
            neighbours: position.map(|at| Neighbours::new(KIND, at)),
        })
    }

    fn sentence(&self, band: Band) -> Band {
        let band = band.group(&self.group.row.name);
        let band = match self.group.row.members {
            Some(members) => band
                .text(" has ")
                .strong(count(members, "member", "members")),
            None => band,
        };
        match membership::ends(&self.group.terms).len() {
            0 => band,
            1 => band.note("1 membership has an end date."),
            ends => band.note(format!("{ends} memberships have an end date.")),
        }
    }

    fn can_edit(&self) -> bool {
        let rights = &self.group.rights;
        rights.name || rights.description
    }

    /// What the rule asks for. `None` if the reader can't see it.
    fn rule_words(&self) -> Option<Words> {
        self.rule.as_ref().and_then(Words::of)
    }

    /// The rule decides who is in it, and the reader can't see that rule. Then the page must not
    /// say what the rule does, nor whether it has a fault.
    fn has_unseen_rule(&self) -> bool {
        self.group.dynamic && self.rule.as_ref().is_none_or(|rule| rule.filter.is_none())
    }

    /// Why the rule decides nothing, and how to correct it.
    fn rule_fault(&self) -> Option<Fault> {
        let is_empty = self.group.row.members == Some(0);
        self.rule
            .as_ref()
            .and_then(|rule| Fault::of(rule, is_empty))
    }

    fn can_change_rule(&self) -> bool {
        self.privileged && self.group.rights.rule
    }

    /// The members can be changed, by someone with the rights for it.
    fn can_add(&self) -> bool {
        self.privileged && self.group.rights.add_members && !self.group.dynamic
    }

    fn can_remove(&self) -> bool {
        self.privileged && self.group.rights.remove_members && !self.group.dynamic
    }

    /// A membership from an approved request is ended there.
    fn can_remove_this(&self, member: &DirectoryRef) -> bool {
        self.can_remove()
            && !matches!(
                self.group.terms.get(&member.uuid),
                Some(DirectoryTerm::Approved(_))
            )
    }

    /// The days on which a new membership can end, if this group takes one with an end.
    fn end_date(&self) -> Option<EndDate> {
        EndDate::of(&self.group, self.now)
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
            && (self.can_edit()
                || rights.add_members
                || rights.remove_members
                || rights.delete
                || rights.rule)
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
    /// Those to its members and over them. `None` if the reader may not see delegations.
    delegations: Option<Vec<Delegation>>,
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
    /// What was done.
    changed: String,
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
    let delegations = visit
        .state
        .qe_r_ref
        .handle_directory_delegations_of_group(visit.auth.clone(), visit.kopid.eventid, uuid)
        .await
        .map_err(|err| visit.error(err))?
        .map(|delegations| delegations.into_iter().map(Delegation::from).collect());
    let navbar_ctx = visit
        .navbar(Page::Group(page.group.row.name.clone()))
        .await
        .say(|band| page.sentence(band));
    Ok(GroupView {
        navbar_ctx,
        editing: editing && page.privileged && page.can_edit(),
        page,
        neighbours,
        delegations,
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
    /// Also one whose members a rule decides.
    may_create_rule: bool,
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
pub(super) fn name_problem(err: &OperationError, name: &str) -> Option<String> {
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
        may_create_rule: visit.may_create_rule().await?,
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
            EntryClass::Group,
        )
        .await;
    Ok(match deleted {
        Ok(()) => go_to("/ui/admin/groups?done=deleted".to_string()),
        Err(OperationError::AccessDenied | OperationError::SystemProtectedObject) => visit.refuse(
            PLACE,
            Refusal::new(
                StatusCode::FORBIDDEN,
                "Your account doesn't have the right to delete this group.",
            )
            .unlock_or_ask(),
        ),
        // The access profile of a delegation would refer to nothing.
        Err(OperationError::InvalidAcpState(_)) => visit.refuse(
            PLACE,
            Refusal::new(
                StatusCode::CONFLICT,
                "An access profile or a delegation still needs this group.",
            )
            .next("Someone who can manage delegations sees them on this page, and can end them. After that, the group can be deleted."),
        ),
        Err(err) => visit.refuse(PLACE, Refusal::from_error(&err)),
    })
}

#[derive(Deserialize)]
pub(crate) struct MemberForm {
    /// A name or a uuid.
    member: String,
    /// The page of the table that the reader looks at.
    page: Option<usize>,
    /// The last day of a new membership. Empty if it has no end.
    #[serde(default)]
    until: String,
}

pub(crate) async fn add_member(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<MemberForm>,
) -> Result<Response, Response> {
    const PLACE: &str = "add-member-refusal";
    let name = form.member.trim();
    if name.is_empty() {
        let refusal = Refusal::new(StatusCode::BAD_REQUEST, "Enter a name.");
        return Ok(visit.refuse(PLACE, refusal));
    }
    let before = match GroupPage::load(&visit, uuid, 1).await {
        Ok(loaded) => loaded.page,
        Err(err) => return Ok(visit.refuse(PLACE, Refusal::from_error(&err))),
    };
    let member = match visit.uuid_of(name).await {
        Ok(member) => member,
        Err(err) => return Ok(visit.refuse(PLACE, membership::refusal(&err, &before.group))),
    };
    let added = NewMember {
        uuid: member,
        name,
        until: &form.until,
    }
    .add_to(&visit, &before.group, before.now)
    .await;
    let until = match added {
        Ok(until) => until,
        Err(refusal) => return Ok(visit.refuse(PLACE, refusal)),
    };

    let page = match GroupPage::load(&visit, uuid, form.page.unwrap_or(1)).await {
        Ok(loaded) => loaded.page,
        Err(err) => return Err(visit.error(err)),
    };
    Ok(MembersChangedView {
        band: page.sentence(Band::new(&visit.domain_info)),
        page,
        changed: format!("{name} was added{}.", membership::until_words(until)),
    }
    .into_response())
}

/// Takes away the membership without an end and the one with an end: a member can have both.
async fn remove(
    visit: &Visit,
    group: &DirectoryRecord,
    member: &str,
) -> Result<(), OperationError> {
    let term = Uuid::parse_str(member)
        .ok()
        .and_then(|uuid| group.terms.get(&uuid));
    let revoked = visit
        .state
        .qe_w_ref
        .handle_group_time_bounded_member_revoke(
            visit.auth.clone(),
            group.row.uuid.to_string(),
            member.to_string(),
            visit.kopid.eventid,
        )
        .await;
    match revoked {
        Ok(())
            if matches!(
                term,
                Some(DirectoryTerm::Until(_) | DirectoryTerm::Later(..))
            ) =>
        {
            return Ok(())
        }
        // It had no end.
        Ok(()) | Err(OperationError::NoMatchingEntries) => {}
        Err(err) => return Err(err),
    }
    visit
        .state
        .qe_w_ref
        .handle_removeattributevalues(
            visit.auth.clone(),
            group.row.uuid.to_string(),
            Attribute::Member.to_string(),
            vec![member.to_string()],
            filter_all!(f_eq(Attribute::Class, EntryClass::Group.into())),
            visit.kopid.eventid,
        )
        .await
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
    let approved = Uuid::parse_str(&form.member)
        .ok()
        .and_then(|member| before.group.terms.get(&member))
        .is_some_and(|term| matches!(term, DirectoryTerm::Approved(_)));
    if approved {
        let refusal = Refusal::new(
            StatusCode::BAD_REQUEST,
            "This membership comes from an approved request.",
        )
        .next(
            "It ends on its own. To end it earlier, revoke the request with the command line tool.",
        )
        .command("kubidm jit revoke <uuid of the request>");
        return Ok(visit.refuse(PLACE, refusal));
    }
    if let Err(err) = remove(&visit, &before.group, &form.member).await {
        return Ok(visit.refuse(PLACE, membership::refusal(&err, &before.group)));
    }

    // The name that the person saw in the row.
    let member = before
        .members
        .iter()
        .flat_map(|members| &members.rows)
        .find(|row| row.uuid.to_string() == form.member)
        .map_or(form.member.as_str(), shown_name);
    let page = match GroupPage::load(&visit, uuid, form.page.unwrap_or(1)).await {
        Ok(loaded) => loaded.page,
        Err(err) => return Err(visit.error(err)),
    };
    Ok(MembersChangedView {
        band: page.sentence(Band::new(&visit.domain_info)),
        page,
        changed: format!("{member} was removed."),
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

#[cfg(test)]
#[path = "group_tests.rs"]
mod tests;
