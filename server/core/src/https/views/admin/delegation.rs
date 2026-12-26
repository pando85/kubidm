#![allow(clippy::result_large_err)]
//! Kubidm: the list of delegations, and the page of one: who has which rights over whom, until
//! when, and ending it.

use super::rule::{Part, Words};
use super::shared::{count, go_to, link_of, Done, Refusal, Visit};
use crate::https::views::{
    band::Band,
    failure::Explained,
    navbar::{NavbarCtx, Page},
    Urls,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Path, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension,
};
use kubidm_proto::internal::OperationError;
use kubidmd_lib::{
    prelude::Uuid,
    server::{delegation::DelegationTemplate, directory::delegations::DirectoryDelegation},
};
use serde::Deserialize;

pub(super) const LIST: &str = "/ui/admin/delegations";

pub(super) fn path_of(uuid: &Uuid) -> String {
    format!("/ui/admin/delegation/{uuid}/view")
}

/// What a delegation gives, in words. The rights are those of [`DelegationTemplate::grant`]. If they
/// change there, a test fails, so that these words change too.
pub(super) struct Rights {
    /// Follows "can": "reset credentials".
    pub(super) short: &'static str,
    pub(super) can: &'static [&'static str],
    pub(super) not: &'static str,
    /// What someone may not expect.
    pub(super) warning: Option<&'static str>,
}

impl Rights {
    /// "Reset credentials"
    pub(super) fn title(&self) -> String {
        let mut letters = self.short.chars();
        letters
            .next()
            .map(|first| first.to_uppercase().chain(letters).collect())
            .unwrap_or_default()
    }
}

pub(super) fn rights_of(template: DelegationTemplate) -> Rights {
    match template {
        DelegationTemplate::Helpdesk => Rights {
            short: "reset credentials",
            can: &[
                "Make links with which these people set a new password or new passkeys",
                "Set from when to when an account works, which can also lock or unlock it",
                "Let someone try again after too many failed sign-ins",
                "See names, groups, how someone signs in, and their sessions in apps",
            ],
            not: "They can't change names or email addresses, or delete anyone.",
            warning: Some("Whoever can reset the credentials of someone can sign in as them, and then has everything that this person has access to."),
        },
        DelegationTemplate::UserAdmin => Rights {
            short: "manage people",
            can: &[
                "Change display names and legal names",
                "Set from when to when an account works, which can also lock or unlock it",
                "Delete these people",
                "See names, email addresses, groups and sessions in apps",
            ],
            not: "They can't add people, reset credentials, or change usernames or email addresses.",
            warning: None,
        },
        DelegationTemplate::GroupAdmin => Rights {
            short: "see groups",
            can: &["See the names, descriptions, email addresses, managers and members of the groups that are in the group below"],
            not: "They can't change anything, and this is not about the people in that group or the group itself.",
            warning: None,
        },
    }
}

/// Whether a delegation is about people. Otherwise it is about groups.
fn is_about_people(template: Option<DelegationTemplate>) -> bool {
    template != Some(DelegationTemplate::GroupAdmin)
}

/// A delegation, for a table or a page.
pub(super) struct Delegation {
    pub(super) inner: DirectoryDelegation,
    rights: Option<Rights>,
}

impl From<DirectoryDelegation> for Delegation {
    fn from(inner: DirectoryDelegation) -> Self {
        Delegation {
            rights: inner.template.map(rights_of),
            inner,
        }
    }
}

impl Delegation {
    pub(super) fn path(&self) -> String {
        path_of(&self.inner.uuid)
    }

    /// Who has the rights, in one name.
    pub(super) fn who(&self) -> String {
        match self.inner.receivers.as_slice() {
            [] => "Nobody".to_string(),
            [group] => group.name.clone(),
            [group, others @ ..] => {
                format!(
                    "{} and {}",
                    group.name,
                    count(others.len(), "other group", "other groups")
                )
            }
        }
    }

    pub(super) fn short(&self) -> &'static str {
        self.rights
            .as_ref()
            .map_or("do nothing", |rights| rights.short)
    }

    fn is_about_people(&self) -> bool {
        is_about_people(self.inner.template)
    }

    /// A link with which someone sets new credentials ends with the right to make it, see
    /// `credupdate_issuer`.
    fn ends_links(&self) -> bool {
        self.inner.template == Some(DelegationTemplate::Helpdesk)
    }

    /// Why nobody has rights through it.
    fn idle(&self) -> Option<&'static str> {
        if self.inner.scope.is_none() {
            Some("It gives no rights, because the group that it was about is gone.")
        } else if self.inner.receivers.is_empty() {
            Some("It gives no rights, because the group that had them is gone.")
        } else if self.rights.is_none() {
            Some("It gives no rights, because this server doesn't know what it is for.")
        } else if !self.inner.enabled {
            Some("It gives no rights, because it is switched off.")
        } else {
            None
        }
    }

    /// For the list, if someone should look at it.
    pub(super) fn attention(&self) -> Option<&'static str> {
        if self.idle().is_some() {
            Some("Gives no rights")
        } else if !self.inner.drift.is_empty() {
            Some("Needs a look")
        } else {
            None
        }
    }

    fn narrowed(&self) -> Option<Words> {
        self.inner.narrowed.as_ref().and_then(Words::of_scope)
    }

    /// It is not about everyone in the group, because of a filter.
    pub(super) fn is_narrowed(&self) -> bool {
        self.inner.narrowed.is_some()
    }

    fn sentence(&self, band: Band) -> Band {
        let band = match self.inner.receivers.as_slice() {
            [] => band.strong("Nobody"),
            _ => band.group(self.who()),
        };
        if self.idle().is_some() {
            return band.text(" has ").strong("no rights").text(" from this");
        }
        let band = band.text(" can ").strong(self.short());
        match &self.inner.scope {
            Some(scope) if self.is_narrowed() => {
                band.text(" in part of ").group(scope.name.clone())
            }
            Some(scope) => band.text(" in ").group(scope.name.clone()),
            None => band,
        }
    }
}

fn list_sentence(band: Band, delegations: usize) -> Band {
    match delegations {
        0 => band.text("There are ").strong("no delegations"),
        delegations => band
            .strong(count(delegations, "delegation", "delegations"))
            .text(if delegations == 1 {
                " gives a group rights over another one"
            } else {
                " give groups rights over others"
            }),
    }
}

#[derive(Deserialize)]
pub(crate) struct DoneQuery {
    done: Option<Done>,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/delegations.html")]
struct DelegationsView {
    navbar_ctx: NavbarCtx,
    delegations: Vec<Delegation>,
    done: Option<Done>,
}

pub(crate) async fn list(
    visit: Visit,
    Query(query): Query<DoneQuery>,
) -> Result<Response, Response> {
    let delegations: Vec<_> = visit
        .state
        .qe_r_ref
        .handle_directory_delegations(visit.auth.clone(), visit.kopid.eventid)
        .await
        .map_err(|err| visit.error(err))?
        .into_iter()
        .map(Delegation::from)
        .collect();
    let navbar_ctx = visit
        .navbar(Page::Delegations)
        .await
        .say(|band| list_sentence(band, delegations.len()));
    Ok(DelegationsView {
        navbar_ctx,
        delegations,
        done: query.done,
    }
    .into_response())
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/delegation.html")]
struct DelegationView {
    navbar_ctx: NavbarCtx,
    delegation: Delegation,
    privileged: bool,
    done: Option<Done>,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/delegation_missing.html")]
struct MissingView {
    navbar_ctx: NavbarCtx,
}

pub(crate) async fn view(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Query(query): Query<DoneQuery>,
) -> Result<Response, Response> {
    let loaded = visit
        .state
        .qe_r_ref
        .handle_directory_delegation(visit.auth.clone(), visit.kopid.eventid, uuid)
        .await;
    let delegation = match loaded {
        // Whoever sees one sees them all, so it was ended or never there.
        Err(OperationError::NoMatchingEntries) if !visit.is_htmx => {
            let navbar_ctx = visit
                .navbar(Page::Delegations)
                .await
                .say(|band| band.text("This delegation is ").strong("not there"));
            let view = MissingView { navbar_ctx };
            return Ok((StatusCode::NOT_FOUND, Extension(Explained), view).into_response());
        }
        loaded => Delegation::from(loaded.map_err(|err| visit.error(err))?),
    };
    let navbar_ctx = visit
        .navbar(Page::Delegation(format!(
            "Delegation to {}",
            delegation.who()
        )))
        .await
        .say(|band| delegation.sentence(band));
    Ok(DelegationView {
        navbar_ctx,
        delegation,
        privileged: visit.privileged,
        done: query.done,
    }
    .into_response())
}

pub(crate) async fn end(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    const PLACE: &str = "end-refusal";
    // The server refuses it too, but can't say that only the confirmation is missing.
    if !visit.privileged {
        return Ok(visit.refuse_locked(PLACE));
    }
    let ended = visit
        .state
        .qe_w_ref
        .handle_delegation_revoke(visit.auth.clone(), uuid.to_string(), visit.kopid.eventid)
        .await;
    Ok(match ended {
        Ok(()) => go_to(format!("{LIST}?done=deleted")),
        Err(err) => visit.refuse(PLACE, refusal(&err)),
    })
}

/// Why a delegation was not added or ended.
pub(super) fn refusal(err: &OperationError) -> Refusal {
    match err {
        OperationError::AccessDenied => Refusal::new(
            StatusCode::FORBIDDEN,
            "Your account doesn't have the right to add or end delegations.",
        )
        .unlock_or_ask(),
        err => Refusal::from_error(err),
    }
}

#[cfg(test)]
#[path = "delegation_tests.rs"]
mod tests;
