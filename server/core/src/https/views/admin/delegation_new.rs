#![allow(clippy::result_large_err)]
//! Kubidm: adding a delegation. The form reads like the sentence that it makes: who, can do what, to
//! whom.

use super::delegation::{path_of, refusal, rights_of, Rights, LIST};
use super::shared::{go_to, Refusal, TextField, Visit};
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
    internal::OperationError,
    v1::{DelegationGrant, DelegationGrantRequest},
};
use kubidmd_lib::{prelude::Uuid, server::delegation::DelegationTemplate};
use serde::Deserialize;

#[derive(Deserialize, Debug, Default)]
pub(crate) struct NewDelegationForm {
    #[serde(default)]
    receiver: String,
    /// The name of a [`DelegationTemplate`]. None is chosen at first, because they differ a lot.
    #[serde(default)]
    template: String,
    #[serde(default)]
    scope: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Receiver,
    Template,
    Scope,
}

#[derive(Debug, PartialEq, Eq)]
struct Problem {
    field: Field,
    words: &'static str,
}

impl Problem {
    /// What the server found, if one field is the reason.
    fn of(err: &OperationError) -> Option<Self> {
        let (field, words) = match err {
            OperationError::DG0001DelegationUnknownTemplate => {
                (Field::Template, "Choose what they can do.")
            }
            OperationError::DG0005DelegationReceiverIsScope => (
                Field::Scope,
                "The group that gets the rights is this group, or is in it. Nobody can get rights over themselves this way: choose another group.",
            ),
            OperationError::DG0007DelegationScopeIsReceiver => (
                Field::Scope,
                "This group has rights through a delegation itself, or is in a group that has. Nobody gets rights over its members: choose another group.",
            ),
            _ => return None,
        };
        Some(Problem { field, words })
    }
}

/// The form, with what was wrong with it.
#[derive(Default)]
struct Draft {
    form: NewDelegationForm,
    problem: Option<Problem>,
    /// Something is wrong that no single field is the reason for, with the id of the request.
    refusal: Option<(Refusal, Uuid)>,
}

impl Draft {
    fn error(&self, field: Field) -> Option<&'static str> {
        self.problem
            .as_ref()
            .filter(|problem| problem.field == field)
            .map(|problem| problem.words)
    }

    /// A group. The template takes a list of fields.
    fn receiver(&self) -> [TextField<'_>; 1] {
        let error = self.error(Field::Receiver);
        [TextField {
            id: "receiver",
            label: "Who gets the rights",
            help: "The name of a group. Everyone in it gets the rights, also through other groups.",
            value: &self.form.receiver,
            required: true,
            literal: true,
            error,
            focus: error.is_some() || (self.problem.is_none() && self.refusal.is_none()),
        }]
    }

    fn scope(&self) -> [TextField<'_>; 1] {
        let error = self.error(Field::Scope);
        [TextField {
            id: "scope",
            label: "Over whom",
            help: "The name of another group. The rights are about the people in it, or with “See groups” about the groups in it, also through other groups. Whoever can add members to it decides about whom.",
            value: &self.form.scope,
            required: true,
            literal: true,
            error,
            focus: error.is_some(),
        }]
    }

    fn template_error(&self) -> Option<&'static str> {
        self.error(Field::Template)
    }

    fn templates(&self) -> impl Iterator<Item = (DelegationTemplate, Rights, bool)> + '_ {
        DelegationTemplate::ALL.into_iter().map(|template| {
            let is_chosen = self.form.template == template.name();
            (template, rights_of(template), is_chosen)
        })
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/delegation_new.html")]
struct NewDelegationView {
    navbar_ctx: NavbarCtx,
    privileged: bool,
    draft: Draft,
}

/// The form alone, after an error in it.
#[derive(Template, WebTemplate)]
#[template(path = "admin/delegation_new_form.html")]
struct NewDelegationFormView {
    draft: Draft,
}

/// Why these two groups can't have a delegation. The server doesn't say which of them is the reason.
fn refusal_of_groups(err: &OperationError) -> Option<Refusal> {
    let bad = |what: &str, next: &str| Refusal::new(StatusCode::BAD_REQUEST, what).next(next);
    Some(match err {
        OperationError::DG0002DelegationHighPrivilegeGroup => bad(
            "One of the two groups has high privilege.",
            "It is in idm_high_privilege, directly or through another group. Rights over such people can't be given away, and they need no delegation. Choose another group.",
        ),
        OperationError::DG0003DelegationBuiltinGroup => bad(
            "One of the two groups is part of every installation.",
            "Groups such as idm_all_persons have too many members for this. Choose a group of your own.",
        ),
        OperationError::DG0004DelegationNotAGroup => {
            bad("One of the two names is not a group.", "Enter the names of groups.")
        }
        OperationError::DG0006DelegationAlreadyExists => Refusal::new(
            StatusCode::CONFLICT,
            "This delegation is already there.",
        )
        .next("Open it in the list of delegations."),
        OperationError::DG0009DelegationEntryManaged => bad(
            "One of the two groups, or a group in it, has a manager without high privilege.",
            "The manager could add anyone, and so decide who gets the rights or over whom. Take the manager away first, or choose another group.",
        ),
        OperationError::DG0010DelegationDynamicGroup => bad(
            "One of the two groups has a rule that decides who is in it, or contains such a group.",
            "The rights could change what the rule looks at. Choose a group whose members someone chooses.",
        ),
        _ => return None,
    })
}

pub(crate) async fn new(visit: Visit) -> Result<Response, Response> {
    // Someone without the right gets the same answer as for the list.
    visit
        .state
        .qe_r_ref
        .handle_directory_delegations(visit.auth.clone(), visit.kopid.eventid)
        .await
        .map_err(|err| visit.error(err))?;
    let navbar_ctx = visit
        .navbar(Page::Delegation("Add a delegation".to_string()))
        .await
        .say(|band| {
            band.text("Give a group ")
                .strong("rights over another one")
                .note("It lasts until someone ends it.")
        });
    Ok(NewDelegationView {
        navbar_ctx,
        privileged: visit.privileged,
        draft: Draft::default(),
    }
    .into_response())
}

/// Why nothing was added.
enum Refused {
    Field(Problem),
    Form(OperationError),
}

impl From<OperationError> for Refused {
    fn from(err: OperationError) -> Self {
        Problem::of(&err).map_or(Refused::Form(err), Refused::Field)
    }
}

async fn group_named(visit: &Visit, field: Field, name: &str) -> Result<Uuid, Refused> {
    let refused = |words| Refused::Field(Problem { field, words });
    let name = name.trim();
    if name.is_empty() {
        return Err(refused("Enter the name of a group."));
    }
    visit
        .state
        .qe_r_ref
        .handle_directory_delegation_group(visit.auth.clone(), visit.kopid.eventid, name)
        .await
        .map_err(|err| match err {
            OperationError::NoMatchingEntries => refused("No group has this name."),
            err => Refused::Form(err),
        })
}

async fn add(visit: &Visit, form: &NewDelegationForm) -> Result<DelegationGrant, Refused> {
    let receiver = group_named(visit, Field::Receiver, &form.receiver).await?;
    let scope = group_named(visit, Field::Scope, &form.scope).await?;
    let request = DelegationGrantRequest {
        template: form.template.clone(),
        receiver: receiver.to_string(),
        scope: scope.to_string(),
        filter: None,
    };
    Ok(visit
        .state
        .qe_w_ref
        .handle_delegation_grant(visit.auth.clone(), request, visit.kopid.eventid)
        .await?)
}

pub(crate) async fn create(
    visit: Visit,
    Form(form): Form<NewDelegationForm>,
) -> Result<Response, Response> {
    const PLACE: &str = "form-refusal";
    if !visit.privileged {
        return Ok(visit.refuse_locked_form(PLACE));
    }
    Ok(match add(&visit, &form).await {
        Ok(delegation) => go_to(format!("{}?done=added", path_of(&delegation.uuid))),
        // The whole form, so that what was wrong before goes away.
        Err(Refused::Field(problem)) => NewDelegationFormView {
            draft: Draft {
                form,
                problem: Some(problem),
                refusal: None,
            },
        }
        .into_response(),
        Err(Refused::Form(err)) => match refusal_of_groups(&err) {
            Some(why) => NewDelegationFormView {
                draft: Draft {
                    form,
                    problem: None,
                    refusal: Some((why, visit.kopid.eventid)),
                },
            }
            .into_response(),
            None => visit.refuse(PLACE, refusal(&err)),
        },
    })
}

#[cfg(test)]
#[path = "delegation_new_tests.rs"]
mod tests;
