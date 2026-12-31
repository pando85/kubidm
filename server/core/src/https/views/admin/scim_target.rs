#![allow(clippy::result_large_err)]
//! Kubidm: the list of SCIM targets, the systems that get people and groups from here, and the page
//! of one: whether it works, what it gets, a trial that sends nothing, and switching it on and off.
//!
//! The pages never have the bearer token. They only say whether there is one.

use super::oauth2::duration_words;
use super::server::{ago, scim_line, Level, Line, Todo};
use super::shared::{capitalized, count, go_to, link_of, Refusal, Visit};
use crate::{
    actors::directory::DirectoryScimTargets,
    https::views::{
        band::Band,
        failure::Explained,
        navbar::{NavbarCtx, Page},
        requests::Label,
        Urls,
    },
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Path, Query},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension,
};
use kubidm_proto::{
    attribute::Attribute,
    internal::{Filter, Modify, ModifyList, ModifyRequest, OperationError},
};
use kubidmd_lib::{
    constants::EntryClass,
    prelude::{Url, Uuid},
    server::{
        directory::{scim_targets::DirectoryScimTarget, DirectoryRef},
        scim_provisioning::ScimTargetHealth,
    },
};
use serde::Deserialize;
use time::OffsetDateTime;

pub(super) fn path_of(uuid: &Uuid) -> String {
    format!("/ui/admin/scim_target/{uuid}/view")
}

/// A target in the list.
struct Row {
    path: String,
    name: String,
    label: Label,
    last_run: Option<String>,
    needs_a_look: bool,
}

impl Row {
    fn new(target: &ScimTargetHealth, now: OffsetDateTime) -> Self {
        let line = scim_line(target, now);
        Row {
            path: path_of(&target.uuid),
            name: target.name.clone(),
            needs_a_look: line.todo.is_some(),
            label: line.label,
            last_run: target.last_success.map(|time| capitalized(&ago(time, now))),
        }
    }
}

fn list_sentence(band: Band, rows: &[Row]) -> Band {
    let band = match rows.len() {
        0 => band.text("You can see ").strong("no SCIM targets"),
        1 => band.strong("1 SCIM target").text(" is set up here"),
        targets => band
            .strong(format!("{targets} SCIM targets"))
            .text(" are set up here"),
    };
    match rows.iter().filter(|row| row.needs_a_look).count() {
        0 => band,
        1 => band.note("One needs a look."),
        some => band.note(format!("{some} need a look.")),
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/scim_targets.html")]
struct TargetsView {
    navbar_ctx: NavbarCtx,
    rows: Vec<Row>,
    may_create: bool,
}

pub(crate) async fn list(visit: Visit) -> Result<Response, Response> {
    let DirectoryScimTargets {
        targets,
        may_create,
        now,
    } = visit
        .state
        .qe_r_ref
        .handle_directory_scim_targets(visit.auth.clone(), visit.kopid.eventid)
        .await
        .map_err(|err| visit.error(err))?;
    let rows: Vec<_> = targets.iter().map(|target| Row::new(target, now)).collect();
    let navbar_ctx = visit
        .navbar(Page::ScimTargets)
        .await
        .say(|band| list_sentence(band, &rows));
    Ok(TargetsView {
        navbar_ctx,
        rows,
        may_create,
    }
    .into_response())
}

/// What was asked for on this page, in the query of the address.
#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Did {
    Trial,
    Enabled,
    Disabled,
    Asked,
    /// Someone changed the address.
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
pub(crate) struct DidQuery {
    done: Option<Did>,
}

/// It gets changes for real.
fn is_sending(target: &DirectoryScimTarget) -> bool {
    target.health.enabled == Some(true) && !target.health.dry_run
}

/// The address without a name, password or query, which can be secret, and whether that left
/// something out.
fn shown_address(url: &Url) -> (String, bool) {
    let mut shown = url.clone();
    // These fail for an address without a host, which has no name or password.
    let _ = shown.set_username("");
    let _ = shown.set_password(None);
    shown.set_query(None);
    shown.set_fragment(None);
    let is_cut = shown != *url;
    (shown.to_string(), is_cut)
}

/// A target, and what the reader can do with it now.
struct TargetPage {
    target: DirectoryScimTarget,
    /// The same words as on the page about the server.
    line: Line,
    privileged: bool,
    done: Option<Did>,
    now: OffsetDateTime,
}

impl TargetPage {
    fn new(
        target: DirectoryScimTarget,
        privileged: bool,
        done: Option<Did>,
        now: OffsetDateTime,
    ) -> Self {
        TargetPage {
            line: scim_line(&target.health, now),
            target,
            privileged,
            done,
            now,
        }
    }

    fn name(&self) -> &str {
        &self.target.health.name
    }

    fn is_on(&self) -> bool {
        self.target.health.enabled == Some(true)
    }

    /// The reader can see that it is not on.
    fn is_off(&self) -> bool {
        match self.target.health.enabled {
            Some(enabled) => !enabled,
            None => !self.target.health.is_partly_hidden,
        }
    }

    fn is_sending(&self) -> bool {
        is_sending(&self.target)
    }

    fn is_trial(&self) -> bool {
        self.is_on() && self.target.health.dry_run
    }

    fn sentence(&self, band: Band) -> Band {
        let band = band.app(self.name(), None);
        if self.is_off() {
            return band.text(" is ").strong("switched off");
        }
        if !self.is_on() {
            return band.text(" is a ").strong("SCIM target");
        }
        let level = self.line.todo.as_ref().map(|todo| todo.level);
        let pending = self.target.health.pending.unwrap_or(0) as usize;
        match level {
            Some(Level::Bad) if self.is_trial() => {
                band.text(" has a trial that ").strong("doesn't work")
            }
            _ if self.is_trial() => band.text(" is in a ").strong("trial"),
            Some(Level::Bad) => band.text(" doesn't get ").strong("changes"),
            Some(Level::Warning | Level::Unknown) => band.text(" may miss ").strong("changes"),
            // Something is hidden, or a clock is wrong.
            None if self.line.is_unknown() => band.text(" is ").strong("switched on"),
            None if pending > 0 => band
                .text(" is getting ")
                .strong(count(pending, "change", "changes")),
            None => band.text(" is ").strong("up to date"),
        }
    }

    /// What was asked for. Only while it is still so: the page can be opened again later.
    fn done_words(&self) -> Option<String> {
        let name = self.name();
        match self.done? {
            Did::Trial if self.is_trial() => Some(format!(
                "The trial is on, and {name} gets nothing. The first run normally starts within seconds. Then this page says how many changes there would be."
            )),
            Did::Enabled if self.is_sending() => Some(format!(
                "{name} is switched on. The first run normally starts within seconds. Until then, this page is about the time before."
            )),
            Did::Disabled if self.is_off() => Some(format!(
                "{name} is switched off. What it already has stays there."
            )),
            Did::Asked if self.is_on() => Some(
                "You asked for a full comparison. It normally starts within seconds. Then this page has the result.".to_string(),
            ),
            _ => None,
        }
    }

    fn lacks_token(&self) -> bool {
        self.target.has_token == Some(false)
    }

    /// What to do. Not right after a change, when it is about the time before, and not if the reason
    /// is the token, which has a box of its own.
    fn todo(&self) -> Option<Todo> {
        if self.done_words().is_some() || self.lacks_token() {
            return None;
        }
        self.line.todo.clone().map(|todo| Todo {
            // They lead to this page, or say the same as it does.
            command: None,
            target: None,
            ..todo
        })
    }

    fn last_run(&self) -> Option<String> {
        let health = &self.target.health;
        match health.last_success {
            Some(time) => Some(capitalized(&ago(time, self.now))),
            None => (!health.is_partly_hidden).then(|| "None yet".to_string()),
        }
    }

    /// What the last trial found, or what is left to send. `None` if a run failed before it could
    /// tell.
    fn waiting(&self) -> Option<String> {
        let health = &self.target.health;
        match health.pending? as usize {
            0 if health.last_error.is_some() || health.last_success.is_none() => None,
            0 => Some("Nothing".to_string()),
            pending => Some(count(pending, "change", "changes")),
        }
    }

    /// For the dialog that ends a trial.
    fn found(&self) -> Option<String> {
        let pending = self.target.health.pending.filter(|pending| *pending > 0)?;
        self.is_trial()
            .then(|| count(pending as usize, "change", "changes"))
    }

    fn interval(&self) -> String {
        let seconds = self.target.health.reconcile_interval.as_secs();
        duration_words(u32::try_from(seconds).unwrap_or(u32::MAX))
    }

    fn address(&self) -> Option<(String, bool)> {
        self.target.url.as_ref().map(shown_address)
    }

    /// The reader can see that no group decides who is sent.
    fn sends_nobody(&self) -> bool {
        self.scope_groups().is_some_and(|groups| groups.is_empty())
    }

    fn scope_groups(&self) -> Option<&Vec<DirectoryRef>> {
        self.target.scope_groups.as_ref()
    }

    /// What happens to the account of someone who leaves.
    fn leaver_words(&self) -> &'static str {
        match self.target.deletes {
            Some(true) => "deleted",
            Some(false) => "deactivated",
            None => "deactivated or deleted",
        }
    }

    fn can_switch(&self) -> bool {
        self.privileged && self.target.switch_now && (self.is_on() || self.is_off())
    }

    fn can_reconcile(&self) -> bool {
        self.privileged && self.target.reconcile_now && self.is_on()
    }

    /// The command line tool can do more for them than this page.
    fn may_change(&self) -> bool {
        self.target.may_switch
    }

    /// What could be done, but not before confirming that it is them.
    fn locked_words(&self) -> Option<&'static str> {
        let is_known = self.is_on() || self.is_off();
        let switch = self.target.may_switch && is_known && !self.can_switch();
        let reconcile = self.target.may_reconcile && self.is_on() && !self.can_reconcile();
        match (switch, reconcile) {
            (true, true) => {
                Some("To switch this target or compare it now, first confirm that it's you.")
            }
            (true, false) => Some("To switch this target, first confirm that it's you."),
            (false, true) => Some("To compare this target now, first confirm that it's you."),
            (false, false) => None,
        }
    }

    fn has_aside(&self) -> bool {
        self.can_switch() || self.can_reconcile()
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/scim_target.html")]
struct TargetView {
    navbar_ctx: NavbarCtx,
    page: TargetPage,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/scim_target_missing.html")]
struct MissingView {
    navbar_ctx: NavbarCtx,
}

async fn load(
    visit: &Visit,
    uuid: Uuid,
) -> Result<(DirectoryScimTarget, OffsetDateTime), OperationError> {
    visit
        .state
        .qe_r_ref
        .handle_directory_scim_target(visit.auth.clone(), visit.kopid.eventid, uuid)
        .await
}

pub(crate) async fn view(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Query(query): Query<DidQuery>,
) -> Result<Response, Response> {
    let (target, now) = match load(&visit, uuid).await {
        // The same answer for one that is not there and one that they can't see.
        Err(OperationError::NoMatchingEntries) if !visit.is_htmx => {
            let navbar_ctx = visit.navbar(Page::ScimTargets).await.say(|band| {
                band.text("There is no SCIM target here that ")
                    .strong("you can see")
            });
            let view = MissingView { navbar_ctx };
            return Ok((StatusCode::NOT_FOUND, Extension(Explained), view).into_response());
        }
        loaded => loaded.map_err(|err| visit.error(err))?,
    };
    let page = TargetPage::new(target, visit.privileged, query.done, now);
    let navbar_ctx = visit
        .navbar(Page::ScimTarget(page.name().to_string()))
        .await
        .say(|band| page.sentence(band));
    Ok(TargetView { navbar_ctx, page }.into_response())
}

/// Set these attributes in one change, with the rights of the reader. `done` is the name of the
/// [`Did`] that the page shows then.
async fn change(
    visit: &Visit,
    uuid: Uuid,
    place: &str,
    values: &[(Attribute, &str)],
    done: &str,
) -> Response {
    let is = |attr: Attribute, value: String| Filter::Eq(attr.to_string(), value);
    let target = Filter::And(vec![
        is(
            Attribute::Class,
            EntryClass::ScimProvisioningTarget.to_string(),
        ),
        is(Attribute::Uuid, uuid.to_string()),
    ]);
    let changes = values
        .iter()
        .flat_map(|(attr, value)| {
            [
                Modify::Purged(attr.to_string()),
                Modify::Present(attr.to_string(), value.to_string()),
            ]
        })
        .collect();
    let changed = visit
        .state
        .qe_w_ref
        .handle_modify(
            visit.auth.clone(),
            ModifyRequest::new(target, ModifyList::new_list(changes)),
            visit.kopid.eventid,
        )
        .await;
    match changed {
        Ok(()) => go_to(format!("{}?done={done}", path_of(&uuid))),
        Err(err @ OperationError::AccessDenied) => {
            visit.refuse(place, Refusal::from_error(&err).unlock_or_ask())
        }
        Err(err) => visit.refuse(place, Refusal::from_error(&err)),
    }
}

/// Work out the changes and send nothing.
pub(crate) async fn trial(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    const PLACE: &str = "trial-refusal";
    // The server refuses it too, but can't say that only the confirmation is missing.
    if !visit.privileged {
        return Ok(visit.refuse_locked(PLACE));
    }
    Ok(match load(&visit, uuid).await {
        // This would stop it, and the page did not say so.
        Ok((target, _)) if is_sending(&target) => visit.refuse(
            PLACE,
            Refusal::new(
                StatusCode::CONFLICT,
                "Someone switched this target on in the meantime.",
            )
            .next("Open this page again. For a trial, switch the target off first."),
        ),
        Ok(_) => {
            let values = [
                (Attribute::ScimTargetEnabled, "true"),
                (Attribute::ScimTargetDryRun, "true"),
            ];
            change(&visit, uuid, PLACE, &values, "trial").await
        }
        Err(err) => visit.refuse(PLACE, Refusal::from_error(&err)),
    })
}

pub(crate) async fn enable(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    const PLACE: &str = "on-refusal";
    if !visit.privileged {
        return Ok(visit.refuse_locked(PLACE));
    }
    let values = [
        (Attribute::ScimTargetEnabled, "true"),
        (Attribute::ScimTargetDryRun, "false"),
    ];
    Ok(change(&visit, uuid, PLACE, &values, "enabled").await)
}

pub(crate) async fn disable(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    const PLACE: &str = "off-refusal";
    if !visit.privileged {
        return Ok(visit.refuse_locked(PLACE));
    }
    let values = [(Attribute::ScimTargetEnabled, "false")];
    Ok(change(&visit, uuid, PLACE, &values, "disabled").await)
}

/// Ask for a full comparison. The server with `scim_provisioning_node` makes it, so this is only the
/// question.
pub(crate) async fn reconcile(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    const PLACE: &str = "compare-refusal";
    if !visit.privileged {
        return Ok(visit.refuse_locked(PLACE));
    }
    Ok(match load(&visit, uuid).await {
        Ok((target, _)) if target.health.enabled != Some(true) => visit.refuse(
            PLACE,
            Refusal::new(StatusCode::CONFLICT, "This target is not switched on.")
                .next("Open this page again. Switch the target on or start a trial first."),
        ),
        Ok(_) => {
            // Any new value asks for it.
            let request = Uuid::new_v4().to_string();
            let values = [(Attribute::ScimTargetReconcileRequest, request.as_str())];
            change(&visit, uuid, PLACE, &values, "asked").await
        }
        Err(err) => visit.refuse(PLACE, Refusal::from_error(&err)),
    })
}

#[cfg(test)]
#[path = "scim_target_tests.rs"]
mod tests;
