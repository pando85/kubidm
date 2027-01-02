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
    extract::{Form, Path, Query},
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
        scim_provisioning::{ScimTargetHealth, ScimTargetSwitch, ScimTargetSwitched},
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
    may_see_more_unlocked: bool,
}

pub(crate) async fn list(visit: Visit) -> Result<Response, Response> {
    let DirectoryScimTargets {
        targets,
        may_create,
        may_see_more_unlocked,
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
        may_see_more_unlocked,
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
    /// A trial, and not a target that sends.
    Ended,
    Asked,
    /// Someone changed the address.
    #[serde(other)]
    Unknown,
}

#[derive(Deserialize)]
pub(crate) struct DidQuery {
    done: Option<Did>,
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

    /// It gets changes for real.
    fn is_sending(&self) -> bool {
        self.is_on() && !self.target.health.dry_run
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
            // It never had a run, and can't have had one yet.
            Some(Level::Unknown) if self.done == Some(Did::Enabled) => {
                band.text(" is ").strong("switched on")
            }
            Some(Level::Warning | Level::Unknown) => band.text(" may miss ").strong("changes"),
            // Something is hidden, or a clock is wrong.
            None if self.line.is_unknown() || self.waits_for_result() => {
                band.text(" is ").strong("switched on")
            }
            None if pending > 0 => band
                .text(" is getting ")
                .strong(count(pending, "change", "changes")),
            None => band.text(" is ").strong("up to date"),
        }
    }

    /// There was no run since the target was switched.
    fn waits_for_result(&self) -> bool {
        self.target.health.no_result_since.is_some()
    }

    /// When the first result comes, and what the page has `then`.
    fn first_run_words(&self, then: &str) -> String {
        if !self.waits_for_result() {
            return String::new();
        }
        let start = match self.target.health.last_error {
            // The server waits longer after each error, also if the target was switched since.
            Some(_) => format!(
                "The run before failed, so the next one can take some minutes, or up to an hour if {} asked for that.",
                self.name()
            ),
            None => "The first run normally starts within seconds.".to_string(),
        };
        format!(" {start} Then this page {then}.")
    }

    /// What was asked for. Only while it is still so: the page can be opened again later.
    fn done_words(&self) -> Option<String> {
        let name = self.name();
        match self.done? {
            Did::Trial if self.is_trial() => Some(format!(
                "The trial is on, and {name} gets nothing.{}",
                self.first_run_words("says how many changes there would be")
            )),
            Did::Enabled if self.is_sending() => Some(format!(
                "{name} is switched on.{}",
                self.first_run_words("has the result")
            )),
            Did::Disabled if self.is_off() => Some(format!(
                "{name} is switched off. What it already has stays there. A run that had started stops after the change that it is sending."
            )),
            Did::Ended if self.is_off() => Some(format!(
                "The trial has ended, and {name} is switched off."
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
        let is_old = self.waits_for_result() || self.done == Some(Did::Asked);
        if self.lacks_token() || (is_old && self.done_words().is_some()) {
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
            // A trial that fails has not looked at everything.
            _ if self.is_trial() && health.last_error.is_some() => None,
            0 if health.last_error.is_some() || health.last_success.is_none() => None,
            0 => Some("Nothing".to_string()),
            pending => Some(count(pending, "change", "changes")),
        }
    }

    /// Why there is nothing that the trial found.
    fn trial_without_result(&self) -> Option<&'static str> {
        if !self.is_trial() || self.waiting().is_some() {
            return None;
        }
        let health = &self.target.health;
        Some(
            if self.waits_for_result() || health.pending.is_none() && !health.is_partly_hidden {
                "No result yet"
            } else if health.last_error.is_some() {
                "Not known, because the last run failed"
            } else {
                "Can't be shown to you"
            },
        )
    }

    /// For the dialog that ends a trial.
    fn found(&self) -> Option<String> {
        let waiting = self.waiting().filter(|_| self.is_trial())?;
        Some(match self.target.health.pending {
            Some(0) => "nothing".to_string(),
            _ => waiting,
        })
    }

    /// For the dialog that ends a trial which has found nothing yet.
    fn not_found_words(&self) -> &'static str {
        if self.waits_for_result() {
            "The trial has no result yet"
        } else if self.target.health.last_error.is_some() {
            "The last run of the trial failed"
        } else {
            "There is no result of the trial that you can see"
        }
    }

    /// People can lose what they have there, or the reader can't see that they can't.
    fn may_delete(&self) -> bool {
        self.target.deletes != Some(false)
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
    may_see_more_unlocked: bool,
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
            let may_see_more_unlocked = visit.may_see_more_unlocked(None).await?;
            let navbar_ctx = visit.navbar(Page::ScimTargets).await.say(|band| {
                band.text("There is no SCIM target here that ")
                    .strong("you can see")
            });
            let view = MissingView {
                navbar_ctx,
                may_see_more_unlocked,
            };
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

/// Switch the target with the rights of the reader, if it still is as their page said. `done` is the
/// name of the [`Did`] that the page shows then.
async fn switch(
    visit: &Visit,
    uuid: Uuid,
    place: &str,
    to: ScimTargetSwitch,
    done: &str,
) -> Response {
    // The server refuses it too, but can't say that only the confirmation is missing.
    if !visit.privileged {
        return visit.refuse_locked(place);
    }
    let is_trial = to == ScimTargetSwitch::Trial;
    let switched = visit
        .state
        .qe_w_ref
        .handle_scim_target_switch(visit.auth.clone(), uuid, to, visit.kopid.eventid)
        .await;
    let (what, next) = match switched {
        Ok(ScimTargetSwitched::Done) => return go_to(format!("{}?done={done}", path_of(&uuid))),
        Ok(ScimTargetSwitched::IsSending) => (
            "Someone switched this target on in the meantime. It still is.",
            if is_trial {
                "For a trial, switch it off first."
            } else {
                "There is no trial any more. You can switch the target off instead."
            },
        ),
        Ok(ScimTargetSwitched::HasOtherSettings) => (
            "Someone changed this target in the meantime. It was not switched on.",
            "Look at what it gets, and at what happens to whoever leaves. Then switch it on.",
        ),
        Err(err) => return visit.refuse(place, Refusal::from_error(&err)),
    };
    let refusal = Refusal::new(StatusCode::CONFLICT, what)
        .next(next)
        .reopen(path_of(&uuid));
    visit.refuse(place, refusal)
}

/// Work out the changes and send nothing.
pub(crate) async fn trial(visit: Visit, Path(uuid): Path<Uuid>) -> Response {
    let to = ScimTargetSwitch::Trial;
    switch(&visit, uuid, "trial-refusal", to, "trial").await
}

#[derive(Deserialize)]
pub(crate) struct OnForm {
    /// The [`DirectoryScimTarget::settings_id`] of the page. Without it, nothing was seen.
    #[serde(default)]
    settings: String,
}

pub(crate) async fn enable(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<OnForm>,
) -> Response {
    let to = ScimTargetSwitch::On {
        settings_id: form.settings,
    };
    switch(&visit, uuid, "on-refusal", to, "enabled").await
}

#[derive(Deserialize)]
pub(crate) struct OffForm {
    /// The page said that this stops a target that sends, and not only a trial.
    #[serde(default)]
    sending: bool,
}

pub(crate) async fn disable(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<OffForm>,
) -> Response {
    let (to, done) = if form.sending {
        (ScimTargetSwitch::Off, "disabled")
    } else {
        (ScimTargetSwitch::EndTrial, "ended")
    };
    switch(&visit, uuid, "off-refusal", to, done).await
}

/// Ask for a full comparison. The server with `scim_provisioning_node` makes it, so this is only the
/// question.
pub(crate) async fn reconcile(visit: Visit, Path(uuid): Path<Uuid>) -> Response {
    const PLACE: &str = "compare-refusal";
    if !visit.privileged {
        return visit.refuse_locked(PLACE);
    }
    match load(&visit, uuid).await {
        Ok((target, _)) if target.health.enabled != Some(true) => {
            return visit.refuse(
                PLACE,
                Refusal::new(StatusCode::CONFLICT, "This target is not switched on.")
                    .next("Switch the target on or start a trial first.")
                    .reopen(path_of(&uuid)),
            );
        }
        Ok(_) => {}
        Err(err) => return visit.refuse(PLACE, Refusal::from_error(&err)),
    }
    let is = |attr: Attribute, value: String| Filter::Eq(attr.to_string(), value);
    let target = Filter::And(vec![
        is(
            Attribute::Class,
            EntryClass::ScimProvisioningTarget.to_string(),
        ),
        is(Attribute::Uuid, uuid.to_string()),
    ]);
    let attr = Attribute::ScimTargetReconcileRequest.to_string();
    let changes = vec![
        Modify::Purged(attr.clone()),
        // Any new value asks for it.
        Modify::Present(attr, Uuid::new_v4().to_string()),
    ];
    let asked = visit
        .state
        .qe_w_ref
        .handle_modify(
            visit.auth.clone(),
            ModifyRequest::new(target, ModifyList::new_list(changes)),
            visit.kopid.eventid,
        )
        .await;
    match asked {
        Ok(()) => go_to(format!("{}?done=asked", path_of(&uuid))),
        Err(err) => visit.refuse(PLACE, Refusal::from_error(&err)),
    }
}

#[cfg(test)]
#[path = "scim_target_tests.rs"]
mod tests;
