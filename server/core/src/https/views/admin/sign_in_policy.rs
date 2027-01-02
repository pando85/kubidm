#![allow(clippy::result_large_err)]
//! Kubidm: the list of sign-in policies, and the page of one: what it asks for, and the buttons to
//! enforce it, to let it only report, and to delete it. The form is in [`super::sign_in_policy_form`].
//!
//! A wrong policy locks everyone out of an app. So a new one only reports, and the page says what
//! enforcing it does before that, also for the reader. No policy is about signing in to this server
//! itself, so whoever made a mistake can always come back.

use super::oauth2::duration_words;
use super::shared::{capitalized, go_to, link_of, Done, ListQuery, Refusal, Visit};
use super::sign_in_policy_form::{signed_in_words, GROUPS_DELETED};
use crate::{
    actors::directory::DirectorySignInPolicies,
    https::views::{
        band::Band,
        failure::Explained,
        navbar::{NavbarCtx, Page},
        requests::{at, Label},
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
use kubidm_proto::internal::OperationError;
use kubidmd_lib::{
    idm::signin_policy::{SourceNetwork, TimeWindow},
    prelude::Uuid,
    server::directory::{
        sign_in_policies::{
            DirectorySignInPolicy, DirectorySignInPolicyDetail, SignInPolicyChange,
            SignInPolicyChanged, SignInPolicySettings,
        },
        DirectoryRef,
    },
    value::CredentialType,
};
use serde::Deserialize;
use std::{collections::BTreeSet, str::FromStr};
use time::OffsetDateTime;
use url::form_urlencoded;

pub(super) const LIST: &str = "/ui/admin/sign_in_policies";

pub(super) fn path_of(uuid: &Uuid) -> String {
    format!("/ui/admin/sign_in_policy/{uuid}/view")
}

/// The form for a new policy, with this app filled in.
pub(super) fn path_of_new_for(client_name: &str) -> String {
    let name: String = form_urlencoded::byte_serialize(client_name.as_bytes()).collect();
    format!("/ui/admin/sign_in_policy/for/{name}")
}

/// "a, b or c"
pub(super) fn joined<T: AsRef<str>>(words: &[T], last: &str) -> String {
    match words {
        [] => String::new(),
        [one] => one.as_ref().to_string(),
        [first @ .., end] => {
            let first: Vec<&str> = first.iter().map(T::as_ref).collect();
            format!("{} {last} {}", first.join(", "), end.as_ref())
        }
    }
}

fn names(entries: &[DirectoryRef]) -> Vec<&str> {
    entries.iter().map(|entry| entry.name.as_str()).collect()
}

/// What a sign-in needs, each as the end of "they need". Empty if the policy asks for nothing.
pub(super) fn needs(settings: &SignInPolicySettings) -> Vec<String> {
    let list = |values: &BTreeSet<String>| joined(&values.iter().collect::<Vec<_>>(), "or");
    let credential = settings.minimum.map(|minimum| {
        match minimum {
            CredentialType::Any => "any credential but an API token",
            CredentialType::Mfa => "a password with a second factor, or something stronger",
            CredentialType::Passkey => "a passkey",
            CredentialType::AttestedPasskey => "a passkey that the account policy trusts",
            _ => "a credential that nobody can have",
        }
        .to_string()
    });
    let age = settings
        .max_auth_age
        .map(|age| format!("a sign-in at most {} ago", duration_words(age)));
    let networks = (!settings.networks.is_empty())
        .then(|| format!("a connection from {}", list(&settings.networks)));
    let windows = (!settings.windows.is_empty())
        .then(|| format!("the right time ({} UTC)", list(&settings.windows)));
    [credential, age, networks, windows]
        .into_iter()
        .flatten()
        .collect()
}

/// The server can't read a value, or nobody can ever meet it. It then refuses every sign-in, see
/// [`kubidmd_lib::idm::signin_policy`]. It doesn't store such a value, but another server may have.
pub(super) fn is_broken(settings: &SignInPolicySettings) -> bool {
    settings.minimum.is_some_and(|minimum| {
        matches!(
            minimum,
            CredentialType::External
                | CredentialType::AttestedResidentkey
                | CredentialType::Invalid
        )
    }) || settings.max_auth_age == Some(0)
        || settings
            .networks
            .iter()
            .any(|network| SourceNetwork::from_str(network).is_err())
        || settings
            .windows
            .iter()
            .any(|window| TimeWindow::from_str(window).is_err())
}

fn state_label(policy: &DirectorySignInPolicy) -> Label {
    if policy.settings.clients.is_empty() {
        Label::new("off", "For no app")
    } else if policy.report_only {
        Label::new("wait", "Only reports")
    } else if is_broken(&policy.settings) {
        Label::new("bad", "Refuses everyone")
    } else {
        Label::new("ok", "Enforced")
    }
}

/// Who or what can't sign in with these settings, as far as this can be known before. `policy` says
/// who the reader is.
pub(super) fn warnings_of(
    settings: &SignInPolicySettings,
    policy: &DirectorySignInPolicyDetail,
    now: OffsetDateTime,
) -> Vec<String> {
    let mut warnings = Vec::new();
    if settings.clients.is_empty() || needs(settings).is_empty() {
        return warnings;
    }
    if settings.groups.is_empty() {
        warnings.push("This is for everyone, and for you too.".to_string());
    } else if !settings.groups.is_disjoint(&policy.reader_groups) {
        warnings.push("You are in one of these groups, so this is for you too.".to_string());
    }
    let credential = match settings.minimum {
        Some(CredentialType::Mfa) => Some("Whoever only has a password can't sign in to these apps until they add a second factor or a passkey. Whoever signs in through another identity provider never meets this."),
        Some(CredentialType::Passkey) => Some("Whoever has no passkey can't sign in to these apps until they add one. Whoever signs in through another identity provider never meets this."),
        Some(CredentialType::AttestedPasskey) => Some("Only passkeys that the account policy trusts count. Whoever has none can't sign in to these apps. If the account policy trusts none, nobody can."),
        _ => None,
    };
    warnings.extend(credential.map(str::to_string));
    if settings.minimum.is_some() || settings.max_auth_age.is_some() {
        warnings.push(
            "API tokens never meet this, so a service account can't sign in to these apps with one."
                .to_string(),
        );
    }
    let networks: Vec<_> = settings
        .networks
        .iter()
        .filter_map(|network| SourceNetwork::from_str(network).ok())
        .collect();
    if let Some(address) = policy.reader_address.filter(|_| !networks.is_empty()) {
        if !networks.iter().any(|network| network.contains(&address)) {
            warnings.push(format!(
                "This server sees you at {address}, which is in none of these networks. Whoever the policy is for can't sign in to these apps from there. If this is the address of a proxy and not yours, that can be everyone: first set http_client_address_info in the configuration of the server."
            ));
        }
    }
    let windows: Vec<_> = settings
        .windows
        .iter()
        .filter_map(|window| TimeWindow::from_str(window).ok())
        .collect();
    if !windows.is_empty() && !windows.iter().any(|window| window.contains(now)) {
        warnings.push(format!(
            "It is {} now, which is outside these times. Whoever the policy is for can't sign in to these apps right now.",
            at(now)
        ));
    }
    warnings
}

/// A policy in a list.
pub(super) struct Row {
    pub(super) path: String,
    pub(super) name: String,
    pub(super) apps: String,
    pub(super) who: String,
    pub(super) needs: Vec<String>,
    pub(super) state: Label,
}

impl Row {
    pub(super) fn new(policy: &DirectorySignInPolicy) -> Self {
        let words = |entries: &[DirectoryRef], none: &str| match entries {
            [] => none.to_string(),
            entries => names(entries).join(", "),
        };
        let mut needs: Vec<_> = needs(&policy.settings)
            .iter()
            .map(|need| capitalized(need))
            .collect();
        if needs.is_empty() {
            needs.push("Nothing".to_string());
        }
        Row {
            path: path_of(&policy.uuid),
            name: policy.settings.name.clone(),
            apps: words(&policy.clients, "None"),
            who: words(&policy.groups, "Everyone"),
            needs,
            state: state_label(policy),
        }
    }
}

/// The search looks at the name, the description, the apps and the groups.
fn matches(policy: &DirectorySignInPolicy, query: &str) -> bool {
    let query = query.to_lowercase();
    let has = |text: &str| text.to_lowercase().contains(&query);
    has(&policy.settings.name)
        || policy.settings.description.as_deref().is_some_and(has)
        || policy
            .clients
            .iter()
            .chain(&policy.groups)
            .any(|entry| has(&entry.name))
}

fn list_sentence(band: Band, all: &[DirectorySignInPolicy]) -> Band {
    let reporting = all.iter().filter(|policy| policy.report_only).count();
    let band = match all.len() {
        0 => return band.text("You can see ").strong("no sign-in policies"),
        1 => band
            .strong("1 sign-in policy")
            .text(" says what a sign-in to an app needs"),
        policies => band
            .strong(format!("{policies} sign-in policies"))
            .text(" say what a sign-in to an app needs"),
    };
    match reporting {
        0 => band,
        1 => band.note("One of them only reports, and refuses nobody."),
        some => band.note(format!("{some} of them only report, and refuse nobody.")),
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/sign_in_policies.html")]
struct PoliciesView {
    navbar_ctx: NavbarCtx,
    rows: Vec<Row>,
    query: String,
    may_create: bool,
    may_see_more_unlocked: bool,
    done: Option<Done>,
}

async fn load_all(visit: &Visit) -> Result<DirectorySignInPolicies, Response> {
    visit
        .state
        .qe_r_ref
        .handle_directory_sign_in_policies(visit.auth.clone(), visit.kopid.eventid, None)
        .await
        .map_err(|err| visit.error(err))
}

pub(crate) async fn list(
    visit: Visit,
    Query(query): Query<ListQuery>,
) -> Result<Response, Response> {
    let DirectorySignInPolicies {
        policies,
        may_create,
        may_see_more_unlocked,
    } = load_all(&visit).await?;
    let words = query.q.trim().to_string();
    let navbar_ctx = visit
        .navbar(Page::SignInPolicies)
        .await
        .say(|band| list_sentence(band, &policies));
    Ok(PoliciesView {
        navbar_ctx,
        rows: policies
            .iter()
            .filter(|policy| matches(policy, &words))
            .map(Row::new)
            .collect(),
        query: words,
        may_create,
        may_see_more_unlocked,
        done: query.done,
    }
    .into_response())
}

/// A button that asks first. The card and the question are in `admin/sign_in_policy.html`.
struct Action {
    /// Also the last part of the address that does it. Not "remove": `admin.js` takes `removeModal`
    /// for the question on the page of a group.
    id: &'static str,
    title: &'static str,
    help: &'static str,
    button: &'static str,
    is_main: bool,
    question: String,
    words: Vec<String>,
    warnings: Vec<String>,
}

/// A policy, and what the reader can do with it now.
struct PolicyPage {
    detail: DirectorySignInPolicyDetail,
    privileged: bool,
    done: Option<Done>,
    now: OffsetDateTime,
}

impl PolicyPage {
    fn policy(&self) -> &DirectorySignInPolicy {
        &self.detail.shown
    }

    fn settings(&self) -> &SignInPolicySettings {
        &self.detail.shown.settings
    }

    fn name(&self) -> &str {
        &self.settings().name
    }

    fn is_broken(&self) -> bool {
        is_broken(self.settings())
    }

    fn sentence(&self, band: Band) -> Band {
        let band = band.strong(self.name().to_string());
        if self.settings().clients.is_empty() {
            band.text(" is for no app, so it does nothing")
        } else if self.policy().report_only {
            band.text(" only reports, and refuses nobody")
        } else if self.is_broken() {
            band.text(" refuses every sign-in")
        } else {
            band.text(" refuses sign-ins that don't meet it")
        }
    }

    fn apps(&self) -> String {
        joined(&names(&self.policy().clients), "or")
    }

    /// What the policy does, in one sentence.
    fn summary(&self) -> String {
        let policy = self.policy();
        if policy.clients.is_empty() {
            return "No app uses this policy.".to_string();
        }
        let who = match policy.groups.as_slice() {
            [] => "everyone needs".to_string(),
            groups => format!("members of {} need", joined(&names(groups), "or")),
        };
        let needs = match needs(self.settings()) {
            needs if needs.is_empty() => "nothing more than without this policy".to_string(),
            needs => joined(&needs, "and"),
        };
        format!("To sign in to {}, {who} {needs}.", self.apps())
    }

    fn credential(&self) -> &'static str {
        credential_words(self.settings().minimum)
    }

    fn age(&self) -> String {
        age_words(self.settings().max_auth_age)
    }

    fn state(&self) -> Label {
        state_label(self.policy())
    }

    fn done_words(&self) -> Option<&'static str> {
        match (self.done?, self.policy().report_only) {
            (Done::Added, _) => Some("The policy was added. It only reports for now."),
            (Done::Saved, true) => Some("Saved. The policy only reports."),
            (Done::Saved, false) => Some("Saved. The policy refuses sign-ins that don't meet it."),
            _ => None,
        }
    }

    fn can_change(&self) -> bool {
        self.privileged && self.detail.change_now
    }

    fn can_delete(&self) -> bool {
        self.privileged && self.detail.delete_now
    }

    /// Only the confirmation is missing.
    fn is_locked(&self) -> bool {
        (self.detail.may_change && !self.can_change())
            || (self.detail.may_delete && !self.can_delete())
    }

    fn words_before_enforcing(&self) -> Vec<String> {
        let settings = self.settings();
        let mut words = Vec::new();
        if settings.clients.is_empty() {
            words.push(
                "It is for no app yet, so this changes nothing until you add one.".to_string(),
            );
        } else if needs(settings).is_empty() {
            words.push(
                "It asks for nothing yet, so this changes nothing until you add something that a sign-in needs."
                    .to_string(),
            );
        } else {
            words.push(format!(
                "Whoever doesn't meet it can't sign in to {} any more.",
                self.apps()
            ));
            // Until now it refuses nobody, like a policy without an app.
            let before = SignInPolicySettings::default();
            words.extend(signed_in_words(&before, settings).map(str::to_string));
            if !settings.groups.is_empty() {
                words.push(format!(
                    "It is for members of {}. {GROUPS_DELETED}",
                    joined(&names(&self.policy().groups), "or")
                ));
            }
        }
        words.push("You can take this back here at any time: a policy is never about signing in to this server itself.".to_string());
        words
    }

    fn actions(&self) -> Vec<Action> {
        let name = self.name();
        let settings = self.settings();
        let has_apps = !settings.clients.is_empty();
        let refuses_some = has_apps && !needs(settings).is_empty();
        let mut actions = Vec::new();
        if self.can_change() && self.policy().report_only {
            actions.push(Action {
                id: "enforce",
                title: "Enforce it",
                help: "First look at what it reports. From then on, it refuses sign-ins.",
                button: "Enforce",
                is_main: true,
                question: format!("Enforce {name}?"),
                words: self.words_before_enforcing(),
                warnings: if self.is_broken() {
                    vec!["The server can't read a value of this policy, so nobody that it is for could sign in.".to_string()]
                } else {
                    warnings_of(settings, &self.detail, self.now)
                },
            });
        } else if self.can_change() {
            actions.push(Action {
                id: "report",
                title: "Only report",
                help: "For when it refuses the wrong people. It goes on writing to the log.",
                button: "Only report",
                is_main: false,
                question: format!("Let {name} only report?"),
                words: vec![
                    "Sign-ins that it refuses now get through, unless another policy refuses them. The log still says what it would have refused.".to_string(),
                ],
                warnings: Vec::new(),
            });
        }
        if self.can_delete() {
            actions.push(Action {
                id: "delete",
                title: "Delete this policy",
                help: "An administrator can restore it from the recycle bin.",
                button: "Delete policy",
                is_main: false,
                question: format!("Delete {name}?"),
                words: vec![
                    if refuses_some && !self.policy().report_only {
                        format!(
                            "Sign-ins to {} that it refuses now get through, unless another policy refuses them.",
                            self.apps()
                        )
                    } else {
                        "It refuses nobody now, so nothing changes for anyone.".to_string()
                    },
                    "An administrator can restore the policy from the recycle bin for 7 days."
                        .to_string(),
                ],
                warnings: Vec::new(),
            });
        }
        actions
    }
}

pub(super) fn credential_words(minimum: Option<CredentialType>) -> &'static str {
    match minimum {
        None => "Any",
        Some(CredentialType::Any) => "Any, but not an API token",
        Some(CredentialType::Mfa) => "At least a password with a second factor",
        Some(CredentialType::Passkey) => "A passkey",
        Some(CredentialType::AttestedPasskey) => "A passkey that the account policy trusts",
        Some(_) => "The server can't read this value",
    }
}

pub(super) fn age_words(age: Option<u32>) -> String {
    match age {
        Some(age) => format!("At most {} ago", duration_words(age)),
        None => "It doesn't matter when".to_string(),
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/sign_in_policy.html")]
struct PolicyView {
    navbar_ctx: NavbarCtx,
    page: PolicyPage,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/sign_in_policy_missing.html")]
struct MissingView {
    navbar_ctx: NavbarCtx,
    may_see_more_unlocked: bool,
}

pub(super) async fn load(
    visit: &Visit,
    uuid: Uuid,
) -> Result<(DirectorySignInPolicyDetail, OffsetDateTime), OperationError> {
    visit
        .state
        .qe_r_ref
        .handle_directory_sign_in_policy(visit.auth.clone(), visit.kopid.eventid, uuid)
        .await
}

/// The same answer for a policy that is not there and one that they can't see.
pub(super) async fn missing(visit: &Visit) -> Result<Response, Response> {
    let may_see_more_unlocked = load_all(visit).await?.may_see_more_unlocked;
    let navbar_ctx = visit.navbar(Page::SignInPolicies).await.say(|band| {
        band.text("There is no sign-in policy here that ")
            .strong("you can see")
    });
    let view = MissingView {
        navbar_ctx,
        may_see_more_unlocked,
    };
    Ok((StatusCode::NOT_FOUND, Extension(Explained), view).into_response())
}

pub(crate) async fn view(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Query(query): Query<ListQuery>,
) -> Result<Response, Response> {
    let (detail, now) = match load(&visit, uuid).await {
        Err(OperationError::NoMatchingEntries) if !visit.is_htmx => return missing(&visit).await,
        loaded => loaded.map_err(|err| visit.error(err))?,
    };
    let page = PolicyPage {
        detail,
        privileged: visit.privileged,
        done: query.done,
        now,
    };
    let navbar_ctx = visit
        .navbar(Page::SignInPolicy(page.name().to_string()))
        .await
        .say(|band| page.sentence(band));
    Ok(PolicyView { navbar_ctx, page }.into_response())
}

/// The reader decided on something else than what is there now.
pub(super) fn changed(uuid: &Uuid) -> Refusal {
    Refusal::new(
        StatusCode::CONFLICT,
        "Someone changed this policy in the meantime. Nothing was saved.",
    )
    .next("Look at the policy as it is now, and decide again.")
    .reopen(path_of(uuid))
}

/// Why a change was refused, if no field is the reason.
pub(super) fn refusal(err: &OperationError) -> Refusal {
    match err {
        // The server says what is wrong, after the name of the attribute.
        OperationError::InvalidAttribute(message) => Refusal::new(
            StatusCode::BAD_REQUEST,
            "The server doesn't take this policy. Nothing was saved.",
        )
        .next(capitalized(message)),
        err => Refusal::from_error(err),
    }
}

/// What the button of an action sends.
#[derive(Deserialize, Debug, Default)]
#[serde(default)]
pub(crate) struct ActionForm {
    /// The [`DirectorySignInPolicyDetail::seen`] of the page. Without it, nothing was seen.
    seen: String,
}

async fn act(
    visit: Visit,
    uuid: Uuid,
    seen: &str,
    change: SignInPolicyChange,
    place: &str,
) -> Response {
    // The server refuses it too, but can't say that only the confirmation is missing.
    if !visit.privileged {
        return visit.refuse_locked(place);
    }
    let then = match change {
        SignInPolicyChange::Delete => format!("{LIST}?done=deleted"),
        _ => format!("{}?done=saved", path_of(&uuid)),
    };
    let done = visit
        .state
        .qe_w_ref
        .handle_sign_in_policy_change(visit.auth.clone(), uuid, seen, change, visit.kopid.eventid)
        .await;
    match done {
        Ok(SignInPolicyChanged::Done) => go_to(then),
        Ok(SignInPolicyChanged::Conflict) => visit.refuse(place, changed(&uuid)),
        Err(err) => visit.refuse(place, refusal(&err)),
    }
}

/// From now on, it refuses sign-ins.
pub(crate) async fn enforce(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<ActionForm>,
) -> Response {
    let change = SignInPolicyChange::ReportOnly(false);
    act(visit, uuid, &form.seen, change, "enforce-refusal").await
}

/// From now on, it refuses nobody.
pub(crate) async fn report(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<ActionForm>,
) -> Response {
    let change = SignInPolicyChange::ReportOnly(true);
    act(visit, uuid, &form.seen, change, "report-refusal").await
}

pub(crate) async fn delete(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<ActionForm>,
) -> Response {
    let change = SignInPolicyChange::Delete;
    act(visit, uuid, &form.seen, change, "delete-refusal").await
}

#[cfg(test)]
#[path = "sign_in_policy_tests.rs"]
mod tests;
