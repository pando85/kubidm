#![allow(clippy::result_large_err)]
//! Kubidm: adding a sign-in policy, and changing what one asks for.
//!
//! A new one only reports, so it is added without a question. A change first says what it does,
//! because the policy may refuse sign-ins already. Nothing is saved before that.

use super::{
    access_rule::Step,
    length::{in_seconds, in_units, LengthField, Unit},
    shared::{capitalized, go_to, Refusal, TextField, Visit},
    sign_in_policy::{
        age_words, changed, credential_words, is_broken, load, missing, needs, path_of, refusal,
        warnings_of, LIST,
    },
};
use crate::https::views::{
    navbar::{NavbarCtx, Page},
    Urls,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Form, Path},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use kubidm_proto::{
    attribute::Attribute,
    internal::{OperationError, SchemaError},
};
use kubidmd_lib::{
    idm::signin_policy::{SourceNetwork, TimeWindow},
    prelude::Uuid,
    server::directory::{
        sign_in_policies::{
            DirectorySignInPolicyDetail, SignInPolicyChange, SignInPolicyChanged,
            SignInPolicySettings,
        },
        DirectoryRef,
    },
    value::CredentialType,
};
use serde::Deserialize;
use std::{collections::BTreeSet, str::FromStr};
use time::OffsetDateTime;

const PLACE: &str = "form-refusal";

/// For each field with a value on each line. Each sign-in to an app compares all of them.
const MOST_LINES: usize = 100;

/// The server takes a deleted group out of the policies that have it.
pub(super) const GROUPS_DELETED: &str =
    "If all these groups are deleted, the policy is for everyone.";

/// The weakest credential that is good enough.
#[derive(Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Minimum {
    #[default]
    None,
    Any,
    Mfa,
    Passkey,
    AttestedPasskey,
}

const MINIMUMS: [Minimum; 5] = [
    Minimum::None,
    Minimum::Any,
    Minimum::Mfa,
    Minimum::Passkey,
    Minimum::AttestedPasskey,
];

impl Minimum {
    /// A value that the server can't use becomes none, which the next step shows.
    fn of(minimum: Option<CredentialType>) -> Self {
        MINIMUMS
            .into_iter()
            .find(|choice| choice.credential() == minimum)
            .unwrap_or_default()
    }

    fn credential(self) -> Option<CredentialType> {
        match self {
            Minimum::None => None,
            Minimum::Any => Some(CredentialType::Any),
            Minimum::Mfa => Some(CredentialType::Mfa),
            Minimum::Passkey => Some(CredentialType::Passkey),
            Minimum::AttestedPasskey => Some(CredentialType::AttestedPasskey),
        }
    }

    fn value(self) -> &'static str {
        match self {
            Minimum::None => "none",
            Minimum::Any => "any",
            Minimum::Mfa => "mfa",
            Minimum::Passkey => "passkey",
            Minimum::AttestedPasskey => "attested_passkey",
        }
    }
}

#[derive(Deserialize, Debug, Default, Clone, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct PolicyForm {
    step: Step,
    /// The [`DirectorySignInPolicyDetail::seen`] of the page. A new policy has none.
    seen: String,
    name: String,
    description: String,
    /// Names, one on each line. The same for the others with more than one.
    clients: String,
    groups: String,
    minimum: Minimum,
    max_age: String,
    max_age_unit: Unit,
    networks: String,
    windows: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Name,
    Description,
    Clients,
    Groups,
    MaxAge,
    Networks,
    Windows,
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
    fn of(err: &OperationError, form: &PolicyForm) -> Option<Self> {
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
                    "This can't be the name of a policy. Use other characters.",
                ),
                (
                    Attribute::Description,
                    Field::Description,
                    "Enter a text without special characters.",
                ),
            ]
            .into_iter()
            .find(|(attr, ..)| attribute == attr.as_str())
            .map(|(_, field, words)| Problem::new(field, words)),
            _ => None,
        }
    }
}

fn entries(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_lowercase)
        .collect()
}

/// The same for a field of a form. `had` is how many of them the policy has now: what is there
/// already, maybe from the command line, can always be sent back.
fn entries_of(field: Field, text: &str, had: usize) -> Result<BTreeSet<String>, Problem> {
    let entries = entries(text);
    let most = MOST_LINES.max(had);
    if entries.len() > most {
        return Err(Problem::new(field, format!("Enter at most {most} lines.")));
    }
    Ok(entries)
}

fn on_lines<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    values.into_iter().collect::<Vec<_>>().join("\n")
}

/// The browser makes one line of a text.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A form without mistakes that can be seen without the server.
#[derive(Debug, PartialEq, Eq)]
struct Entered {
    settings: SignInPolicySettings,
    /// Names that the page did not have, to look up.
    clients: BTreeSet<String>,
    groups: BTreeSet<String>,
}

/// The entries with these names that the page already had, and the other names.
fn known(names: BTreeSet<String>, shown: &[DirectoryRef]) -> (BTreeSet<Uuid>, BTreeSet<String>) {
    let mut uuids = BTreeSet::new();
    let mut others = BTreeSet::new();
    for name in names {
        match shown.iter().find(|entry| entry.name == name) {
            Some(entry) => {
                uuids.insert(entry.uuid);
            }
            None => {
                others.insert(name);
            }
        }
    }
    (uuids, others)
}

impl PolicyForm {
    fn of(detail: &DirectorySignInPolicyDetail) -> Self {
        let policy = &detail.shown;
        let settings = &policy.settings;
        let names = |entries: &[DirectoryRef]| on_lines(entries.iter().map(|e| e.name.as_str()));
        let (max_age, max_age_unit) = settings.max_auth_age.map(in_units).unwrap_or_default();
        PolicyForm {
            step: Step::Check,
            seen: detail.seen.clone(),
            name: settings.name.clone(),
            description: one_line(settings.description.as_deref().unwrap_or_default()),
            clients: names(&policy.clients),
            groups: names(&policy.groups),
            minimum: Minimum::of(settings.minimum),
            max_age,
            max_age_unit,
            networks: on_lines(settings.networks.iter().map(String::as_str)),
            windows: on_lines(settings.windows.iter().map(String::as_str)),
        }
    }

    /// What was entered, for a new policy or for a change of `current`.
    fn entered(&self, current: Option<&DirectorySignInPolicyDetail>) -> Result<Entered, Problem> {
        let current = current.map(|detail| &detail.shown);
        let name = self.name.trim().to_lowercase();
        if name.is_empty() {
            return Err(Problem::new(Field::Name, "Enter a name."));
        }
        // The form can't show a text of many lines, so it must not change one.
        let description = match one_line(&self.description) {
            text if text.is_empty() => None,
            text => Some(text),
        };
        let description = current
            .and_then(|policy| policy.settings.description.clone())
            .filter(|old| description.as_ref() == Some(&one_line(old)))
            .or(description);

        let had = |list: fn(&SignInPolicySettings) -> usize| {
            current.map_or(0, |policy| list(&policy.settings))
        };
        let clients = entries_of(
            Field::Clients,
            &self.clients,
            had(|settings| settings.clients.len()),
        )?;
        if clients.is_empty() && current.is_none() {
            return Err(Problem::new(
                Field::Clients,
                "Enter at least one app. Without one, the policy does nothing.",
            ));
        }
        let (client_uuids, clients) = known(
            clients,
            current
                .map(|policy| policy.clients.as_slice())
                .unwrap_or_default(),
        );
        let (group_uuids, groups) = known(
            entries_of(
                Field::Groups,
                &self.groups,
                had(|settings| settings.groups.len()),
            )?,
            current
                .map(|policy| policy.groups.as_slice())
                .unwrap_or_default(),
        );

        let max_auth_age = match self.max_age.trim() {
            "" => None,
            number => Some(
                in_seconds(number, self.max_age_unit)
                    .map_err(|words| Problem::new(Field::MaxAge, words))?,
            ),
        };
        let networks = entries_of(
            Field::Networks,
            &self.networks,
            had(|settings| settings.networks.len()),
        )?;
        for network in &networks {
            SourceNetwork::from_str(network)
                .map_err(|words| Problem::new(Field::Networks, capitalized(&words)))?;
        }
        let windows = entries_of(
            Field::Windows,
            &self.windows,
            had(|settings| settings.windows.len()),
        )?;
        for window in &windows {
            TimeWindow::from_str(window)
                .map_err(|words| Problem::new(Field::Windows, capitalized(&words)))?;
        }
        Ok(Entered {
            settings: SignInPolicySettings {
                name,
                description,
                clients: client_uuids,
                groups: group_uuids,
                minimum: self.minimum.credential(),
                max_auth_age,
                networks,
                windows,
            },
            clients,
            groups,
        })
    }
}

/// A field that takes more than one value, for `admin/list_field.html`.
struct ListField<'a> {
    id: &'static str,
    label: &'static str,
    help: String,
    value: &'a str,
    error: Option<&'a str>,
}

/// The form, with what was wrong with it.
struct Draft {
    /// `None` for a new policy.
    policy: Option<Uuid>,
    form: PolicyForm,
    problem: Option<Problem>,
}

impl Draft {
    fn is_new(&self) -> bool {
        self.policy.is_none()
    }

    /// Where the form goes.
    fn target(&self) -> String {
        match &self.policy {
            Some(uuid) => format!("/ui/api/admin/sign_in_policy/{uuid}/edit"),
            None => "/ui/api/admin/sign_in_policy/create".to_string(),
        }
    }

    fn cancel(&self) -> String {
        self.policy
            .as_ref()
            .map_or_else(|| LIST.to_string(), path_of)
    }

    fn error(&self, field: Field) -> Option<&str> {
        self.problem
            .as_ref()
            .filter(|problem| problem.field == field)
            .map(|problem| problem.words.as_str())
    }

    fn text_fields(&self) -> [TextField<'_>; 2] {
        let name_error = self.error(Field::Name);
        let description_error = self.error(Field::Description);
        [
            TextField {
                id: "name",
                label: "Name",
                help: "Small letters, numbers, dots, dashes and underscores. It is in the log of the server when the policy refuses someone.",
                value: &self.form.name,
                required: true,
                literal: true,
                error: name_error,
                focus: name_error.is_some() || self.problem.is_none(),
            },
            TextField {
                id: "description",
                label: "Description (optional)",
                help: "For administrators: why the policy is there.",
                value: &self.form.description,
                required: false,
                literal: false,
                error: description_error,
                focus: description_error.is_some(),
            },
        ]
    }

    fn who_fields(&self) -> [ListField<'_>; 2] {
        [
            ListField {
                id: "clients",
                label: "Apps",
                help: "The client IDs of the OAuth2 clients, one on each line.".to_string(),
                value: &self.form.clients,
                error: self.error(Field::Clients),
            },
            ListField {
                id: "groups",
                label: "Groups (optional)",
                help: format!("One on each line. The policy is for their members, also for those of groups in them. Without a group, it is for everyone. {GROUPS_DELETED}"),
                value: &self.form.groups,
                error: self.error(Field::Groups),
            },
        ]
    }

    /// The choices, and whether each one is made.
    fn minimums(&self) -> Vec<(&'static str, &'static str, bool)> {
        MINIMUMS
            .into_iter()
            .map(|choice| {
                (
                    choice.value(),
                    credential_words(choice.credential()),
                    choice == self.form.minimum,
                )
            })
            .collect()
    }

    fn length_field(&self) -> LengthField<'_> {
        LengthField {
            id: "max_age",
            label: "Signed in at most this long ago (optional)",
            help: "Whoever signed in before that is asked to do it again.",
            number: &self.form.max_age,
            unit: self.form.max_age_unit,
            error: self.error(Field::MaxAge),
        }
    }

    fn where_fields(&self) -> [ListField<'_>; 2] {
        [
            ListField {
                id: "networks",
                label: "Networks (optional)",
                help: "One on each line, such as 10.0.0.0/8 or 2001:db8::/32. The server compares them with the address that it sees. Behind a proxy, that is the address of the proxy, unless http_client_address_info is set in the configuration of the server.".to_string(),
                value: &self.form.networks,
                error: self.error(Field::Networks),
            },
            ListField {
                id: "windows",
                label: "Times (optional)",
                help: "In UTC, one on each line, such as mon-fri 08:00-18:00. Without days, it is for every day. One of them is enough.".to_string(),
                value: &self.form.windows,
                error: self.error(Field::Windows),
            },
        ]
    }
}

/// A setting before and after a change.
#[derive(Debug, PartialEq, Eq)]
struct ChangedSetting {
    label: &'static str,
    after: String,
    before: String,
}

/// Whether a change makes a policy refuse more sign-ins, or fewer. Both are possible.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Effect {
    stricter: bool,
    looser: bool,
}

fn effect_of(before: &SignInPolicySettings, after: &SignInPolicySettings) -> Effect {
    // Without an app it does nothing, whatever it asks for. The same if it asks for nothing.
    let refuses_some = |settings: &SignInPolicySettings| {
        !settings.clients.is_empty() && !needs(settings).is_empty()
    };
    if !refuses_some(before) || !refuses_some(after) {
        return Effect {
            stricter: refuses_some(after),
            looser: refuses_some(before),
        };
    }
    // Without a group, it is for everyone.
    let covers = |all: &BTreeSet<Uuid>, some: &BTreeSet<Uuid>| {
        all.is_empty() || (!some.is_empty() && all.is_superset(some))
    };
    // Without a network or a time, all of them are fine.
    let allows = |all: &BTreeSet<String>, some: &BTreeSet<String>| {
        all.is_empty() || (!some.is_empty() && all.is_superset(some))
    };
    let age = |settings: &SignInPolicySettings| settings.max_auth_age.map_or(u64::MAX, u64::from);
    let is_repaired = is_broken(before);
    Effect {
        stricter: !before.clients.is_superset(&after.clients)
            || !covers(&before.groups, &after.groups)
            || (!is_repaired
                && (after.minimum > before.minimum
                    || age(after) < age(before)
                    || !allows(&after.networks, &before.networks)
                    || !allows(&after.windows, &before.windows))),
        looser: is_repaired
            || !after.clients.is_superset(&before.clients)
            || !covers(&after.groups, &before.groups)
            || after.minimum < before.minimum
            || age(after) > age(before)
            || !allows(&before.networks, &after.networks)
            || !allows(&before.windows, &after.windows),
    }
}

/// Whether a stricter policy is also for people who are signed in to its apps already. An app asks the
/// server again when a token ends. The server then checks the policies again, but it never looks at how
/// long ago they signed in, and at their network only if the app is a public client.
pub(super) fn signed_in_words(
    before: &SignInPolicySettings,
    after: &SignInPolicySettings,
) -> Option<&'static str> {
    let asked_again = |settings: &SignInPolicySettings| SignInPolicySettings {
        max_auth_age: None,
        ..settings.clone()
    };
    let (before, after) = (asked_again(before), asked_again(after));
    let in_every_app = |settings: &SignInPolicySettings| SignInPolicySettings {
        networks: BTreeSet::new(),
        ..settings.clone()
    };
    // A value that the server can't read refuses everyone, in every app.
    if is_broken(&after) || effect_of(&in_every_app(&before), &in_every_app(&after)).stricter {
        Some("People who are signed in to these apps already can lose access too, within about 15 minutes.")
    } else if effect_of(&before, &after).stricter {
        Some("In apps that are public clients (without a secret), people who are signed in already can lose access too, within about 15 minutes.")
    } else {
        None
    }
}

fn changed_settings(
    detail: &DirectorySignInPolicyDetail,
    after: &SignInPolicySettings,
    form: &PolicyForm,
) -> Vec<ChangedSetting> {
    let policy = &detail.shown;
    let before = &policy.settings;
    let listed = |values: &BTreeSet<String>, none: &str| match values.len() {
        0 => none.to_string(),
        _ => values.iter().cloned().collect::<Vec<_>>().join(", "),
    };
    let names = |entries: &[DirectoryRef]| -> BTreeSet<String> {
        entries.iter().map(|entry| entry.name.clone()).collect()
    };
    let text = |text: &Option<String>| text.clone().unwrap_or_else(|| "None".to_string());
    let (any_network, any_time) = ("Any network", "Any time");
    [
        (
            before.name != after.name,
            "Name",
            before.name.clone(),
            after.name.clone(),
        ),
        (
            before.description != after.description,
            "Description",
            text(&before.description),
            text(&after.description),
        ),
        (
            before.clients != after.clients,
            "Apps",
            listed(&names(&policy.clients), "None"),
            listed(&entries(&form.clients), "None"),
        ),
        (
            before.groups != after.groups,
            "For",
            listed(&names(&policy.groups), "Everyone"),
            listed(&entries(&form.groups), "Everyone"),
        ),
        (
            before.minimum != after.minimum,
            "Credential",
            credential_words(before.minimum).to_string(),
            credential_words(after.minimum).to_string(),
        ),
        (
            before.max_auth_age != after.max_auth_age,
            "Signed in",
            age_words(before.max_auth_age),
            age_words(after.max_auth_age),
        ),
        (
            before.networks != after.networks,
            "From",
            listed(&before.networks, any_network),
            listed(&after.networks, any_network),
        ),
        (
            before.windows != after.windows,
            "At (UTC)",
            listed(&before.windows, any_time),
            listed(&after.windows, any_time),
        ),
    ]
    .into_iter()
    .filter(|(is_changed, ..)| *is_changed)
    .map(|(_, label, before, after)| ChangedSetting {
        label,
        after,
        before,
    })
    .collect()
}

/// What a change does, before it is saved.
struct Check {
    uuid: Uuid,
    form: PolicyForm,
    lines: Vec<ChangedSetting>,
    effect: &'static str,
    /// Who can't sign in any more.
    warnings: Vec<String>,
    notes: Vec<&'static str>,
}

impl Check {
    /// `None` if the policy already is like this.
    fn new(
        detail: &DirectorySignInPolicyDetail,
        after: &SignInPolicySettings,
        form: PolicyForm,
        now: OffsetDateTime,
    ) -> Option<Self> {
        let policy = &detail.shown;
        let lines = changed_settings(detail, after, &form);
        if lines.is_empty() {
            return None;
        }
        let Effect { stricter, looser } = effect_of(&policy.settings, after);
        let mut warnings = Vec::new();
        let mut notes = Vec::new();
        let effect = if policy.report_only {
            notes.push("After you save, look again at what it reports before you enforce it.");
            "The policy only reports, so this refuses nobody."
        } else {
            if stricter {
                warnings = warnings_of(after, detail, now);
                notes.extend(signed_in_words(&policy.settings, after));
                notes.push("You can take this back here at any time: a policy is never about signing in to this server itself.");
            }
            match (stricter, looser) {
                (true, false) => "The policy refuses more sign-ins than now.",
                (false, true) => {
                    "The policy refuses fewer sign-ins than now. Other policies can still refuse them."
                }
                (true, true) => {
                    "The policy gets stricter in one way, and less strict in another. Look at each line."
                }
                (false, false) => "This makes no difference to who can sign in.",
            }
        };
        if after.clients.is_empty() {
            notes.push("Without an app, the policy does nothing.");
        } else if needs(after).is_empty() {
            notes.push("The policy asks for nothing, so it does nothing.");
        }
        Some(Check {
            uuid: policy.uuid,
            form,
            lines,
            effect,
            warnings,
            notes,
        })
    }

    /// What the form with the button to save sends.
    fn values(&self) -> [(&'static str, &str); 10] {
        let form = &self.form;
        [
            ("seen", form.seen.as_str()),
            ("name", form.name.as_str()),
            ("description", form.description.as_str()),
            ("clients", form.clients.as_str()),
            ("groups", form.groups.as_str()),
            ("minimum", form.minimum.value()),
            ("max_age", form.max_age.as_str()),
            ("max_age_unit", form.max_age_unit.words()),
            ("networks", form.networks.as_str()),
            ("windows", form.windows.as_str()),
        ]
    }
}

/// The page with the form, for a new policy and for a change.
#[derive(Template, WebTemplate)]
#[template(path = "admin/sign_in_policy_edit.html")]
struct FormPageView {
    navbar_ctx: NavbarCtx,
    /// The last part of the breadcrumb.
    title: &'static str,
    /// The policy and its page. A new one has none.
    policy: Option<(String, String)>,
    /// The account has the right, maybe only after confirming that it is them.
    is_allowed: bool,
    can_write: bool,
    draft: Draft,
}

/// The form alone, after an error in it.
#[derive(Template, WebTemplate)]
#[template(path = "admin/sign_in_policy_form.html")]
struct FormView {
    draft: Draft,
}

/// In place of the form.
#[derive(Template, WebTemplate)]
#[template(path = "admin/sign_in_policy_check.html")]
struct CheckView {
    check: Check,
}

async fn new_with(visit: Visit, form: PolicyForm) -> Result<Response, Response> {
    let may_create = visit
        .state
        .qe_r_ref
        .handle_directory_sign_in_policies(visit.auth.clone(), visit.kopid.eventid, None)
        .await
        .map_err(|err| visit.error(err))?
        .may_create;
    let title = "Add a sign-in policy";
    let navbar_ctx = visit
        .navbar(Page::SignInPolicy(title.to_string()))
        .await
        .say(|band| {
            band.text("Add a ")
                .strong("new sign-in policy")
                .note("It only reports at first, and refuses nobody.")
        });
    Ok(FormPageView {
        navbar_ctx,
        title: "Add",
        policy: None,
        is_allowed: may_create,
        can_write: visit.privileged,
        draft: Draft {
            policy: None,
            form,
            problem: None,
        },
    }
    .into_response())
}

pub(crate) async fn new(visit: Visit) -> Result<Response, Response> {
    new_with(visit, PolicyForm::default()).await
}

/// With the app filled in. The server looks it up when the form is sent.
pub(crate) async fn new_for_client(
    visit: Visit,
    Path(client_name): Path<String>,
) -> Result<Response, Response> {
    let form = PolicyForm {
        clients: client_name,
        ..PolicyForm::default()
    };
    new_with(visit, form).await
}

pub(crate) async fn edit(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    let detail = match load(&visit, uuid).await {
        Err(OperationError::NoMatchingEntries) if !visit.is_htmx => return missing(&visit).await,
        loaded => loaded.map_err(|err| visit.error(err))?.0,
    };
    let name = detail.shown.settings.name.clone();
    let navbar_ctx = visit
        .navbar(Page::SignInPolicy(name.clone()))
        .await
        .say(|band| {
            band.text("Change ")
                .strong(name.clone())
                .note("The next step says what your change does. Nothing is saved before that.")
        });
    Ok(FormPageView {
        navbar_ctx,
        title: "Change",
        policy: Some((name, path_of(&uuid))),
        is_allowed: detail.may_change,
        can_write: visit.privileged && detail.change_now,
        draft: Draft {
            policy: Some(uuid),
            form: PolicyForm::of(&detail),
            problem: None,
        },
    }
    .into_response())
}

fn again(policy: Option<Uuid>, form: PolicyForm, problem: Option<Problem>) -> Response {
    FormView {
        draft: Draft {
            policy,
            form,
            problem,
        },
    }
    .into_response()
}

/// The settings of the form, with the entries behind the names that the page did not have.
async fn settings_of(
    visit: &Visit,
    form: &PolicyForm,
    current: Option<&DirectorySignInPolicyDetail>,
) -> Result<Result<SignInPolicySettings, Problem>, OperationError> {
    let Entered {
        mut settings,
        clients,
        groups,
    } = match form.entered(current) {
        Ok(entered) => entered,
        Err(problem) => return Ok(Err(problem)),
    };
    if clients.is_empty() && groups.is_empty() {
        return Ok(Ok(settings));
    }
    let found = visit
        .state
        .qe_r_ref
        .handle_directory_sign_in_policy_names(
            visit.auth.clone(),
            visit.kopid.eventid,
            current.map(|detail| detail.shown.uuid),
            &clients,
            &groups,
        )
        .await?;
    if !found.unknown_clients.is_empty() {
        let names = found.unknown_clients.join(", ");
        return Ok(Err(Problem::new(
            Field::Clients,
            format!("No OAuth2 client has this name: {names}"),
        )));
    }
    if !found.unknown_groups.is_empty() {
        let names = found.unknown_groups.join(", ");
        return Ok(Err(Problem::new(
            Field::Groups,
            format!("No group has this name: {names}"),
        )));
    }
    settings.clients.extend(found.clients);
    settings.groups.extend(found.groups);
    Ok(Ok(settings))
}

fn create_refusal(err: &OperationError) -> Refusal {
    match err {
        OperationError::AccessDenied => Refusal::new(
            StatusCode::FORBIDDEN,
            "Your account doesn't have the right to add this sign-in policy.",
        )
        .unlock_or_ask(),
        err => refusal(err),
    }
}

pub(crate) async fn create(visit: Visit, Form(form): Form<PolicyForm>) -> Response {
    if !visit.privileged {
        return visit.refuse_locked_form(PLACE);
    }
    let settings = match settings_of(&visit, &form, None).await {
        Ok(Ok(settings)) => settings,
        Ok(Err(problem)) => return again(None, form, Some(problem)),
        Err(err) => return visit.refuse(PLACE, create_refusal(&err)),
    };
    let created = visit
        .state
        .qe_w_ref
        .handle_sign_in_policy_create(visit.auth.clone(), settings, visit.kopid.eventid)
        .await;
    match created {
        Ok(uuid) => go_to(format!("{}?done=added", path_of(&uuid))),
        Err(err) => match Problem::of(&err, &form) {
            Some(problem) => again(None, form, Some(problem)),
            None => visit.refuse(PLACE, create_refusal(&err)),
        },
    }
}

/// Check the form, and save it if that is the step.
pub(crate) async fn save(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<PolicyForm>,
) -> Response {
    // The server refuses it too, but can't say that only the confirmation is missing.
    if !visit.privileged {
        return visit.refuse_locked_form(PLACE);
    }
    let (detail, now) = match load(&visit, uuid).await {
        Ok(loaded) => loaded,
        Err(err) => return visit.refuse(PLACE, Refusal::from_error(&err)),
    };
    if !detail.change_now {
        return visit.refuse(PLACE, Refusal::from_error(&OperationError::AccessDenied));
    }
    if detail.seen != form.seen {
        return visit.refuse(PLACE, changed(&uuid));
    }
    if form.step == Step::Back {
        return again(Some(uuid), form, None);
    }
    let settings = match settings_of(&visit, &form, Some(&detail)).await {
        Ok(Ok(settings)) => settings,
        Ok(Err(problem)) => return again(Some(uuid), form, Some(problem)),
        Err(err) => return visit.refuse(PLACE, refusal(&err)),
    };
    if form.step != Step::Save {
        return match Check::new(&detail, &settings, form, now) {
            Some(check) => CheckView { check }.into_response(),
            None => visit.refuse(
                PLACE,
                Refusal::new(StatusCode::BAD_REQUEST, "There is nothing to save.")
                    .next("The policy already is like this."),
            ),
        };
    }
    let saved = visit
        .state
        .qe_w_ref
        .handle_sign_in_policy_change(
            visit.auth.clone(),
            uuid,
            &form.seen,
            SignInPolicyChange::Settings(Box::new(settings)),
            visit.kopid.eventid,
        )
        .await;
    match saved {
        Ok(SignInPolicyChanged::Done) => go_to(format!("{}?done=saved", path_of(&uuid))),
        Ok(SignInPolicyChanged::Conflict) => visit.refuse(PLACE, changed(&uuid)),
        Err(err) => match Problem::of(&err, &form) {
            Some(problem) => again(Some(uuid), form, Some(problem)),
            None => visit.refuse(PLACE, refusal(&err)),
        },
    }
}

#[cfg(test)]
#[path = "sign_in_policy_form_tests.rs"]
mod tests;
