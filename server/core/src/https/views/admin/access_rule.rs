#![allow(clippy::result_large_err)]
//! Kubidm: the list of access rules (access control profiles), and the page of one: who may do what,
//! and the conditions that limit when it applies.
//!
//! Only the conditions can be changed here. A wrong one can lock people out, and one that gets lost
//! gives more access. So the page first says what a change does, and only then offers to save it, and
//! a rule that somebody changed in the meantime stays as it is. The checks are those of the command
//! line tool, see [`kubidm_proto::access_rule`], and the server has the last word.

use super::length::{in_seconds, in_units, LengthField, Unit};
use super::oauth2::duration_words;
use super::shared::{count, go_to, link_of, Done, ListQuery, Refusal, Visit};
use crate::{
    actors::directory::DirectoryAccessRules,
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
use kubidm_proto::{
    access_rule::{AccessRule, AccessRuleConditionError, AccessRuleConditions, AccessRuleState},
    attribute::Attribute,
    internal::{Filter, ModifyRequest, OperationError},
};
use kubidmd_lib::{
    constants::{
        EntryClass, UUID_DOMAIN_INFO, UUID_IDM_ALL_ACCOUNTS, UUID_IDM_ALL_PERSONS,
        UUID_IDM_HIGH_PRIVILEGE, UUID_SYSTEM_CONFIG,
    },
    prelude::Uuid,
    server::directory::{
        access_rules::{
            AccessRuleChanged, DirectoryAccessRule, DirectoryAccessRuleDetail,
            DirectoryAccessRuleList,
        },
        DirectoryRef,
    },
};
use serde::Deserialize;
use std::collections::BTreeSet;
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

/// More names than this are behind a click.
const NAMES_SHOWN: usize = 6;

pub(super) fn path_of(uuid: &Uuid) -> String {
    format!("/ui/admin/access_rule/{uuid}/view")
}

/// A time of a condition. [`at`] leaves out the seconds, which decide here.
fn moment(time: OffsetDateTime) -> String {
    let utc = time.checked_to_offset(UtcOffset::UTC).unwrap_or(time);
    if utc.second() == 0 {
        return at(utc);
    }
    format!(
        "{} {} {}, {:02}:{:02}:{:02} UTC",
        utc.day(),
        utc.month(),
        utc.year(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

/// Whether the rule gives something now.
fn state_label(rule: &AccessRule, now: OffsetDateTime) -> Label {
    match rule.state_at(now) {
        AccessRuleState::Applies => Label::new("ok", "Applies"),
        AccessRuleState::Disabled => Label::new("off", "Switched off"),
        AccessRuleState::NotYet(from) => Label::new("wait", format!("Starts {}", moment(from))),
        AccessRuleState::Ended(until) => Label::new("off", format!("Ended {}", moment(until))),
        AccessRuleState::Never => Label::new("bad", "Never applies"),
    }
}

fn confirm_words(conditions: &AccessRuleConditions) -> Option<String> {
    match (conditions.require_reauth, conditions.reauth_max_age) {
        (_, Some(age)) => Some(format!("At most {} ago", duration_words(age))),
        (true, None) => Some("Session must be unlocked".to_string()),
        (false, None) => None,
    }
}

/// The kind of entry, as the other pages call it.
fn kind_words(class: &str) -> Option<&'static str> {
    [
        (EntryClass::Person, "people"),
        (EntryClass::ServiceAccount, "service accounts"),
        (EntryClass::Account, "accounts"),
        (EntryClass::DynGroup, "groups with a rule"),
        (EntryClass::Group, "groups"),
        (EntryClass::OAuth2ResourceServer, "OAuth2 clients"),
        (EntryClass::AccessControlProfile, "access rules"),
        (EntryClass::ScimProvisioningTarget, "SCIM targets"),
        (EntryClass::SignInPolicy, "sign-in policies"),
        (EntryClass::SyncAccount, "sync connections"),
        (EntryClass::Recycled, "deleted entries"),
    ]
    .into_iter()
    .find(|(known, _)| known.as_ref() == class)
    .map(|(_, words)| words)
}

/// What a filter of a rule asks for, as far as there are words for it.
#[derive(Default)]
struct Target<'a> {
    classes: BTreeSet<&'a str>,
    /// Any of these classes.
    either: BTreeSet<&'a str>,
    everything: bool,
    own: bool,
    /// Only those with high privileges, or only those without.
    high_privilege: Option<bool>,
    single: Option<&'static str>,
}

impl<'a> Target<'a> {
    /// `None` if there is a part without words. A sentence that leaves it out would be wrong.
    fn read(&mut self, filter: &'a Filter) -> Option<()> {
        match filter {
            Filter::And(terms) => terms.iter().try_for_each(|term| self.read(term)),
            Filter::SelfUuid => {
                self.own = true;
                Some(())
            }
            Filter::Pres(attr) if *attr == Attribute::Class.as_str() => {
                self.everything = true;
                Some(())
            }
            Filter::Eq(attr, class) if *attr == Attribute::Class.as_str() => {
                self.classes.insert(class);
                Some(())
            }
            filter if is_high_privilege(filter) => {
                self.high_privilege = Some(true);
                Some(())
            }
            Filter::Eq(attr, uuid) if *attr == Attribute::Uuid.as_str() => {
                let uuid = Uuid::parse_str(uuid).ok()?;
                self.single = [
                    (UUID_DOMAIN_INFO, "the settings of this site"),
                    (UUID_SYSTEM_CONFIG, "the settings of the system"),
                ]
                .into_iter()
                .find(|(known, _)| *known == uuid)
                .map(|(_, words)| words);
                self.single.map(|_| ())
            }
            Filter::Or(terms) if self.either.is_empty() => {
                for term in terms {
                    match term {
                        Filter::Eq(attr, class) if *attr == Attribute::Class.as_str() => {
                            self.either.insert(class);
                        }
                        _ => return None,
                    }
                }
                Some(())
            }
            Filter::AndNot(not) => self.leave_out(not),
            _ => None,
        }
    }

    fn leave_out(&mut self, filter: &Filter) -> Option<()> {
        match filter {
            Filter::Or(terms) => terms.iter().try_for_each(|term| self.leave_out(term)),
            filter if is_high_privilege(filter) => {
                self.high_privilege = Some(false);
                Some(())
            }
            // The other pages don't show these either.
            Filter::Eq(attr, class) if *attr == Attribute::Class.as_str() => [
                EntryClass::Recycled,
                EntryClass::Tombstone,
                EntryClass::AccessControlTargetDelegatedScope,
            ]
            .into_iter()
            .any(|known| known.as_ref() == class)
            .then_some(()),
            _ => None,
        }
    }

    fn words(mut self) -> Option<String> {
        // People and service accounts are accounts too.
        if self.classes.len() > 1 {
            self.classes.remove(EntryClass::Account.as_ref());
        }
        let parts = [
            !self.classes.is_empty(),
            !self.either.is_empty(),
            self.everything,
            self.single.is_some(),
        ];
        let kinds = match (self.own, parts.iter().filter(|part| **part).count()) {
            (true, _) if self.either.is_empty() && self.single.is_none() => {
                // Everyone has one account at most.
                return self
                    .high_privilege
                    .is_none()
                    .then(|| "their own account".to_string());
            }
            (false, 1) if self.everything => "all entries".to_string(),
            (false, 1) => match self.single {
                Some(words) => words.to_string(),
                None => {
                    if self.classes.len() > 1 {
                        return None;
                    }
                    self.classes
                        .iter()
                        .chain(&self.either)
                        .map(|class| kind_words(class))
                        .collect::<Option<Vec<_>>>()?
                        .join(" and ")
                }
            },
            _ => return None,
        };
        Some(match self.high_privilege {
            Some(true) => format!("{kinds} with high privileges"),
            Some(false) => format!("{kinds}, but not those with high privileges"),
            None => kinds,
        })
    }
}

fn is_high_privilege(filter: &Filter) -> bool {
    matches!(filter, Filter::Eq(attr, group)
        if *attr == Attribute::MemberOf.as_str()
            && Uuid::parse_str(group).is_ok_and(|group| group == UUID_IDM_HIGH_PRIVILEGE))
}

/// What a rule is about, or `None` if only its filter can say that.
fn target_words(filter: &str) -> Option<String> {
    let filter: Filter = serde_json::from_str(filter).ok()?;
    let mut target = Target::default();
    target.read(&filter)?;
    target.words()
}

/// One thing that a rule lets its people do.
#[derive(Debug, PartialEq, Eq)]
struct Right {
    label: &'static str,
    /// The attributes or classes, by name.
    names: Vec<String>,
    /// What the names are, "attributes".
    unit: (&'static str, &'static str),
    note: Option<&'static str>,
}

impl Right {
    fn attributes(label: &'static str, names: &[String]) -> Self {
        Self::new(label, names, ("attribute", "attributes"))
    }

    fn classes(label: &'static str, names: &[String]) -> Self {
        Self::new(label, names, ("class", "classes"))
    }

    fn new(label: &'static str, names: &[String], unit: (&'static str, &'static str)) -> Self {
        let mut names = names.to_vec();
        names.sort_unstable();
        Right {
            label,
            names,
            unit,
            note: None,
        }
    }

    fn is_long(&self) -> bool {
        self.names.len() > NAMES_SHOWN
    }

    fn count(&self) -> String {
        count(self.names.len(), self.unit.0, self.unit.1)
    }

    fn listed(&self) -> String {
        self.names.join(", ")
    }
}

/// What the rule lets its people do, in the order of the page.
fn rights_of(rule: &AccessRule) -> Vec<Right> {
    let grants = &rule.grants;
    let mut rights = Vec::new();
    rights.extend(
        grants
            .read
            .as_ref()
            .map(|names| Right::attributes("Read", names)),
    );
    if let Some(modify) = &grants.modify {
        rights.push(Right::attributes("Add values", &modify.add_attributes));
        rights.push(Right::attributes(
            "Remove values",
            &modify.remove_attributes,
        ));
        let has_class = modify
            .add_attributes
            .iter()
            .chain(&modify.remove_attributes)
            .any(|attr| attr == Attribute::Class.as_str());
        if !modify.classes.is_empty() {
            rights.push(Right::classes("Add or remove classes", &modify.classes));
        } else if has_class {
            // It has separate lists, which the administrators of access rules can't read.
            rights.push(Right {
                note: Some("Which classes is not shown to you."),
                ..Right::classes("Add or remove classes", &[])
            });
        }
    }
    if let Some(create) = &grants.create {
        rights.push(Right::classes("Create entries of", &create.classes));
        rights.push(Right::attributes("Create them with", &create.attributes));
    }
    if grants.delete {
        rights.push(Right {
            note: Some("These entries, as a whole."),
            ..Right::attributes("Delete", &[])
        });
    }
    // An empty list gives nothing.
    rights.retain(|right| !right.names.is_empty() || right.note.is_some());
    rights
}

/// A rule in the list.
struct Row {
    /// Missing if the page can't show the rule.
    path: Option<String>,
    name: String,
    who: String,
    state: Label,
    conditions: Vec<String>,
}

impl Row {
    fn new(shown: &DirectoryAccessRule, now: OffsetDateTime) -> Self {
        let rule = &shown.rule;
        let mut who: Vec<_> = shown
            .receivers
            .iter()
            .map(|group| group.name.clone())
            .collect();
        if rule.receiver_entry_managers {
            who.push("whoever manages the entry".to_string());
        }
        if who.is_empty() {
            who.push("nobody".to_string());
        }
        let conditions = &rule.conditions;
        let state = rule.state_at(now);
        // The state says it if it has not started, or has ended.
        let starts = matches!(state, AccessRuleState::NotYet(_));
        let has_ended = matches!(state, AccessRuleState::Ended(_));
        let words = [
            confirm_words(conditions).map(|words| format!("Confirm: {}", words.to_lowercase())),
            conditions
                .from
                .filter(|_| !starts)
                .map(|from| format!("From {}", moment(from))),
            conditions
                .until
                .filter(|_| !has_ended)
                .map(|until| format!("Until {}", moment(until))),
        ];
        Row {
            path: Some(path_of(&rule.uuid)),
            name: rule.name.clone(),
            who: who.join(", "),
            state: state_label(rule, now),
            conditions: words.into_iter().flatten().collect(),
        }
    }

    fn unreadable(name: &str) -> Self {
        Row {
            path: None,
            name: name.to_string(),
            who: "not shown".to_string(),
            state: Label::new("unknown", "Not readable"),
            conditions: vec![
                "The server can't read a value of this rule. Its log says which one.".to_string(),
            ],
        }
    }
}

/// The search looks at the name, the description and the groups.
fn matches(shown: &DirectoryAccessRule, query: &str) -> bool {
    let query = query.to_lowercase();
    let has = |text: &str| text.to_lowercase().contains(&query);
    has(&shown.rule.name)
        || shown.rule.description.as_deref().is_some_and(has)
        || shown.receivers.iter().any(|group| has(&group.name))
}

fn list_sentence(band: Band, all: &DirectoryAccessRuleList) -> Band {
    let limited = all
        .rules
        .iter()
        .filter(|shown| !shown.rule.conditions.is_empty())
        .count();
    let band = match all.rules.len() + all.unreadable.len() {
        0 => return band.text("You can see ").strong("no access rules"),
        1 => band.strong("1 access rule").text(" says who may do what"),
        rules => band
            .strong(format!("{rules} access rules"))
            .text(" say who may do what"),
    };
    match (all.unreadable.len(), limited) {
        (0, 0) => band.note("None of them has conditions."),
        (0, 1) => band.note("One of them has conditions."),
        (0, some) => band.note(format!("{some} of them have conditions.")),
        (1, _) => band.note("The server can't read one of them."),
        (some, _) => band.note(format!("The server can't read {some} of them.")),
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/access_rules.html")]
struct RulesView {
    navbar_ctx: NavbarCtx,
    rows: Vec<Row>,
    query: String,
    may_see_more_unlocked: bool,
}

/// The rows for a search. Those that can't be read are first, as someone has to look at them. Then
/// those with conditions: nobody set the others up here.
fn rows_of(all: &DirectoryAccessRuleList, query: &str, now: OffsetDateTime) -> Vec<Row> {
    let mut found: Vec<_> = all
        .rules
        .iter()
        .filter(|rule| matches(rule, query))
        .collect();
    found.sort_by_key(|shown| shown.rule.conditions.is_empty());
    let query = query.to_lowercase();
    all.unreadable
        .iter()
        .filter(|name| name.to_lowercase().contains(&query))
        .map(|name| Row::unreadable(name))
        .chain(found.into_iter().map(|rule| Row::new(rule, now)))
        .collect()
}

pub(crate) async fn list(
    visit: Visit,
    Query(query): Query<ListQuery>,
) -> Result<Response, Response> {
    let DirectoryAccessRules {
        list,
        may_see_more_unlocked,
        now,
    } = visit
        .state
        .qe_r_ref
        .handle_directory_access_rules(visit.auth.clone(), visit.kopid.eventid)
        .await
        .map_err(|err| visit.error(err))?;
    let query = query.q.trim().to_string();
    let navbar_ctx = visit
        .navbar(Page::AccessRules)
        .await
        .say(|band| list_sentence(band, &list));
    Ok(RulesView {
        navbar_ctx,
        rows: rows_of(&list, &query, now),
        query,
        may_see_more_unlocked,
    }
    .into_response())
}

/// What the button of a form with a preview asks for.
#[derive(Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Step {
    /// Say what it would do. Nothing is saved.
    #[default]
    Check,
    Save,
    /// Show the form again, with what was entered.
    Back,
}

/// Whether people have to confirm that it is them.
#[derive(Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Confirm {
    #[default]
    No,
    Session,
    Recent,
}

impl Confirm {
    /// For the browser.
    fn value(self) -> &'static str {
        match self {
            Confirm::No => "no",
            Confirm::Session => "session",
            Confirm::Recent => "recent",
        }
    }
}

/// The conditions as the browser sends them.
#[derive(Deserialize, Debug, Default, Clone, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct ConditionsForm {
    step: Step,
    /// The [`DirectoryAccessRuleDetail::seen`] of the page. Without it, nothing was seen.
    seen: String,
    confirm: Confirm,
    max_age: String,
    max_age_unit: Unit,
    /// In UTC, as the field for a time has it: `2027-01-31T09:00`.
    from: String,
    until: String,
}

/// A time for a field of the browser, which knows no time zone.
fn field_time(time: OffsetDateTime) -> String {
    let utc = time.checked_to_offset(UtcOffset::UTC).unwrap_or(time);
    let minutes = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute()
    );
    match utc.second() {
        0 => minutes,
        second => format!("{minutes}:{second:02}"),
    }
}

/// The time that somebody entered. `current` stays exactly as it is if they didn't touch it: the field
/// can't show a part of a second.
fn entered_time(
    text: &str,
    current: Option<OffsetDateTime>,
) -> Result<Option<OffsetDateTime>, &'static str> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if let Some(current) = current.filter(|current| field_time(*current) == text) {
        return Ok(Some(current));
    }
    // A browser without such a field takes any text.
    let mut full = text.replace(' ', "T");
    if full.matches(':').count() == 1 {
        full.push_str(":00");
    }
    full.push('Z');
    OffsetDateTime::parse(&full, &Rfc3339)
        .map(Some)
        .map_err(|_| "Enter a date and a time, such as 2027-01-31 09:00.")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    MaxAge,
    From,
    Until,
}

/// What is wrong with a field.
#[derive(Debug, Clone, PartialEq, Eq)]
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

    /// `None` if it is not about a field.
    fn of(err: AccessRuleConditionError) -> Option<Self> {
        let (field, words) = match err {
            AccessRuleConditionError::ZeroMaxAge => {
                (Field::MaxAge, "Nobody can ever meet 0. Enter 1 or more.")
            }
            AccessRuleConditionError::EmptyWindow => (
                Field::Until,
                "The end has to be after the start. Otherwise the rule never applies.",
            ),
            AccessRuleConditionError::AlreadyEnded => (
                Field::Until,
                "This time has passed, so the rule would never apply again.",
            ),
            AccessRuleConditionError::TimeOutOfRange => {
                (Field::Until, "The server can't store these times.")
            }
            AccessRuleConditionError::ProtectedRule => return None,
        };
        Some(Problem::new(field, words))
    }
}

impl ConditionsForm {
    fn of(conditions: &AccessRuleConditions, seen: String) -> Self {
        let (max_age, max_age_unit) = conditions.reauth_max_age.map(in_units).unwrap_or_default();
        let time = |time: Option<OffsetDateTime>| time.map(field_time).unwrap_or_default();
        ConditionsForm {
            step: Step::Check,
            seen,
            confirm: match (conditions.require_reauth, conditions.reauth_max_age) {
                (_, Some(_)) => Confirm::Recent,
                (true, None) => Confirm::Session,
                (false, None) => Confirm::No,
            },
            max_age,
            max_age_unit,
            from: time(conditions.from),
            until: time(conditions.until),
        }
    }

    /// The conditions that a rule with `current` ones would have.
    fn conditions(&self, current: &AccessRuleConditions) -> Result<AccessRuleConditions, Problem> {
        let (require_reauth, reauth_max_age) = match self.confirm {
            Confirm::No => (false, None),
            Confirm::Session => (true, None),
            Confirm::Recent => {
                let seconds = in_seconds(&self.max_age, self.max_age_unit)
                    .map_err(|words| Problem::new(Field::MaxAge, words))?;
                // The other one makes no difference next to it, so it stays as it is.
                (current.require_reauth, Some(seconds))
            }
        };
        Ok(AccessRuleConditions {
            require_reauth,
            reauth_max_age,
            from: entered_time(&self.from, current.from)
                .map_err(|words| Problem::new(Field::From, words))?,
            until: entered_time(&self.until, current.until)
                .map_err(|words| Problem::new(Field::Until, words))?,
        })
    }
}

/// A field for a time.
struct TimeField<'a> {
    id: &'static str,
    label: &'static str,
    help: &'static str,
    value: &'a str,
    error: Option<&'a str>,
}

impl TimeField<'_> {
    /// Without this, the browser refuses a value with seconds.
    fn has_seconds(&self) -> bool {
        self.value.matches(':').count() > 1
    }
}

/// The form, with what was wrong with it.
struct Draft {
    uuid: Uuid,
    form: ConditionsForm,
    problem: Option<Problem>,
}

impl Draft {
    fn error(&self, field: Field) -> Option<&str> {
        self.problem
            .as_ref()
            .filter(|problem| problem.field == field)
            .map(|problem| problem.words.as_str())
    }

    /// The choices, and whether each one is made.
    fn confirm_choices(&self) -> Vec<(&'static str, &'static str, &'static str, bool)> {
        [
            (
                Confirm::No,
                "No",
                "The rule applies to every session.",
            ),
            (
                Confirm::Session,
                "Yes, the session must be unlocked",
                "As for most changes. The rule applies while the session is unlocked.",
            ),
            (
                Confirm::Recent,
                "Yes, and not long ago",
                "They confirm again after the time below. API tokens, LDAP and people who signed in through another identity provider can't, so the rule never applies to them.",
            ),
        ]
        .into_iter()
        .map(|(confirm, label, help)| (confirm.value(), label, help, confirm == self.form.confirm))
        .collect()
    }

    fn length_field(&self) -> LengthField<'_> {
        LengthField {
            id: "max_age",
            label: "At most this long ago",
            help: "Only for the last choice above.",
            number: &self.form.max_age,
            unit: self.form.max_age_unit,
            error: self.error(Field::MaxAge),
        }
    }

    fn time_fields(&self) -> [TimeField<'_>; 2] {
        [
            TimeField {
                id: "from",
                label: "From (optional)",
                help: "In UTC. Before this, the rule gives nothing.",
                value: &self.form.from,
                error: self.error(Field::From),
            },
            TimeField {
                id: "until",
                label: "Until (optional)",
                help: "In UTC. From then on, the rule gives nothing.",
                value: &self.form.until,
                error: self.error(Field::Until),
            },
        ]
    }
}

/// A condition before and after a change.
#[derive(Debug, PartialEq, Eq)]
struct Line {
    label: &'static str,
    after: String,
    /// Only if it is different.
    before: Option<String>,
}

/// What a change does, before it is saved.
struct Check {
    uuid: Uuid,
    form: ConditionsForm,
    lines: [Line; 3],
    effect: &'static str,
    /// What can stop to work, or what makes the effect smaller than it looks.
    warnings: Vec<String>,
    notes: Vec<String>,
}

fn lines_of(before: &AccessRuleConditions, after: &AccessRuleConditions) -> [Line; 3] {
    let line = |label, words: &dyn Fn(&AccessRuleConditions) -> String| {
        let (before, after) = (words(before), words(after));
        Line {
            label,
            before: (before != after).then_some(before),
            after,
        }
    };
    let time = |time: Option<OffsetDateTime>, none: &str| match time {
        Some(time) => moment(time),
        None => none.to_string(),
    };
    [
        line("They confirm that it's them", &|conditions| {
            confirm_words(conditions).unwrap_or_else(|| "Not needed".to_string())
        }),
        line("From", &|conditions| time(conditions.from, "No start")),
        line("Until", &|conditions| time(conditions.until, "No end")),
    ]
}

impl Check {
    fn new(
        detail: &DirectoryAccessRuleDetail,
        after: &AccessRuleConditions,
        form: ConditionsForm,
        now: OffsetDateTime,
    ) -> Self {
        let rule = &detail.shown.rule;
        let before = &rule.conditions;
        // A start that has passed is like none.
        let from_now = |conditions: &AccessRuleConditions| AccessRuleConditions {
            from: conditions.from.filter(|from| *from > now),
            ..conditions.clone()
        };
        let effect = from_now(before).effect_of(&from_now(after));
        let mut warnings = Vec::new();
        let mut notes = Vec::new();
        if effect.narrower {
            let is_for_all =
                detail.shown.receivers.iter().any(|group| {
                    [UUID_IDM_ALL_ACCOUNTS, UUID_IDM_ALL_PERSONS].contains(&group.uuid)
                });
            if is_for_all {
                warnings.push(
                    "This rule is for everyone. What it gives can stop for all of them at once, also when they sign in to apps and devices.".to_string(),
                );
            }
            if detail.is_for_reader {
                warnings
                    .push("This rule is for you too. You may lose what it gives you.".to_string());
            }
            if after.reauth_max_age.is_some() && before.reauth_max_age.is_none() {
                warnings.push(
                    "API tokens, LDAP and people who signed in through another identity provider never meet this. Scripts and servers that need the rule stop working.".to_string(),
                );
            } else if after.needs_privileged_session() && !before.needs_privileged_session() {
                warnings.push(
                    "Sessions that can only read never meet this. That includes LDAP, API tokens that can only read, and people who signed in through another identity provider.".to_string(),
                );
            }
            let starts = after.from.filter(|from| *from > now);
            if let Some(from) = starts.filter(|_| before.from != after.from) {
                warnings.push(format!(
                    "The rule gives nothing from the moment you save until {}.",
                    moment(from)
                ));
            }
            notes.push(
                "You can take this back here. The rule that lets administrators change access rules never has conditions.".to_string(),
            );
        }
        let has_passed = |from: Option<OffsetDateTime>| from.is_none_or(|from| from <= now);
        if before.from != after.from && has_passed(before.from) && has_passed(after.from) {
            notes.push(
                "The start has already passed, so changing it makes no difference.".to_string(),
            );
        }
        if !rule.enabled {
            notes.push(
                "The rule is switched off. It gives nothing, whatever its conditions are."
                    .to_string(),
            );
        }
        Check {
            uuid: rule.uuid,
            form,
            lines: lines_of(before, after),
            effect: match (effect.narrower, effect.wider) {
                (true, false) => "The rule gives less access than now. Other rules can still give the same access.",
                (false, true) => "The rule gives more access than now.",
                (true, true) => "The rule gives more access in one way, and less in another. Look at each line.",
                (false, false) => "This makes no difference to the access that the rule gives.",
            },
            warnings,
            notes,
        }
    }

    /// What the form with the button to save sends.
    fn values(&self) -> [(&'static str, &str); 6] {
        [
            ("seen", self.form.seen.as_str()),
            ("confirm", self.form.confirm.value()),
            ("max_age", self.form.max_age.as_str()),
            ("max_age_unit", self.form.max_age_unit.words()),
            ("from", self.form.from.as_str()),
            ("until", self.form.until.as_str()),
        ]
    }
}

/// A rule, and what the reader can do with it now.
struct RulePage {
    detail: DirectoryAccessRuleDetail,
    draft: Draft,
    privileged: bool,
    done: Option<Done>,
    now: OffsetDateTime,
}

impl RulePage {
    fn new(
        detail: DirectoryAccessRuleDetail,
        privileged: bool,
        done: Option<Done>,
        now: OffsetDateTime,
    ) -> Self {
        let rule = &detail.shown.rule;
        RulePage {
            draft: Draft {
                uuid: rule.uuid,
                form: ConditionsForm::of(&rule.conditions, detail.seen.clone()),
                problem: None,
            },
            detail,
            privileged,
            done,
            now,
        }
    }

    fn rule(&self) -> &AccessRule {
        &self.detail.shown.rule
    }

    fn sentence(&self, band: Band) -> Band {
        let rule = self.rule();
        let band = band.strong(rule.name.clone());
        match rule.state_at(self.now) {
            AccessRuleState::Applies if rule.conditions.is_empty() => {
                band.text(" applies, without conditions")
            }
            AccessRuleState::Applies => band.text(" applies, with conditions"),
            AccessRuleState::Disabled => band.text(" is switched off"),
            AccessRuleState::NotYet(_) => band.text(" doesn't apply yet"),
            AccessRuleState::Ended(_) => band.text(" doesn't apply any more"),
            AccessRuleState::Never => band.text(" never applies"),
        }
    }

    fn state(&self) -> Label {
        state_label(self.rule(), self.now)
    }

    fn receivers(&self) -> &[DirectoryRef] {
        &self.detail.shown.receivers
    }

    fn target(&self) -> Option<String> {
        target_words(self.rule().target.as_deref()?)
    }

    fn rights(&self) -> Vec<Right> {
        rights_of(self.rule())
    }

    fn conditions(&self) -> [Line; 3] {
        let conditions = &self.rule().conditions;
        lines_of(conditions, conditions)
    }

    fn is_saved(&self) -> bool {
        self.done == Some(Done::Saved)
    }

    fn can_change(&self) -> bool {
        self.privileged && self.detail.change_now && !self.rule().is_protected()
    }

    /// Only the confirmation is missing.
    fn is_locked(&self) -> bool {
        self.detail.may_change && !self.can_change() && !self.rule().is_protected()
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/access_rule.html")]
struct RuleView {
    navbar_ctx: NavbarCtx,
    page: RulePage,
}

/// The form alone, after an error in it.
#[derive(Template, WebTemplate)]
#[template(path = "admin/access_rule_form.html")]
struct FormView {
    draft: Draft,
}

/// In place of the form.
#[derive(Template, WebTemplate)]
#[template(path = "admin/access_rule_check.html")]
struct CheckView {
    check: Check,
}

#[derive(Template, WebTemplate)]
#[template(path = "admin/access_rule_missing.html")]
struct MissingView {
    navbar_ctx: NavbarCtx,
    may_see_more_unlocked: bool,
}

async fn load(
    visit: &Visit,
    uuid: Uuid,
) -> Result<(DirectoryAccessRuleDetail, OffsetDateTime), OperationError> {
    visit
        .state
        .qe_r_ref
        .handle_directory_access_rule(visit.auth.clone(), visit.kopid.eventid, uuid)
        .await
}

/// The same answer for a rule that is not there and one that they can't see.
async fn missing(visit: &Visit) -> Result<Response, Response> {
    let may_see_more_unlocked = visit
        .state
        .qe_r_ref
        .handle_directory_access_rules(visit.auth.clone(), visit.kopid.eventid)
        .await
        .map_err(|err| visit.error(err))?
        .may_see_more_unlocked;
    let navbar_ctx = visit.navbar(Page::AccessRules).await.say(|band| {
        band.text("There is no access rule here that ")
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
    let page = RulePage::new(detail, visit.privileged, query.done, now);
    let navbar_ctx = visit
        .navbar(Page::AccessRule(page.rule().name.clone()))
        .await
        .say(|band| page.sentence(band));
    Ok(RuleView { navbar_ctx, page }.into_response())
}

/// The reader decided on something else than what is there now.
fn changed(uuid: &Uuid) -> Refusal {
    Refusal::new(
        StatusCode::CONFLICT,
        "Someone changed this rule in the meantime. Nothing was saved.",
    )
    .next("Look at the rule as it is now, and decide again.")
    .reopen(path_of(uuid))
}

/// The server refuses any condition on the rule that lets administrators change access rules.
fn protected() -> Refusal {
    Refusal::new(StatusCode::BAD_REQUEST, "This rule can't have conditions.")
        .next("It lets administrators change access rules. With a condition, nobody may be able to take it off again.")
}

/// Check the conditions of the form, and save them if that is the step.
pub(crate) async fn conditions(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<ConditionsForm>,
) -> Response {
    const PLACE: &str = "form-refusal";
    // The server refuses it too, but can't say that only the confirmation is missing.
    if !visit.privileged {
        return visit.refuse_locked_form(PLACE);
    }
    let (detail, now) = match load(&visit, uuid).await {
        Ok(loaded) => loaded,
        Err(err) => return visit.refuse(PLACE, Refusal::from_error(&err)),
    };
    // Its page has no form, so this says more than that the page is old.
    if detail.shown.rule.is_protected() {
        return visit.refuse(PLACE, protected());
    }
    if detail.seen != form.seen {
        return visit.refuse(PLACE, changed(&uuid));
    }
    let again = |form: ConditionsForm, problem: Option<Problem>| {
        FormView {
            draft: Draft {
                uuid,
                form,
                problem,
            },
        }
        .into_response()
    };
    if form.step == Step::Back {
        return again(form, None);
    }
    let rule = &detail.shown.rule;
    let new = match form.conditions(&rule.conditions) {
        Ok(new) => new,
        Err(problem) => return again(form, Some(problem)),
    };
    let change = match rule.set_conditions(&new, now) {
        Ok(Some(change)) => change,
        Ok(None) => {
            return visit.refuse(
                PLACE,
                Refusal::new(StatusCode::BAD_REQUEST, "There is nothing to save.")
                    .next("The rule already has these conditions."),
            )
        }
        Err(err) => {
            return match Problem::of(err) {
                Some(problem) => again(form, Some(problem)),
                None => visit.refuse(PLACE, protected()),
            }
        }
    };
    if form.step != Step::Save {
        return CheckView {
            check: Check::new(&detail, &new, form, now),
        }
        .into_response();
    }
    let (filter, changes) = change;
    let saved = visit
        .state
        .qe_w_ref
        .handle_access_rule_change(
            visit.auth.clone(),
            uuid,
            &detail.seen,
            ModifyRequest::new(filter, changes),
            visit.kopid.eventid,
        )
        .await;
    match saved {
        Ok(AccessRuleChanged::Done) => go_to(format!("{}?done=saved", path_of(&uuid))),
        Ok(AccessRuleChanged::Conflict) | Err(OperationError::NoMatchingEntries) => {
            visit.refuse(PLACE, changed(&uuid))
        }
        Err(err) => visit.refuse(PLACE, Refusal::from_error(&err)),
    }
}

#[cfg(test)]
#[path = "access_rule_tests.rs"]
mod tests;
