#![allow(clippy::result_large_err)]
//! Kubidm: adding a group with a rule, and changing the rule of a dynamic group. Most rules fit a
//! list of conditions. The others are written as JSON, as with the command line tool.
//!
//! The buttons that change the form itself, such as the one for another condition, send it here and
//! get it back. They write nothing.

use super::{
    group::name_problem,
    shared::{go_to, is_rule_error, path_of, Refusal, Visit},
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
    internal::{CreateRequest, Filter as Rule, OperationError},
    v1::Entry,
};
use kubidmd_lib::{
    constants::EntryClass,
    filter::{f_eq, Filter},
    prelude::Uuid,
    server::directory::{rules::DirectoryRule, DirectoryKind, DirectoryRecord},
};
use std::collections::BTreeMap;

const KIND: DirectoryKind = DirectoryKind::Groups;
const PLACE: &str = "form-refusal";

/// More belong in a group of their own. The server takes a few more, written as JSON.
const MAX_CONDITIONS: usize = 40;

/// Who the rule is about.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Who {
    #[default]
    People,
    Services,
    Accounts,
}

impl Who {
    const ALL: [Who; 3] = [Who::People, Who::Services, Who::Accounts];

    fn id(self) -> &'static str {
        match self {
            Who::People => "people",
            Who::Services => "services",
            Who::Accounts => "accounts",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Who::People => "People",
            Who::Services => "Service accounts",
            Who::Accounts => "People and service accounts",
        }
    }

    fn rule(self) -> Rule {
        let class = match self {
            Who::People => EntryClass::Person,
            Who::Services => EntryClass::ServiceAccount,
            Who::Accounts => EntryClass::Account,
        };
        Rule::Eq(Attribute::Class.to_string(), class.to_string())
    }

    fn of(rule: &Rule) -> Option<Self> {
        Who::ALL.into_iter().find(|who| who.rule() == *rule)
    }
}

/// What a condition looks at.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Test {
    #[default]
    InGroup,
    NotInGroup,
    DirectlyInGroup,
    MailContains,
    MailIs,
    NameContains,
    DisplayNameContains,
}

impl Test {
    const ALL: [Test; 7] = [
        Test::InGroup,
        Test::NotInGroup,
        Test::DirectlyInGroup,
        Test::MailContains,
        Test::MailIs,
        Test::NameContains,
        Test::DisplayNameContains,
    ];

    fn id(self) -> &'static str {
        match self {
            Test::InGroup => "in_group",
            Test::NotInGroup => "not_in_group",
            Test::DirectlyInGroup => "directly_in_group",
            Test::MailContains => "mail_contains",
            Test::MailIs => "mail_is",
            Test::NameContains => "name_contains",
            Test::DisplayNameContains => "displayname_contains",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Test::InGroup => "Is in the group",
            Test::NotInGroup => "Is not in the group",
            Test::DirectlyInGroup => "Is a direct member of the group",
            Test::MailContains => "An email address contains",
            Test::MailIs => "An email address is",
            Test::NameContains => "The username contains",
            Test::DisplayNameContains => "The display name contains",
        }
    }

    fn is_about_a_group(self) -> bool {
        matches!(
            self,
            Test::InGroup | Test::NotInGroup | Test::DirectlyInGroup
        )
    }

    fn rule(self, value: String) -> Rule {
        let is = |attr: Attribute, value| Rule::Eq(attr.to_string(), value);
        let contains = |attr: Attribute, value| Rule::Cnt(attr.to_string(), value);
        match self {
            Test::InGroup => is(Attribute::MemberOf, value),
            Test::NotInGroup => Rule::AndNot(Box::new(is(Attribute::MemberOf, value))),
            Test::DirectlyInGroup => is(Attribute::DirectMemberOf, value),
            Test::MailContains => contains(Attribute::Mail, value),
            Test::MailIs => is(Attribute::Mail, value),
            Test::NameContains => contains(Attribute::Name, value),
            Test::DisplayNameContains => contains(Attribute::DisplayName, value),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Condition {
    test: Test,
    /// For a group, its name or UUID.
    value: String,
}

impl Condition {
    fn of(rule: &Rule) -> Option<Self> {
        let value = match rule {
            Rule::Eq(_, value) | Rule::Cnt(_, value) => value,
            Rule::AndNot(inner) => match &**inner {
                Rule::Eq(_, value) => value,
                _ => return None,
            },
            _ => return None,
        };
        // The form takes spaces away and refuses an empty value, so it can't show these.
        if value.is_empty() || value.trim() != value {
            return None;
        }
        Test::ALL
            .into_iter()
            .find(|test| test.rule(value.clone()) == *rule)
            .map(|test| Condition {
                test,
                value: value.clone(),
            })
    }
}

/// A rule as a list of conditions.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Simple {
    who: Who,
    /// One condition is enough. Otherwise all of them count.
    any: bool,
    conditions: Vec<Condition>,
}

impl Default for Simple {
    fn default() -> Self {
        Simple {
            who: Who::default(),
            any: false,
            conditions: vec![Condition::default()],
        }
    }
}

impl Simple {
    /// `None` if the list can't show all of this rule.
    fn of(rule: &Rule) -> Option<Self> {
        if let Some(who) = Who::of(rule) {
            return Some(Simple {
                who,
                any: false,
                conditions: Vec::new(),
            });
        }
        let Rule::And(parts) = rule else {
            return None;
        };
        let (first, rest) = parts.split_first()?;
        let who = Who::of(first)?;
        let (any, conditions) = match rest {
            // One without parts matches nobody, and a list without conditions matches everyone.
            [Rule::Or(parts)] if !parts.is_empty() => (
                true,
                parts
                    .iter()
                    .map(|part| match part {
                        // See `rule`.
                        Rule::And(pair) => match pair.as_slice() {
                            [first, not @ Rule::AndNot(_)] if *first == who.rule() => {
                                Condition::of(not)
                            }
                            _ => None,
                        },
                        Rule::AndNot(_) => None,
                        part => Condition::of(part),
                    })
                    .collect::<Option<Vec<_>>>()?,
            ),
            rest => (
                false,
                rest.iter().map(Condition::of).collect::<Option<Vec<_>>>()?,
            ),
        };
        Some(Simple {
            who,
            any,
            conditions,
        })
    }

    fn rule(&self) -> Rule {
        let who = self.who.rule();
        if self.conditions.is_empty() {
            return who;
        }
        let rules = self
            .conditions
            .iter()
            .map(|condition| condition.test.rule(condition.value.clone()));
        if self.any && self.conditions.len() > 1 {
            // "Not" only takes away from something that stands next to it.
            let rules = rules
                .map(|rule| match rule {
                    not @ Rule::AndNot(_) => Rule::And(vec![who.clone(), not]),
                    rule => rule,
                })
                .collect();
            Rule::And(vec![who, Rule::Or(rules)])
        } else {
            Rule::And(std::iter::once(who).chain(rules).collect())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Name,
    /// The condition at this place, from 0.
    Condition(usize),
    Json,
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
}

/// A button that changes only the form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Add,
    Remove(usize),
    /// Between conditions and JSON.
    Switch,
}

/// A condition in the form.
struct Row<'a> {
    at: usize,
    condition: &'a Condition,
    error: Option<&'a str>,
    focus: bool,
}

/// What was entered.
#[derive(Debug, Default, PartialEq, Eq)]
struct Draft {
    /// The group whose rule it is. `None` for a new one.
    group: Option<Uuid>,
    name: String,
    description: String,
    simple: Simple,
    /// In place of `simple`.
    json: Option<String>,
    problem: Option<Problem>,
    /// The group has a rule that the reader can't read. Saving replaces it.
    replaces_unseen: bool,
    /// A part of the form is missing or unknown. It must not become a rule for more people.
    is_broken: bool,
    /// The field that the reader needs next, if there is no problem.
    focus: Option<Field>,
}

impl Draft {
    /// The fields of a form, and the button. A list of pairs, because a condition is a field that
    /// comes more than once.
    fn read(group: Option<Uuid>, form: Vec<(String, String)>) -> (Self, Option<Action>) {
        let mut draft = Draft {
            group,
            ..Draft::default()
        };
        // The first test belongs to the first value. htmx sends all tests before all values.
        let (mut tests, mut values) = (Vec::new(), Vec::new());
        let mut action = None;
        let (mut has_who, mut is_known) = (false, true);
        for (field, value) in form {
            match field.as_str() {
                "name" => draft.name = value,
                "description" => draft.description = value,
                "who" => {
                    if let Some(who) = Who::ALL.into_iter().find(|who| who.id() == value) {
                        draft.simple.who = who;
                        has_who = true;
                    }
                }
                "join" => draft.simple.any = value == "any",
                "test" => {
                    let test = Test::ALL.into_iter().find(|test| test.id() == value);
                    is_known &= test.is_some();
                    tests.push(test.unwrap_or_default());
                }
                "value" => values.push(value),
                "unseen" => draft.replaces_unseen = true,
                "json" => draft.json = Some(value),
                "action" => {
                    action = match value.as_str() {
                        "add" => Some(Action::Add),
                        "switch" => Some(Action::Switch),
                        _ => None,
                    };
                    is_known &= action.is_some();
                }
                "remove" => {
                    action = value.parse().ok().map(Action::Remove);
                    is_known &= action.is_some();
                }
                _ => {}
            }
        }
        let is_whole = draft.json.is_some() || (has_who && tests.len() == values.len());
        draft.is_broken = !is_known || !is_whole;
        draft.simple.conditions = tests
            .into_iter()
            .zip(values)
            .map(|(test, value)| Condition { test, value })
            .collect();
        (draft, action)
    }

    /// The form for the rule that a group has now.
    fn of(group: &DirectoryRecord, rule: Option<&DirectoryRule>) -> Self {
        let mut draft = Draft {
            group: Some(group.row.uuid),
            name: group.row.name.clone(),
            replaces_unseen: rule.is_none_or(|rule| rule.filter.is_none()),
            ..Draft::default()
        };
        // Without the right to read it, there is only a new one to write.
        if let Some((rule, filter)) = rule.and_then(|rule| Some((rule, rule.filter.as_ref()?))) {
            match Simple::of(filter) {
                Some(mut simple) => {
                    // The name says more than the UUID, and leads to the same group.
                    for condition in &mut simple.conditions {
                        let target = rule.names.get(&condition.value);
                        if let Some(Some(target)) = target {
                            if condition.test.is_about_a_group() {
                                condition.value.clone_from(&target.name);
                            }
                        }
                    }
                    draft.simple = simple;
                }
                None => draft.json = Some(pretty(filter)),
            }
        }
        draft
    }

    fn path(&self) -> String {
        match &self.group {
            Some(group) => format!("/ui/api/admin/group/{group}/rule"),
            None => "/ui/api/admin/group/create_by_rule".to_string(),
        }
    }

    fn cancel(&self) -> String {
        match &self.group {
            Some(group) => path_of(KIND, group),
            None => "/ui/admin/groups".to_string(),
        }
    }

    fn error(&self, field: Field) -> Option<&str> {
        self.problem
            .as_ref()
            .filter(|problem| problem.field == field)
            .map(|problem| problem.words.as_str())
    }

    fn name_error(&self) -> Option<&str> {
        self.error(Field::Name)
    }

    fn json_error(&self) -> Option<&str> {
        self.error(Field::Json)
    }

    fn rows(&self) -> impl Iterator<Item = Row<'_>> {
        self.simple
            .conditions
            .iter()
            .enumerate()
            .map(|(at, condition)| Row {
                at,
                condition,
                error: self.error(Field::Condition(at)),
                focus: self.has_focus(Field::Condition(at)),
            })
    }

    fn has_focus(&self, field: Field) -> bool {
        match &self.problem {
            Some(problem) => problem.field == field,
            None => match self.focus {
                Some(focus) => focus == field,
                None => self.group.is_none() && field == Field::Name,
            },
        }
    }

    fn may_add(&self) -> bool {
        self.simple.conditions.len() < MAX_CONDITIONS
    }

    /// The rule that was entered. Names of groups become UUIDs, so that the rule stays right when a
    /// group gets another name.
    async fn rule(&self, visit: &Visit) -> Result<Rule, Unfinished> {
        if self.is_broken {
            return Err(Unfinished::Refused(OperationError::InvalidRequestState));
        }
        if let Some(json) = &self.json {
            return read_json(json).map_err(Unfinished::Problem);
        }
        let mut simple = self.simple.clone();
        for (at, condition) in simple.conditions.iter_mut().enumerate() {
            let problem = |words: &str| Problem::new(Field::Condition(at), words);
            let value = condition.value.trim();
            // Never leave it out: the rule would then match more than what was meant.
            if value.is_empty() {
                return Err(Unfinished::Problem(problem(
                    if condition.test.is_about_a_group() {
                        "Enter the name of a group, or remove this condition."
                    } else {
                        "Enter some text, or remove this condition."
                    },
                )));
            }
            condition.value = if condition.test.is_about_a_group() {
                let found = visit
                    .state
                    .qe_r_ref
                    .handle_directory_rule_group(visit.auth.clone(), visit.kopid.eventid, value)
                    .await;
                match found {
                    Ok(group) => group.to_string(),
                    Err(OperationError::NoMatchingEntries) => {
                        return Err(Unfinished::Problem(problem("No group has this name.")))
                    }
                    Err(err) => return Err(Unfinished::Refused(err)),
                }
            } else {
                value.to_string()
            };
        }
        Ok(simple.rule())
    }

    fn with(mut self, problem: Problem) -> Response {
        self.problem = Some(problem);
        RuleFormView { draft: self }.into_response()
    }

    /// The form after a button that changes only the form.
    async fn after(mut self, action: Action, visit: &Visit) -> Response {
        if self.is_broken {
            let err = OperationError::InvalidRequestState;
            return visit.refuse(PLACE, Refusal::from_error(&err));
        }
        match action {
            Action::Add => {
                if self.may_add() {
                    self.simple.conditions.push(Condition::default());
                }
                self.focus = Some(Field::Condition(
                    self.simple.conditions.len().saturating_sub(1),
                ));
            }
            Action::Remove(at) => {
                if at < self.simple.conditions.len() {
                    self.simple.conditions.remove(at);
                }
                self.focus = Some(Field::Condition(at.saturating_sub(1)));
            }
            Action::Switch => match self.switched(visit).await {
                Ok(()) => {}
                Err(Unfinished::Problem(problem)) => return self.with(problem),
                Err(Unfinished::Refused(err)) => {
                    return visit.refuse(PLACE, Refusal::from_error(&err))
                }
            },
        }
        RuleFormView { draft: self }.into_response()
    }

    async fn switched(&mut self, visit: &Visit) -> Result<(), Unfinished> {
        match &self.json {
            None => {
                // Nothing was entered yet, so there is no rule yet either.
                let untouched = self.simple.conditions == [Condition::default()];
                self.json = Some(if untouched {
                    String::new()
                } else {
                    pretty(&self.rule(visit).await?)
                });
                self.focus = Some(Field::Json);
            }
            Some(json) if json.trim().is_empty() => {
                self.json = None;
                self.simple = Simple::default();
                self.focus = Some(Field::Condition(0));
            }
            Some(json) => {
                let rule = read_json(json).map_err(Unfinished::Problem)?;
                self.simple = Simple::of(&rule).ok_or_else(|| {
                    Unfinished::Problem(Problem::new(
                        Field::Json,
                        "A list of conditions can't show all of this rule. To start again with a list, empty this field first.",
                    ))
                })?;
                self.json = None;
                self.focus = Some(Field::Condition(0));
            }
        }
        Ok(())
    }
}

/// Why there is no rule yet.
enum Unfinished {
    Problem(Problem),
    Refused(OperationError),
}

fn pretty(rule: &Rule) -> String {
    serde_json::to_string_pretty(rule).unwrap_or_default()
}

fn read_json(json: &str) -> Result<Rule, Problem> {
    if json.trim().is_empty() {
        return Err(Problem::new(Field::Json, "Enter a rule."));
    }
    serde_json::from_str(json)
        .map_err(|err| Problem::new(Field::Json, format!("This can't be read as a rule: {err}.")))
}

/// The page around the form, to add a group or to change its rule.
#[derive(Template, WebTemplate)]
#[template(path = "admin/rule.html")]
struct RuleView {
    navbar_ctx: NavbarCtx,
    /// The reader has the right, perhaps after confirming that it is them.
    may_write: bool,
    privileged: bool,
    draft: Draft,
}

/// The form alone, after a button in it or an error.
#[derive(Template, WebTemplate)]
#[template(path = "admin/rule_form.html")]
struct RuleFormView {
    draft: Draft,
}

/// Why the rule was not written, if no field is the reason.
fn refusal(err: &OperationError) -> Refusal {
    match err {
        OperationError::AccessDenied | OperationError::SystemProtectedObject => Refusal::new(
            StatusCode::FORBIDDEN,
            "Your account doesn't have the right to decide the members of a group with a rule.",
        )
        .unlock_or_ask(),
        err if is_rule_error(err) => Refusal::from_error(err),
        // Such as text where an attribute has only numbers.
        OperationError::InvalidAttribute(reason) => {
            Refusal::new(StatusCode::BAD_REQUEST, "The server can't use this rule.")
                .next(reason.as_str())
        }
        OperationError::SchemaViolation(_) => {
            Refusal::new(StatusCode::BAD_REQUEST, "The server can't use this rule.")
                .next("Something in it has a value that does not fit.")
        }
        err => Refusal::from_error(err),
    }
}

pub(crate) async fn new(visit: Visit) -> Result<Response, Response> {
    let navbar_ctx = visit
        .navbar(Page::Group("Add a group with a rule".to_string()))
        .await
        .say(|band| {
            band.text("Add a ")
                .strong("group with a rule")
                .note("Whoever matches the rule is a member, now and later.")
        });
    Ok(RuleView {
        navbar_ctx,
        may_write: visit.may_create_rule().await?,
        privileged: visit.privileged,
        draft: Draft::default(),
    }
    .into_response())
}

pub(crate) async fn create(
    visit: Visit,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Response> {
    let (draft, action) = Draft::read(None, form);
    if let Some(action) = action {
        return Ok(draft.after(action, &visit).await);
    }
    if !visit.privileged {
        return Ok(visit.refuse_locked_form(PLACE));
    }
    let name = draft.name.trim().to_string();
    if name.is_empty() {
        return Ok(draft.with(Problem::new(Field::Name, "Enter a name.")));
    }
    let rule = match draft.rule(&visit).await {
        Ok(rule) => rule,
        Err(Unfinished::Problem(problem)) => return Ok(draft.with(problem)),
        Err(Unfinished::Refused(err)) => return Ok(visit.refuse(PLACE, refusal(&err))),
    };
    let rule =
        serde_json::to_string(&rule).map_err(|_| visit.error(OperationError::SerdeJsonError))?;

    // SCIM can't set a rule.
    let classes = [EntryClass::Object, EntryClass::Group, EntryClass::DynGroup];
    let mut attrs = BTreeMap::from([
        (
            Attribute::Class.to_string(),
            classes.iter().map(ToString::to_string).collect(),
        ),
        (Attribute::Name.to_string(), vec![name.clone()]),
        (Attribute::DynGroupFilter.to_string(), vec![rule]),
    ]);
    let description = draft.description.trim();
    if !description.is_empty() {
        attrs.insert(
            Attribute::Description.to_string(),
            vec![description.to_string()],
        );
    }
    let created = visit
        .state
        .qe_w_ref
        .handle_create(
            visit.auth.clone(),
            CreateRequest::new(vec![Entry { attrs }]),
            visit.kopid.eventid,
        )
        .await;
    if let Err(err) = created {
        return Ok(match name_problem(&err, &name) {
            Some(words) => draft.with(Problem::new(Field::Name, words)),
            None => visit.refuse(PLACE, refusal(&err)),
        });
    }
    let group = visit.uuid_of(&name).await.map_err(|err| visit.error(err))?;
    Ok(go_to(format!("{}?done=added", path_of(KIND, &group))))
}

pub(crate) async fn edit(visit: Visit, Path(uuid): Path<Uuid>) -> Result<Response, Response> {
    let detail = visit
        .state
        .qe_r_ref
        .handle_directory_detail(visit.auth.clone(), visit.kopid.eventid, KIND, uuid, 1, 1)
        .await;
    let detail = match detail {
        Err(OperationError::NoMatchingEntries) => return Ok(visit.missing(KIND).await),
        detail => detail.map_err(|err| visit.error(err))?,
    };
    let group = detail.record;
    let navbar_ctx = visit
        .navbar(Page::Group(group.row.name.clone()))
        .await
        .say(|band| {
            band.text("Who is in ")
                .strong(group.row.name.clone())
                .note("Whoever matches the rule is a member, now and later.")
        });
    Ok(RuleView {
        navbar_ctx,
        may_write: group.rights.rule,
        privileged: visit.privileged,
        draft: Draft::of(&group, detail.rule.as_ref()),
    }
    .into_response())
}

pub(crate) async fn save(
    visit: Visit,
    Path(uuid): Path<Uuid>,
    Form(form): Form<Vec<(String, String)>>,
) -> Result<Response, Response> {
    let (draft, action) = Draft::read(Some(uuid), form);
    if let Some(action) = action {
        return Ok(draft.after(action, &visit).await);
    }
    if !visit.privileged {
        return Ok(visit.refuse_locked_form(PLACE));
    }
    let rule = match draft.rule(&visit).await {
        Ok(rule) => rule,
        Err(Unfinished::Problem(problem)) => return Ok(draft.with(problem)),
        Err(Unfinished::Refused(err)) => return Ok(visit.refuse(PLACE, refusal(&err))),
    };
    let rule =
        serde_json::to_string(&rule).map_err(|_| visit.error(OperationError::SerdeJsonError))?;
    let saved = visit
        .state
        .qe_w_ref
        .handle_setattribute(
            visit.auth.clone(),
            uuid.to_string(),
            Attribute::DynGroupFilter.to_string(),
            vec![rule],
            Filter::new(f_eq(Attribute::Class, EntryClass::DynGroup.into())),
            visit.kopid.eventid,
        )
        .await;
    Ok(match saved {
        Ok(()) => go_to(format!("{}?done=saved", path_of(KIND, &uuid))),
        Err(err) => visit.refuse(PLACE, refusal(&err)),
    })
}

#[cfg(test)]
#[path = "rule_form_tests.rs"]
mod tests;
