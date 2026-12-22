//! Kubidm: one access request, and the decision on it.
//!
//! The rules are not here. `approval_request_decision` in `kubidmd_lib` checks who may decide on
//! what, for this page as for the API and the command line tool. This page shows what the server
//! knows, passes the decision on, and says what became of it.
//!
//! What people wrote (reasons, comments, descriptions) goes through [visible] and into a
//! `.k-quote`, apart from the facts.

use super::{
    band::{initials, Band},
    constants::Urls,
    decisions::{short, time_left},
    errors::HtmxError,
    failure,
    login::{view_reauth_get, LoginDisplayCtx, Reauth, ReauthPurpose},
    navbar::{NavbarCtx, Page},
    reauth::render_readonly,
};
use crate::{
    actors::decisions::OpenDecisions,
    https::{
        extractors::{DomainInfo, DomainInfoRead, VerifiedClientInformation},
        middleware::KOpId,
        ServerState,
    },
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Extension, Form,
};
use axum_extra::extract::cookie::CookieJar;
use kubidm_proto::{
    internal::OperationError,
    v1::{
        ApprovalDecision, ApprovalDecisionAction, ApprovalDecisionRequest, ApprovalOperationType,
        ApprovalRequest, ApprovalRequestState, JitAccessStatus,
    },
};
use kubidmd_lib::{
    idm::authentication::ReauthRequest,
    prelude::ClientAuthInfo,
    server::approval::{ApprovalRequestSummary, ApprovalRequestView},
};
use kubidmd_lib_bindings::session::PrivilegeDecision;
use serde::Deserialize;
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

/// Characters that show nothing, or change how the text around them looks.
fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{e0000}'..='\u{e0fff}')
}

/// What somebody wrote, with a sign in the place of each deceptive character. Lines are kept.
fn visible(text: &str) -> String {
    text.replace("\r\n", "\n")
        .trim()
        .chars()
        .map(|c| match c {
            '\n' => '\n',
            '\t' => ' ',
            c if is_deceptive(c) => char::REPLACEMENT_CHARACTER,
            c => c,
        })
        .collect()
}

/// The server does not know the time zone of the reader.
pub(super) fn at(time: OffsetDateTime) -> String {
    let time = time.to_offset(time::UtcOffset::UTC);
    format!(
        "{} {} {}, {:02}:{:02} UTC",
        time.day(),
        time.month(),
        time.year(),
        time.hour(),
        time.minute()
    )
}

fn count(count: usize, unit: &str) -> String {
    format!("{count} {unit}{}", if count == 1 { "" } else { "s" })
}

/// Not rounded: this is what gets approved.
fn duration(seconds: u32) -> String {
    let parts: Vec<_> = [
        (seconds / 3600, "hour"),
        (seconds / 60 % 60, "minute"),
        (seconds % 60, "second"),
    ]
    .into_iter()
    .filter(|(number, _)| *number > 0)
    .map(|(number, unit)| count(number as usize, unit))
    .collect();
    parts.join(" ")
}

pub(super) fn path(request: Uuid) -> String {
    format!("{}/request/{request}", Urls::Decisions)
}

/// What a request asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ask {
    /// To be in the target for a time.
    Join { seconds: Option<u32> },
    /// To add somebody to the target, for good.
    Add { member: Member },
    /// The server carries out nothing for other kinds. Their details are free text.
    Other { what: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Member {
    Requester,
    Person(String),
    Group(String),
    /// A service account, or an entry that is gone or that the reader may not see.
    Entry(String),
}

impl Member {
    fn name(&self) -> &str {
        match self {
            Member::Requester => "themselves",
            Member::Person(name) | Member::Group(name) | Member::Entry(name) => name,
        }
    }

    fn say(&self, band: Band) -> Band {
        match self {
            Member::Requester => band.strong("themselves"),
            Member::Person(name) => band.person(name),
            Member::Group(name) => band.group(name),
            Member::Entry(name) => band.strong(name.clone()),
        }
    }
}

impl Ask {
    fn new(request: &ApprovalRequest) -> Self {
        match request.operation_type {
            ApprovalOperationType::GroupMembershipJustInTime => Ask::Join {
                seconds: request
                    .operation_details
                    .get("duration_seconds")
                    .and_then(|seconds| seconds.parse().ok()),
            },
            ApprovalOperationType::GroupMembershipHighPrivilege => {
                let uuid = request.operation_details.get("member");
                let own = request.requestor_uuid.map(|uuid| uuid.to_string());
                let member = match &request.operation_member {
                    _ if uuid.is_some() && uuid == own.as_ref() => Member::Requester,
                    Some(member) => {
                        let is = |class: &str| member.classes.iter().any(|c| c == class);
                        let name = member
                            .name
                            .clone()
                            .unwrap_or_else(|| member.uuid.to_string());
                        if is("group") {
                            Member::Group(name)
                        } else if is("person") {
                            Member::Person(name)
                        } else {
                            Member::Entry(name)
                        }
                    }
                    None => Member::Entry(uuid.cloned().unwrap_or_else(|| "an entry".to_string())),
                };
                Ask::Add { member }
            }
            _ => Ask::Other {
                what: request.operation_type.as_str().replace('_', " "),
            },
        }
    }
}

/// How far a request is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Open,
    Approved,
    /// The approval was used, or the membership is on.
    Done,
    /// The membership is over.
    Ended,
    Revoked,
    Rejected,
    Cancelled,
    Expired,
    /// Approved, but too late or without enough approvals that still count.
    Lapsed,
    Invalid,
}

impl Phase {
    fn of(request: &ApprovalRequest) -> Self {
        match request.state {
            ApprovalRequestState::Pending | ApprovalRequestState::Escalated => Phase::Open,
            ApprovalRequestState::Approved => Phase::Approved,
            ApprovalRequestState::Consumed => Phase::Done,
            ApprovalRequestState::Rejected => Phase::Rejected,
            ApprovalRequestState::Cancelled => Phase::Cancelled,
            ApprovalRequestState::Expired => Phase::Expired,
            ApprovalRequestState::Invalid => Phase::Invalid,
        }
    }

    fn of_view(view: &ApprovalRequestView, now: OffsetDateTime) -> Self {
        let request = &view.summary.request;
        let phase = Phase::of(request);
        match view.jit.as_ref().map(|jit| jit.status) {
            Some(JitAccessStatus::Pending | JitAccessStatus::Unknown) | None => {}
            Some(JitAccessStatus::Active) => return Phase::Done,
            Some(JitAccessStatus::Ended) => return Phase::Ended,
            Some(JitAccessStatus::Revoked) => return Phase::Revoked,
            Some(JitAccessStatus::Rejected) => return Phase::Rejected,
            Some(JitAccessStatus::Cancelled) => return Phase::Cancelled,
            Some(JitAccessStatus::Expired) => return Phase::Expired,
            Some(JitAccessStatus::Invalid) => return Phase::Invalid,
        }
        let late = request.expires_at.is_some_and(|expires| expires <= now);
        if phase == Phase::Approved && (view.lapsed || late) {
            Phase::Lapsed
        } else {
            phase
        }
    }

    /// For the middle of a sentence.
    fn words(self) -> &'static str {
        match self {
            Phase::Open => "is waiting",
            Phase::Approved => "was approved",
            Phase::Done => "was approved and used",
            Phase::Ended | Phase::Revoked => "was approved, and is over",
            Phase::Rejected => "was rejected",
            Phase::Cancelled => "was cancelled",
            Phase::Expired => "has expired",
            Phase::Lapsed => "can no longer be used",
            Phase::Invalid => "is no longer valid",
        }
    }
}

/// A row in the list of decisions.
pub(super) struct RequestRow {
    pub(super) href: String,
    pub(super) initials: Option<String>,
    pub(super) what: String,
    pub(super) detail: String,
    pub(super) state: Label,
}

/// A state in words, with its colour.
pub(super) struct Label {
    pub(super) class: &'static str,
    pub(super) words: String,
}

impl Label {
    fn new(class: &'static str, words: impl Into<String>) -> Self {
        Label {
            class,
            words: words.into(),
        }
    }
}

fn what(summary: &ApprovalRequestSummary) -> String {
    let request = &summary.request;
    let open = Phase::of(request) == Phase::Open;
    let who = if summary.is_own {
        "You"
    } else {
        short(&request.requestor_spn)
    };
    let verb = |present: &'static str, past: &'static str| if open { present } else { past };
    let target = short(&request.target_spn);
    match Ask::new(request) {
        Ask::Join { .. } => {
            let verb = verb(if summary.is_own { "ask" } else { "asks" }, "asked");
            format!("{who} {verb} to join {target} for a time")
        }
        Ask::Add { member } => {
            let verb = verb(if summary.is_own { "want" } else { "wants" }, "wanted");
            let member = match &member {
                Member::Requester if summary.is_own => "yourself",
                member => member.name(),
            };
            format!("{who} {verb} to add {member} to {target}")
        }
        Ask::Other { what } => {
            let verb = verb(if summary.is_own { "ask" } else { "asks" }, "asked");
            format!("{who} {verb} for {what} on {target}")
        }
    }
}

fn approvals(summary: &ApprovalRequestSummary) -> String {
    format!(
        "{} of {}",
        summary.approvals, summary.request.required_decisions
    )
}

impl RequestRow {
    pub(super) fn new(summary: &ApprovalRequestSummary, now: OffsetDateTime) -> Self {
        let request = &summary.request;
        let state = match Phase::of(request) {
            Phase::Open => match request.expires_at.filter(|_| summary.can_decide) {
                Some(until) => Label::new("wait", time_left(now, until)),
                None => Label::new("", format!("{} approvals", approvals(summary))),
            },
            Phase::Approved | Phase::Done => Label::new("ok", "Approved"),
            Phase::Rejected => Label::new("bad", "Rejected"),
            Phase::Cancelled => Label::new("", "Cancelled"),
            Phase::Expired => Label::new("", "Expired"),
            _ => Label::new("", "No longer valid"),
        };
        let mut detail = at(request.created_at);
        if summary.can_decide {
            detail.push_str(&format!(". {} approvals", approvals(summary)));
        }
        RequestRow {
            href: path(request.uuid),
            initials: initials(&request.requestor_spn),
            what: what(summary),
            detail,
            state,
        }
    }
}

/// Something that the server knows.
struct Fact {
    label: &'static str,
    value: String,
    notes: Vec<String>,
    /// A warning about it.
    warning: Option<&'static str>,
    /// Something that people wrote about it, and what that is.
    quote: Option<(&'static str, String)>,
    /// A long list, and what it is called.
    more: Option<(String, Vec<String>)>,
}

impl Fact {
    fn new(label: &'static str, value: impl Into<String>, notes: Vec<String>) -> Self {
        Fact {
            label,
            value: value.into(),
            notes,
            warning: None,
            quote: None,
            more: None,
        }
    }
}

/// Free text of the request, with a name for it.
struct Written {
    name: String,
    text: String,
}

/// A decision that was made.
struct Decided {
    who: String,
    initials: Option<String>,
    comment: Option<String>,
    state: Label,
}

/// Something that the reader has to know first.
struct Message {
    class: &'static str,
    lines: Vec<String>,
}

/// What the reader can do.
enum Way {
    Decide,
    /// The session has to be confirmed first.
    Confirm,
    ReadOnly,
    None,
}

#[derive(Template, WebTemplate)]
#[template(path = "access_request.html")]
struct RequestPage {
    navbar_ctx: NavbarCtx,
    path: String,
    crumb: String,
    message: Option<Message>,
    requester: String,
    written: Vec<Written>,
    /// Why nothing is written.
    no_words: Option<&'static str>,
    facts: Vec<Fact>,
    way: Way,
    comment: String,
    approvals: String,
    decided: Vec<Decided>,
    /// The other requests that wait, as address and text.
    previous: Option<(String, String)>,
    next: Option<(String, String)>,
    position: Option<String>,
}

/// Why a decision was not recorded.
enum Refusal {
    /// The session is not a confirmed one.
    Unconfirmed,
    /// The server refused it.
    Server,
}

struct Refused {
    action: ApprovalDecisionAction,
    comment: Option<String>,
    why: Refusal,
}

/// A request as `reader` sees it at `now`.
struct Shown<'a> {
    view: &'a ApprovalRequestView,
    ask: Ask,
    phase: Phase,
    reader: Uuid,
    now: OffsetDateTime,
}

impl<'a> Shown<'a> {
    fn new(view: &'a ApprovalRequestView, reader: Uuid, now: OffsetDateTime) -> Self {
        Shown {
            view,
            ask: Ask::new(&view.summary.request),
            phase: Phase::of_view(view, now),
            reader,
            now,
        }
    }

    fn request(&self) -> &'a ApprovalRequest {
        &self.view.summary.request
    }

    fn requester(&self) -> &'a str {
        short(&self.request().requestor_spn)
    }

    fn target(&self) -> &'a str {
        short(&self.request().target_spn)
    }

    fn needed(&self) -> usize {
        self.request()
            .required_decisions
            .saturating_sub(self.view.summary.approvals) as usize
    }

    fn still_needed(&self) -> String {
        let needed = self.needed();
        let more = if self.view.summary.approvals > 0 {
            " more"
        } else {
            ""
        };
        match needed {
            1 => format!("1{more} approval is needed"),
            _ => format!("{needed}{more} approvals are needed"),
        }
    }

    fn mine(&self) -> Option<&'a ApprovalDecision> {
        self.request()
            .decisions
            .iter()
            .find(|decision| decision.approver_uuid == self.reader)
    }

    fn expires(&self) -> String {
        self.request().expires_at.map_or_else(String::new, at)
    }

    fn sentence(&self, band: Band) -> Band {
        let (who, target) = (self.requester(), self.target());
        match (self.phase, &self.ask) {
            (Phase::Open, ask) => {
                let band = band.person(who);
                match ask {
                    Ask::Join { seconds } => {
                        let time = seconds.map_or_else(|| "a time".to_string(), duration);
                        band.text(" asks to join ")
                            .group(target)
                            .text(" for ")
                            .strong(time)
                    }
                    Ask::Add { member } => member
                        .say(band.text(" wants to add "))
                        .text(" to ")
                        .group(target),
                    Ask::Other { what } => band
                        .text(" asks for ")
                        .strong(what.clone())
                        .text(" on ")
                        .strong(target.to_string()),
                }
            }
            (Phase::Done, Ask::Join { .. }) => band
                .person(who)
                .text(" is a member of ")
                .group(target)
                .text(" for a time"),
            (Phase::Ended | Phase::Revoked, Ask::Join { .. }) => band
                .person(who)
                .text(" was a member of ")
                .group(target)
                .text(" for a time"),
            (Phase::Approved, Ask::Add { member }) if *member != Member::Requester => {
                member.say(band).text(" can now be added to ").group(target)
            }
            (Phase::Done, Ask::Add { member }) if *member != Member::Requester => {
                member.say(band).text(" was added to ").group(target)
            }
            (phase, ask) => {
                let band = band.text("The request of ").person(who);
                let band = match ask {
                    Ask::Join { .. } => band.text(" to join ").group(target),
                    Ask::Add { member } => {
                        member.say(band.text(" to add ")).text(" to ").group(target)
                    }
                    Ask::Other { what } => band
                        .text(" for ")
                        .strong(what.clone())
                        .text(" on ")
                        .strong(target.to_string()),
                };
                band.text(" ").text(phase.words())
            }
        }
    }

    /// One more line below the sentence.
    fn note(&self) -> String {
        let jit = self.view.jit.as_ref();
        let until = || {
            jit.and_then(|jit| jit.valid_until)
                .map_or_else(String::new, at)
        };
        match (self.phase, &self.ask) {
            (Phase::Open, _) => match self.request().expires_at {
                Some(expires) => format!(
                    "{}. {} to decide.",
                    self.still_needed(),
                    time_left(self.now, expires)
                ),
                None => format!("{}.", self.still_needed()),
            },
            (Phase::Approved, Ask::Join { .. }) => {
                "The membership has not started yet. It starts within a few minutes.".to_string()
            }
            (Phase::Approved, Ask::Add { .. }) => format!(
                "{} can do this once, until {}.",
                self.requester(),
                self.expires()
            ),
            (Phase::Approved | Phase::Done, Ask::Other { .. }) => {
                "This service records the approval, and changes nothing by itself.".to_string()
            }
            (Phase::Done, Ask::Join { .. }) => format!("It ends by itself on {}.", until()),
            (Phase::Done, Ask::Add { .. }) => {
                format!("{} did this with the approval.", self.requester())
            }
            (Phase::Ended, _) => format!("It ended on {}.", until()),
            (Phase::Revoked, _) => format!(
                "It was ended early, on {}.",
                jit.and_then(|jit| jit.ended_at)
                    .map_or_else(String::new, at)
            ),
            (Phase::Rejected, _) => "It changes nothing.".to_string(),
            (Phase::Cancelled, _) => {
                "Someone withdrew it, or the rule behind it was turned off.".to_string()
            }
            (Phase::Expired, _) => {
                format!("There were not enough approvals until {}.", self.expires())
            }
            (Phase::Lapsed, _) => {
                "It was approved, but the approval was not used in time or no longer counts."
                    .to_string()
            }
            (Phase::Invalid, _) => {
                "The group, the rule or the person who asked no longer exists.".to_string()
            }
        }
    }

    fn message(&self, refused: Option<&Refused>) -> Option<Message> {
        let mine = self.mine().map(|decision| {
            let did = match decision.action {
                ApprovalDecisionAction::Approve => "approved",
                ApprovalDecisionAction::Reject => "rejected",
            };
            format!("You {did} this on {}.", at(decision.decision_time))
        });

        if let Some(refused) = refused {
            let lost = match refused.action {
                ApprovalDecisionAction::Approve => "Your approval was not recorded.",
                ApprovalDecisionAction::Reject => "Your rejection was not recorded.",
            };
            let why = match (&refused.why, mine) {
                (Refusal::Unconfirmed, _) => {
                    "Confirm again that it is you, look at the request, and decide then."
                        .to_string()
                }
                (Refusal::Server, Some(mine)) => format!("{mine} A decision can't be changed."),
                (Refusal::Server, None) if self.phase != Phase::Open => {
                    format!("The request {} in the meantime.", self.phase.words())
                }
                (Refusal::Server, None) if self.view.outdated => OUTDATED.to_string(),
                (Refusal::Server, None) if self.view.summary.can_decide => {
                    "The request is still open, but the group, the rule or an earlier approval has \
                     changed. If it is still needed, it has to be made again."
                        .to_string()
                }
                (Refusal::Server, None) => {
                    "You can't decide on it any more. Someone else may have decided in your place."
                        .to_string()
                }
            };
            return Some(Message {
                class: "bad",
                lines: vec![lost.to_string(), why],
            });
        }

        if let Some(mine) = mine {
            let approved = |decision: &ApprovalDecision| {
                decision.action == ApprovalDecisionAction::Approve
                    && matches!(self.phase, Phase::Approved | Phase::Done)
            };
            let class = if self.mine().is_some_and(approved) {
                "ok"
            } else {
                ""
            };
            let effect = match self.phase {
                Phase::Open => Some(format!(
                    "The request is still open: {}.",
                    self.still_needed()
                )),
                _ => None,
            };
            return Some(Message {
                class,
                lines: [Some(mine), effect].into_iter().flatten().collect(),
            });
        }

        if self.phase != Phase::Open || self.view.summary.can_decide {
            return None;
        }
        let line = if self.view.outdated {
            OUTDATED
        } else if self.view.summary.is_own {
            "This is your own request. Someone else decides on it."
        } else {
            "You can see this request, but not decide on it."
        };
        Some(Message {
            class: "",
            lines: vec![line.to_string()],
        })
    }

    fn written(&self) -> Vec<Written> {
        let details = &self.request().operation_details;
        match self.ask {
            Ask::Join { .. } => self
                .view
                .jit
                .iter()
                .map(|jit| Written {
                    name: "Reason".to_string(),
                    text: visible(&jit.justification),
                })
                .collect(),
            Ask::Add { .. } => Vec::new(),
            Ask::Other { .. } => details
                .iter()
                .map(|(name, text)| Written {
                    name: visible(name),
                    text: visible(text),
                })
                .collect(),
        }
    }

    fn facts(&self) -> Vec<Fact> {
        let request = self.request();
        let mut facts = Vec::new();

        if let Ask::Add { member } = &self.ask {
            facts.push(self.member_fact(member));
        }

        let target_label = match self.ask {
            Ask::Other { .. } => "For",
            _ => "Group",
        };
        let mut target = Fact::new(target_label, self.target(), Vec::new());
        if self.view.target_is_high_privilege {
            target.notes.push("High privilege group".to_string());
        }
        if !self.view.target_memberof.is_empty() {
            let groups: Vec<_> = self
                .view
                .target_memberof
                .iter()
                .map(|spn| short(spn).to_string())
                .collect();
            target.more = Some((
                format!("Also brings {}", count(groups.len(), "group")),
                groups,
            ));
        }
        target.quote = self
            .view
            .target_description
            .as_deref()
            .map(|text| ("Described by its managers as", visible(text)));
        facts.push(target);

        match &self.ask {
            Ask::Join { seconds } => facts.push(Fact::new(
                "For how long",
                seconds.map_or_else(|| "Unknown".to_string(), duration),
                vec![
                    "At most. It starts when the last approval is given, and ends by itself."
                        .to_string(),
                ],
            )),
            Ask::Add { .. } => facts.push(Fact::new(
                "For how long",
                "Until someone removes it",
                Vec::new(),
            )),
            Ask::Other { .. } => {}
        }

        facts.push(Fact::new(
            "Asked by",
            self.requester(),
            vec![at(request.created_at)],
        ));
        facts.push(Fact::new(
            "Rule",
            request.policy_name.as_deref().unwrap_or("Deleted"),
            vec![format!(
                "{} needed",
                count(request.required_decisions as usize, "approval")
            )],
        ));
        if let Some(expires) = request.expires_at {
            let left = (self.phase == Phase::Open).then(|| time_left(self.now, expires));
            facts.push(Fact::new(
                "Decide before",
                at(expires),
                left.into_iter().collect(),
            ));
        }
        facts
    }

    fn member_fact(&self, member: &Member) -> Fact {
        let details = self.request().operation_member.as_ref();
        let (label, kind) = match member {
            Member::Group(_) => ("Group to add", "Group"),
            Member::Person(_) | Member::Requester => ("Person to add", "Person"),
            Member::Entry(_) if details.is_some() => ("Account to add", "Service account"),
            Member::Entry(_) => ("To add", "Entry"),
        };
        let name = match member {
            Member::Requester => self.requester(),
            member => member.name(),
        };
        let mut fact = Fact::new(label, name, vec![kind.to_string()]);
        let Some(details) = details else {
            if !self.view.summary.is_own {
                fact.warning = Some("This entry no longer exists.");
            }
            return fact;
        };
        if let Some(members) = &details.approved_members {
            let mut names: Vec<_> = members
                .iter()
                .map(|uuid| match self.view.member_names.get(uuid) {
                    Some(spn) => short(spn).to_string(),
                    None => uuid.to_string(),
                })
                .collect();
            names.sort_unstable();
            if names.is_empty() {
                fact.notes.push("It has no members".to_string());
            } else {
                fact.more = Some((
                    if names.len() == 1 {
                        "With 1 entry in it".to_string()
                    } else {
                        format!("With {} entries in it", names.len())
                    },
                    names,
                ));
            }
        }
        if details.members_changed == Some(true) {
            fact.warning = Some(
                "Its members have changed since the request was made. It can't be carried out \
                 unless they are the same again.",
            );
        }
        fact
    }

    fn decided(&self) -> Vec<Decided> {
        self.request()
            .decisions
            .iter()
            .map(|decision| {
                let who = short(&decision.approver_spn);
                let time = at(decision.decision_time);
                let counts = self.view.summary.counted.contains(&decision.approver_uuid);
                let state = match decision.action {
                    _ if !counts => Label::new("", format!("Does not count, {time}")),
                    ApprovalDecisionAction::Approve => {
                        Label::new("ok", format!("Approved, {time}"))
                    }
                    ApprovalDecisionAction::Reject => {
                        Label::new("bad", format!("Rejected, {time}"))
                    }
                };
                Decided {
                    who: if decision.approver_uuid == self.reader {
                        format!("{who} (you)")
                    } else {
                        who.to_string()
                    },
                    initials: initials(&decision.approver_spn),
                    comment: decision
                        .comment
                        .as_deref()
                        .map(visible)
                        .filter(|comment| !comment.is_empty()),
                    state,
                }
            })
            .collect()
    }
}

const OUTDATED: &str =
    "It is from before an upgrade, and nobody can decide on it any more. It has to be made again.";

impl RequestPage {
    fn new(
        navbar_ctx: NavbarCtx,
        open: &OpenDecisions,
        view: &ApprovalRequestView,
        reader: Uuid,
        privilege: PrivilegeDecision,
        refused: Option<Refused>,
    ) -> Self {
        let shown = Shown::new(view, reader, open.now);
        let request = shown.request();
        let other = |summary: &ApprovalRequestSummary| (path(summary.request.uuid), what(summary));
        let here = open
            .requests
            .iter()
            .position(|summary| summary.request.uuid == request.uuid);
        let (previous, next) = match here {
            Some(here) => (
                here.checked_sub(1).and_then(|at| open.requests.get(at)),
                open.requests.get(here + 1),
            ),
            None => (None, open.requests.first()),
        };
        let written = shown.written();
        RequestPage {
            path: path(request.uuid),
            crumb: match &shown.ask {
                Ask::Add { member } if *member != Member::Requester => {
                    format!("{} to {}", member.name(), shown.target())
                }
                _ => format!("{} to {}", shown.requester(), shown.target()),
            },
            message: shown.message(refused.as_ref()),
            requester: shown.requester().to_string(),
            no_words: written.is_empty().then_some(match shown.ask {
                Ask::Add { .. } => "Requests of this kind have no field for a reason. Ask if you are not sure what it is for.",
                _ => "No details were given.",
            }),
            written,
            facts: shown.facts(),
            way: match privilege {
                _ if !view.summary.can_decide => Way::None,
                PrivilegeDecision::Proceed => Way::Decide,
                PrivilegeDecision::ReauthRequired => Way::Confirm,
                PrivilegeDecision::ReadOnly => Way::ReadOnly,
            },
            comment: refused
                .and_then(|refused| refused.comment)
                .unwrap_or_default(),
            approvals: approvals(&view.summary),
            decided: shown.decided(),
            previous: previous.map(other),
            next: next.map(other),
            position: here.map(|at| format!("{} of {} waiting", at + 1, open.requests.len())),
            navbar_ctx: navbar_ctx.say(|band| shown.sentence(band).note(shown.note())),
        }
    }
}

/// Somebody who may not see a request gets the same answer as for one that does not exist.
fn is_hidden(err: &OperationError) -> bool {
    matches!(
        err,
        OperationError::AccessDenied | OperationError::NoMatchingEntries
    )
}

/// Did a page of this site send the form? The session cookie is `SameSite=Lax`, which lets other
/// hosts below the same domain through. Browsers send one of these headers with every form.
pub(super) fn is_same_origin(headers: &HeaderMap, origin: &Url) -> bool {
    match headers.get("sec-fetch-site") {
        Some(site) => site == "same-origin",
        None => headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value == origin.origin().ascii_serialization()),
    }
}

async fn render(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: ClientAuthInfo,
    domain_info: DomainInfoRead,
    request: Uuid,
    refused: Option<Refused>,
) -> axum::response::Result<Response> {
    let failed = |err| HtmxError::new(kopid, err, domain_info.clone());
    let (open, view) = match state
        .qe_r_ref
        .handle_access_request(client_auth_info.clone(), request, kopid.eventid)
        .await
    {
        Err(err) if is_hidden(&err) => return Ok(failure::not_found().await),
        result => result.map_err(failed)?,
    };
    let session = client_auth_info
        .pre_validated_session_metadata()
        .map_err(failed)?;
    let status = if refused.is_some() {
        StatusCode::CONFLICT
    } else {
        StatusCode::OK
    };
    let navbar_ctx =
        NavbarCtx::with_decisions(&client_auth_info, &domain_info, Page::Request, open.count());
    let page = RequestPage::new(
        navbar_ctx,
        &open,
        &view,
        session.uuid,
        session.privilege_decision(),
        refused,
    );
    // Going back asks the server again, and does not show the buttons of a decided request.
    Ok((status, [(header::CACHE_CONTROL, "no-store")], page).into_response())
}

pub(super) async fn view_request_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Path(request): Path<String>,
) -> axum::response::Result<Response> {
    let Ok(request) = Uuid::parse_str(&request) else {
        return Ok(failure::not_found().await);
    };
    render(&state, &kopid, client_auth_info, domain_info, request, None).await
}

/// Confirm the session, then come back to the request. Nothing is decided on the way.
pub(super) async fn view_request_confirm_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Path(request): Path<String>,
    jar: CookieJar,
) -> axum::response::Result<Response> {
    let Ok(request) = Uuid::parse_str(&request) else {
        return Ok(failure::not_found().await);
    };
    let session = client_auth_info
        .pre_validated_session_metadata()
        .map_err(|err| HtmxError::new(&kopid, err, domain_info.clone()))?;
    match session.privilege_decision() {
        PrivilegeDecision::Proceed => Ok(Redirect::to(&path(request)).into_response()),
        PrivilegeDecision::ReadOnly => render_readonly(domain_info, session, kopid).await,
        PrivilegeDecision::ReauthRequired => {
            let display_ctx = LoginDisplayCtx {
                domain_info,
                oauth2: None,
                reauth: Some(Reauth {
                    username: session.spn.clone(),
                    purpose: ReauthPurpose::Decision,
                }),
                error: None,
            };
            Ok(view_reauth_get(
                state,
                client_auth_info,
                kopid,
                jar,
                &path(request),
                display_ctx,
                ReauthRequest::GrantReadWrite,
            )
            .await)
        }
    }
}

#[derive(Deserialize)]
pub(super) struct DecisionForm {
    action: ApprovalDecisionAction,
    #[serde(default)]
    comment: String,
}

pub(super) async fn view_request_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Path(request): Path<String>,
    headers: HeaderMap,
    Form(form): Form<DecisionForm>,
) -> axum::response::Result<Response> {
    if !is_same_origin(&headers, &state.origin) {
        warn!("refused a decision that was not sent by a page of this site");
        return Ok(StatusCode::FORBIDDEN.into_response());
    }
    let Ok(request) = Uuid::parse_str(&request) else {
        return Ok(failure::not_found().await);
    };
    let failed = |err| HtmxError::new(&kopid, err, domain_info.clone());
    let session = client_auth_info
        .pre_validated_session_metadata()
        .map_err(failed)?;
    let reader = session.uuid;
    let action = form.action;
    let comment = form.comment.replace("\r\n", "\n").trim().to_string();
    let comment = (!comment.is_empty()).then_some(comment);

    // The server checks this again. Asked here, the answer can say what to do.
    if !matches!(session.privilege_decision(), PrivilegeDecision::Proceed) {
        let refused = Refused {
            action,
            comment,
            why: Refusal::Unconfirmed,
        };
        return render(
            &state,
            &kopid,
            client_auth_info,
            domain_info.clone(),
            request,
            Some(refused),
        )
        .await;
    }

    let result = state
        .qe_w_ref
        .handle_approval_request_decision(
            client_auth_info.clone(),
            request.to_string(),
            ApprovalDecisionRequest {
                action,
                comment: comment.clone(),
            },
            kopid.eventid,
        )
        .await;
    let result = match result {
        Err(
            err @ (OperationError::AccessDenied
            | OperationError::AP0003ApprovalNotUsable
            | OperationError::AP0004ApprovalRequestOutdated),
        ) => Err(err),
        Err(err) => return Err(failed(err).into()),
        Ok(()) => Ok(()),
    };

    // What the page says comes from the state after the decision.
    let after = state
        .qe_r_ref
        .handle_access_request(client_auth_info.clone(), request, kopid.eventid)
        .await;
    let recorded = match (&result, &after) {
        (Ok(()), Err(err)) if is_hidden(err) => {
            // The approval itself can take the right to see the request away.
            return super::decisions::recorded(
                &state,
                &kopid,
                client_auth_info,
                domain_info,
                action,
            )
            .await;
        }
        (Ok(()), _) => true,
        // The same decision sent twice, for example by a double click. It was counted once.
        (Err(_), Ok((_, view))) => view
            .summary
            .request
            .decisions
            .iter()
            .any(|decision| decision.approver_uuid == reader && decision.action == action),
        (Err(_), Err(_)) => false,
    };
    if recorded {
        return Ok(Redirect::to(&path(request)).into_response());
    }
    let refused = Refused {
        action,
        comment,
        why: Refusal::Server,
    };
    render(
        &state,
        &kopid,
        client_auth_info,
        domain_info.clone(),
        request,
        Some(refused),
    )
    .await
}

/// The rows of `requests`, by who can do what about them.
pub(super) struct Lists {
    pub(super) own: Vec<RequestRow>,
    /// Open, but the reader can't decide or did already.
    pub(super) others: Vec<RequestRow>,
    pub(super) decided: Vec<RequestRow>,
}

impl Lists {
    pub(super) fn new(history: &[ApprovalRequestSummary], now: OffsetDateTime) -> Self {
        let mut lists = Lists {
            own: Vec::new(),
            others: Vec::new(),
            decided: Vec::new(),
        };
        for summary in history {
            let list = if summary.is_own {
                &mut lists.own
            } else if Phase::of(&summary.request) == Phase::Open {
                &mut lists.others
            } else {
                &mut lists.decided
            };
            list.push(RequestRow::new(summary, now));
        }
        lists
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use kubidm_proto::v1::{ApprovalOperationMember, JitAccess};
    use std::collections::{BTreeMap, BTreeSet};
    use time::Duration;

    pub(crate) const EVIL: &str = "<script>alert(1)</script>";
    const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;
    const READER: Uuid = Uuid::from_u128(1);
    const OTHER: Uuid = Uuid::from_u128(2);
    const REQUESTER: Uuid = Uuid::from_u128(3);
    const TARGET: Uuid = Uuid::from_u128(4);
    const MEMBER: Uuid = Uuid::from_u128(5);

    pub(crate) fn summary(operation_type: ApprovalOperationType) -> ApprovalRequestSummary {
        ApprovalRequestSummary {
            request: ApprovalRequest {
                uuid: Uuid::nil(),
                policy_uuid: None,
                policy_name: Some("four_eyes".to_string()),
                operation_type,
                target_uuid: Some(TARGET),
                target_spn: "idm_admins@example.com".to_string(),
                requestor_uuid: Some(REQUESTER),
                requestor_spn: "wen@example.com".to_string(),
                created_at: NOW,
                expires_at: Some(NOW + Duration::minutes(15)),
                state: ApprovalRequestState::Pending,
                decisions: Vec::new(),
                escalation_level: 0,
                required_decisions: 2,
                operation_details: BTreeMap::new(),
                operation_member: None,
            },
            approvals: 0,
            counted: BTreeSet::new(),
            can_decide: true,
            is_own: false,
        }
    }

    fn view(operation_type: ApprovalOperationType) -> ApprovalRequestView {
        ApprovalRequestView {
            summary: summary(operation_type),
            lapsed: false,
            outdated: false,
            jit: None,
            target_is_high_privilege: true,
            target_description: None,
            target_memberof: Vec::new(),
            member_names: BTreeMap::new(),
        }
    }

    fn join(reason: &str) -> ApprovalRequestView {
        let mut view = view(ApprovalOperationType::GroupMembershipJustInTime);
        view.summary.request.operation_details = BTreeMap::from([
            ("duration_seconds".to_string(), "5400".to_string()),
            ("justification".to_string(), reason.to_string()),
        ]);
        view.jit = Some(JitAccess {
            uuid: Uuid::nil(),
            policy_name: None,
            group: Some(TARGET),
            group_spn: None,
            requester: Some(REQUESTER),
            requester_spn: None,
            justification: reason.to_string(),
            duration_seconds: 5400,
            created_at: NOW,
            request_expires_at: None,
            status: JitAccessStatus::Pending,
            valid_until: None,
            ended_at: None,
            decisions: Vec::new(),
            required_decisions: 2,
        });
        view
    }

    fn add() -> ApprovalRequestView {
        let mut view = view(ApprovalOperationType::GroupMembershipHighPrivilege);
        view.summary.request.operation_details =
            BTreeMap::from([("member".to_string(), MEMBER.to_string())]);
        view.summary.request.operation_member = Some(ApprovalOperationMember {
            uuid: MEMBER,
            name: Some("build_operators".to_string()),
            classes: vec!["group".to_string()],
            member_count: Some(1),
            approved_members: Some(vec![READER, OTHER]),
            members_changed: Some(false),
        });
        view.member_names = BTreeMap::from([(OTHER, "noor@example.com".to_string())]);
        view
    }

    fn decide(view: &mut ApprovalRequestView, who: Uuid, action: ApprovalDecisionAction) {
        view.summary.request.decisions.push(ApprovalDecision {
            approver_uuid: who,
            approver_spn: "ines@example.com".to_string(),
            decision_time: NOW,
            action,
            comment: Some("fine by me".to_string()),
        });
        view.summary.counted.insert(who);
        if action == ApprovalDecisionAction::Approve {
            view.summary.approvals += 1;
        }
        if who == READER {
            view.summary.can_decide = false;
        }
    }

    fn page_with(
        view: &ApprovalRequestView,
        privilege: PrivilegeDecision,
        refused: Option<Refused>,
    ) -> String {
        let open = OpenDecisions {
            requests: if view.summary.can_decide {
                vec![view.summary.clone()]
            } else {
                Vec::new()
            },
            reviews: Vec::new(),
            now: NOW,
        };
        let navbar_ctx = NavbarCtx::from_parts(
            &kubidmd_lib::server::DomainInfo::new_test().read(),
            &BTreeSet::new(),
            "ines@example.com",
            Page::Request,
            open.count(),
        );
        RequestPage::new(navbar_ctx, &open, view, READER, privilege, refused)
            .render()
            .expect("Failed to render")
    }

    fn page(view: &ApprovalRequestView) -> String {
        page_with(view, PrivilegeDecision::Proceed, None)
    }

    #[track_caller]
    fn has(html: &str, texts: &[&str]) {
        for text in texts {
            assert!(html.contains(text), "{text} in {html}");
        }
    }

    #[test]
    fn shows_the_whole_request_before_the_buttons() {
        let html = page(&join("INC-42: replace the certificate"));
        has(
            &html,
            &[
                " asks to join ",
                "<b>1 hour 30 minutes</b>",
                "2 approvals are needed. 15 minutes left to decide.",
                "High privilege group",
                "At most. It starts when the last approval is given, and ends by itself.",
                "four_eyes",
                "1 January 1970, 00:15 UTC",
                r#"<span class="k-count">1</span>"#,
            ],
        );
        let at = |text: &str| html.find(text).unwrap_or_else(|| panic!("{text}"));
        let order = [
            at("<dt>Asked by"),
            at("INC-42: replace the certificate"),
            at(r#"value="approve""#),
            at(r#"value="reject""#),
        ];
        assert!(order.is_sorted(), "{order:?}");
        // One form, which posts, and nothing in it has the focus.
        assert_eq!(html.matches("<form").count(), 1);
        assert!(html.contains(
            r#"<form method="post" action="/ui/decisions/request/00000000-0000-0000-0000-000000000000">"#
        ));
        assert!(!html.contains("autofocus"));

        let html = page(&add());
        has(
            &html,
            &[
                " wants to add ",
                "Group to add",
                "Until someone removes it",
                "With 2 entries in it",
                "<li>noor</li>",
                &format!("<li>{READER}</li>"),
                "no field for a reason",
            ],
        );
    }

    #[test]
    fn who_is_added() {
        let mut changed = add();
        let member = changed.summary.request.operation_member.as_mut();
        member.expect("a member").members_changed = Some(true);
        has(&page(&changed), &["Its members have changed"]);

        let mut gone = add();
        gone.summary.request.operation_member = None;
        has(
            &page(&gone),
            &["This entry no longer exists.", &MEMBER.to_string()],
        );

        let mut own = add();
        own.summary.request.requestor_uuid = Some(MEMBER);
        has(&page(&own), &["wants to add <b>themselves</b> to "]);
    }

    #[test]
    fn what_people_wrote_is_only_text() {
        let evil = format!("{EVIL}\u{202e}drawkcab\u{0}\u{200b} https://example.com/");
        let mut view = join(&evil);
        view.target_description = Some(evil.clone());
        view.target_memberof = vec![EVIL.to_string()];
        decide(&mut view, OTHER, ApprovalDecisionAction::Approve);
        view.summary.request.decisions[0].comment = Some(evil.clone());
        view.summary.request.decisions[0].approver_spn = EVIL.to_string();
        view.summary.request.requestor_spn = EVIL.to_string();
        view.summary.request.target_spn = EVIL.to_string();
        view.summary.request.policy_name = Some(EVIL.to_string());

        let mut other = join("x");
        other.jit = None;
        other.summary.request.operation_type = ApprovalOperationType::PrivilegeGrant;
        other.summary.request.operation_details = BTreeMap::from([(evil.clone(), evil.clone())]);
        for html in [page(&view), page(&other)] {
            assert!(!html.contains(EVIL));
            for hidden in ['\u{202e}', '\u{0}', '\u{200b}'] {
                assert!(!html.contains(hidden));
            }
            has(
                &html,
                &["\u{fffd}drawkcab\u{fffd}\u{fffd} https://example.com/"],
            );
            assert!(!html.contains(r#"href="https://example.com"#));
            // Never outside the box for it.
            for (before, _) in html.match_indices("drawkcab") {
                let before = &html[..before];
                let quote = before.rfind("k-quote\"").expect("no box");
                assert!(!before[quote..].contains("</section>"));
            }
        }
    }

    #[test]
    fn hidden_characters_are_replaced() {
        for (text, shown) in [
            (" a\r\nb\tc ", "a\nb c"),
            ("a\u{2066}b\u{2069}", "a\u{fffd}b\u{fffd}"),
            ("a\u{85}\u{1b}[0m", "a\u{fffd}\u{fffd}[0m"),
            ("a\u{e0041}", "a\u{fffd}"),
            ("مرحبا, नमस्ते, 👩‍💻", "مرحبا, नमस्ते, 👩‍💻"),
        ] {
            assert_eq!(visible(text), shown, "{text:?}");
        }
    }

    #[test]
    fn deciding_needs_a_confirmed_session() {
        let html = page_with(&join("x"), PrivilegeDecision::ReauthRequired, None);
        assert!(!html.contains("<form"));
        has(
            &html,
            &[r#"href="/ui/decisions/request/00000000-0000-0000-0000-000000000000/confirm""#],
        );
        let html = page_with(&join("x"), PrivilegeDecision::ReadOnly, None);
        assert!(!html.contains("<form") && !html.contains("/confirm"));
        has(&html, &["You can only read in this session."]);

        // The comment of a decision that came too late is not lost.
        let refused = Refused {
            action: ApprovalDecisionAction::Approve,
            comment: Some("checked with HR".to_string()),
            why: Refusal::Unconfirmed,
        };
        let html = page_with(&join("x"), PrivilegeDecision::ReauthRequired, Some(refused));
        has(
            &html,
            &["Your approval was not recorded.", "checked with HR"],
        );
    }

    #[test]
    fn says_what_became_of_it() {
        // One of two.
        let mut one = join("x");
        decide(&mut one, READER, ApprovalDecisionAction::Approve);
        let html = page(&one);
        has(
            &html,
            &[
                "You approved this on 1 January 1970, 00:00 UTC.",
                "The request is still open: 1 more approval is needed.",
                "Approvals, 1 of 2",
                "ines (you)",
                "fine by me",
            ],
        );
        assert!(!html.contains("<form") && !html.contains("k-note ok"));

        // Two of two.
        let mut on = one.clone();
        decide(&mut on, OTHER, ApprovalDecisionAction::Approve);
        on.summary.request.state = ApprovalRequestState::Approved;
        let jit = on.jit.as_mut().expect("a membership");
        jit.status = JitAccessStatus::Active;
        jit.valid_until = Some(NOW + Duration::hours(1));
        has(
            &page(&on),
            &[
                " is a member of ",
                "It ends by itself on 1 January 1970, 01:00 UTC.",
                "k-note ok",
                "Approvals, 2 of 2",
            ],
        );

        let mut added = add();
        added.summary.request.state = ApprovalRequestState::Approved;
        added.summary.can_decide = false;
        has(
            &page(&added),
            &[" can now be added to ", "wen can do this once, until"],
        );
        added.lapsed = true;
        has(&page(&added), &["can no longer be used"]);
        added.lapsed = false;
        added.summary.request.expires_at = Some(NOW);
        has(&page(&added), &["can no longer be used"]);

        for (state, words) in [
            (ApprovalRequestState::Rejected, "was rejected"),
            (ApprovalRequestState::Cancelled, "was cancelled"),
            (ApprovalRequestState::Expired, "has expired"),
            (ApprovalRequestState::Invalid, "is no longer valid"),
            (ApprovalRequestState::Consumed, " was added to "),
        ] {
            let mut over = add();
            over.summary.request.state = state;
            over.summary.can_decide = false;
            let html = page(&over);
            has(&html, &[words]);
            assert!(!html.contains("<form"), "{state}");
        }
    }

    #[test]
    fn says_why_a_decision_was_refused() {
        let refused = || {
            Some(Refused {
                action: ApprovalDecisionAction::Reject,
                comment: None,
                why: Refusal::Server,
            })
        };
        let mut gone = join("x");
        gone.summary.request.state = ApprovalRequestState::Cancelled;
        gone.summary.can_decide = false;
        let mut mine = join("x");
        decide(&mut mine, READER, ApprovalDecisionAction::Approve);
        let mut taken = join("x");
        taken.summary.can_decide = false;
        let mut old = taken.clone();
        old.outdated = true;
        for (view, why) in [
            (gone, "The request was cancelled in the meantime."),
            (mine, "You approved this on"),
            (taken, "Someone else may have decided in your place."),
            (old, "from before an upgrade"),
            (join("x"), "The request is still open, but"),
        ] {
            let html = page_with(&view, PrivilegeDecision::Proceed, refused());
            has(&html, &["Your rejection was not recorded.", why]);
        }
    }

    #[test]
    fn who_can_only_look() {
        let mut own = join("x");
        own.summary.can_decide = false;
        has(&page(&own), &["You can see this request, but not decide"]);
        own.summary.is_own = true;
        let html = page(&own);
        has(&html, &["This is your own request."]);
        assert!(!html.contains("<form"));
    }

    #[test]
    fn only_forms_of_this_site() {
        let origin = Url::parse("https://idm.example.com:8443/x").expect("a url");
        for (header, value, ok) in [
            ("sec-fetch-site", "same-origin", true),
            ("sec-fetch-site", "same-site", false),
            ("sec-fetch-site", "cross-site", false),
            ("sec-fetch-site", "none", false),
            ("origin", "https://idm.example.com:8443", true),
            ("origin", "https://idm.example.com", false),
            ("origin", "https://wiki.example.com", false),
            ("origin", "null", false),
            ("referer", "https://idm.example.com:8443/ui", false),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header, value.parse().expect("a header"));
            assert_eq!(is_same_origin(&headers, &origin), ok, "{header} {value}");
        }
    }

    #[test]
    fn durations_are_exact() {
        for (seconds, words) in [
            (45, "45 seconds"),
            (3600, "1 hour"),
            (5461, "1 hour 31 minutes 1 second"),
            (86400, "24 hours"),
        ] {
            assert_eq!(duration(seconds), words);
        }
    }
}
