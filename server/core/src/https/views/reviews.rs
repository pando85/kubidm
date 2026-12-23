//! Kubidm: the access reviews, and the page on which a reviewer decides who stays in a group.
//!
//! The rules are not here. `access_review_decide` in `kubidmd_lib` checks who may decide on whom, for
//! this page as for the API and the command line tool. The page sends with every choice what the
//! reviewer saw, and the server records nothing if somebody else decided on that member since.
//!
//! Reasons are written by people. They go through [visible] and into a `.k-quote`.

use super::{
    admin::Pager,
    band::{initials, Band},
    constants::Urls,
    decisions::{short, time_left},
    errors::HtmxError,
    failure,
    navbar::{NavbarCtx, Page},
    requests::{at, confirm, count, is_hidden, visible, Label, Message, Way},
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
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    Extension, Form,
};
use axum_extra::extract::cookie::CookieJar;
use kubidm_proto::{
    internal::OperationError,
    v1::{
        AccessReviewAction, AccessReviewBlocker, AccessReviewDecision, AccessReviewMember,
        AccessReviewMemberKind, AccessReviewOutcome, AccessReviewPrincipal, AccessReviewRunState,
    },
};
use kubidmd_lib::{
    prelude::ClientAuthInfo,
    server::access_review::{
        AccessReviewChoice, AccessReviewRunRow, AccessReviewRunView, AccessReviewSaved,
    },
};
use kubidmd_lib_bindings::session::PrivilegeDecision;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;
use uuid::Uuid;

/// Far below the most decisions that the server takes at once.
const PER_PAGE: usize = 50;
/// How many names a message lists.
const NAMES: usize = 3;

pub(super) fn path(run: Uuid) -> String {
    format!("{}/review/{run}", Urls::Decisions)
}

pub(super) fn day(time: OffsetDateTime) -> String {
    let time = time.checked_to_offset(time::UtcOffset::UTC).unwrap_or(time);
    format!("{} {} {}", time.day(), time.month(), time.year())
}

/// Why a review was cancelled, as a sentence. The server wrote the reason, as part of one.
fn why_cancelled(reason: Option<&str>) -> String {
    match reason {
        Some("cancelled by an administrator") => "An administrator cancelled it.".to_string(),
        Some(reason) => format!("The reason: {reason}."),
        None => "No reason is known.".to_string(),
    }
}

/// The name without the domain. An entry that was gone when the review started has none.
fn name_of(uuid: Uuid, spn: Option<&str>) -> String {
    spn.map_or_else(|| uuid.to_string(), |spn| short(spn).to_string())
}

fn name(principal: &AccessReviewPrincipal) -> String {
    name_of(principal.uuid, principal.spn.as_deref())
}

/// The first few names, and how many more there are.
fn names(all: &[String]) -> String {
    let mut words = all
        .iter()
        .take(NAMES)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if let Some(more) = all.len().checked_sub(NAMES).filter(|more| *more > 0) {
        words.push_str(&format!(" and {more} more"));
    }
    words
}

/// The counts that are not zero, as a sentence.
fn results(row: &AccessReviewRunRow) -> String {
    let parts: Vec<_> = [
        (row.kept, "kept"),
        (row.removed, "removed"),
        (row.not_removed, "could not be removed"),
        (row.still_member, "still in it another way"),
        (row.already_gone, "had left already"),
    ]
    .into_iter()
    .filter(|(number, _)| *number > 0)
    .map(|(number, words)| format!("{number} {words}"))
    .collect();
    if parts.is_empty() {
        return "It had no members".to_string();
    }
    parts.join(", ")
}

/// A row in the list of reviews.
struct RunRow {
    href: String,
    group: String,
    detail: String,
    state: Label,
}

impl RunRow {
    /// `waits`: the reader can decide on someone whom nobody decided on yet.
    fn new(row: &AccessReviewRunRow, waits: bool) -> Self {
        let run = &row.summary;
        let over = run.finished.unwrap_or(run.deadline);
        let (detail, state) = match run.state {
            AccessReviewRunState::Open => {
                let rest = if waits {
                    ""
                } else {
                    " There is nothing left for you to decide."
                };
                (
                    format!(
                        "{} of {} decided.{rest}",
                        run.decided_count,
                        count(run.member_count as usize, "member")
                    ),
                    Label::new(
                        if waits { "wait" } else { "" },
                        format!("Closes {}", day(run.deadline)),
                    ),
                )
            }
            AccessReviewRunState::Closing | AccessReviewRunState::Unknown => (
                "The decisions are carried out within a few minutes.".to_string(),
                Label::new("", "Closing"),
            ),
            AccessReviewRunState::Closed => {
                let missed = row.not_removed + row.still_member > 0;
                (
                    format!("{}.", results(row)),
                    Label::new(
                        if missed { "wait" } else { "ok" },
                        format!("Closed {}", day(over)),
                    ),
                )
            }
            AccessReviewRunState::Cancelled => (
                why_cancelled(run.cancel_reason.as_deref()),
                Label::new("off", format!("Cancelled {}", day(over))),
            ),
        };
        RunRow {
            href: path(run.uuid),
            group: name(&run.group),
            detail: format!("{}. {detail}", run.review_name),
            state,
        }
    }
}

#[derive(Template, WebTemplate)]
#[template(path = "access_reviews.html")]
struct ReviewsPage {
    navbar_ctx: NavbarCtx,
    open: Vec<RunRow>,
    over: Vec<RunRow>,
}

impl ReviewsPage {
    fn new(navbar_ctx: NavbarCtx, waiting: &OpenDecisions, rows: &[AccessReviewRunRow]) -> Self {
        let waits: BTreeSet<_> = waiting.reviews.iter().map(|run| run.uuid).collect();
        let list = |over: bool| {
            rows.iter().filter(move |row| {
                over == matches!(
                    row.summary.state,
                    AccessReviewRunState::Closed | AccessReviewRunState::Cancelled
                )
            })
        };
        let show = |row: &AccessReviewRunRow| RunRow::new(row, waits.contains(&row.summary.uuid));
        // The library returns the last deadline first. Of the open ones, the next is on top.
        let mut open: Vec<_> = list(false).collect();
        open.reverse();
        ReviewsPage {
            navbar_ctx: navbar_ctx.say(|band| {
                let band = match waiting.reviews.len() {
                    0 => band
                        .strong("No access review")
                        .text(" needs your decisions"),
                    1 => band.strong("1 access review").text(" needs your decisions"),
                    number => band
                        .strong(format!("{number} access reviews"))
                        .text(" need your decisions"),
                };
                match waiting.reviews.as_slice() {
                    [] => band,
                    [first, rest @ ..] => band.note(format!(
                        "{} closes on {}. {}.",
                        if rest.is_empty() {
                            "It"
                        } else {
                            "The first one"
                        },
                        day(first.deadline),
                        time_left(waiting.now, first.deadline)
                    )),
                }
            }),
            open: open.into_iter().map(show).collect(),
            over: list(true).map(show).collect(),
        }
    }
}

/// Which members the page lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Show {
    Undecided,
    Remove,
    Keep,
    All,
}

impl Show {
    const EACH: [Show; 4] = [Show::Undecided, Show::Remove, Show::Keep, Show::All];

    /// In the address.
    fn name(self) -> &'static str {
        match self {
            Show::Undecided => "undecided",
            Show::Remove => "remove",
            Show::Keep => "keep",
            Show::All => "all",
        }
    }

    fn words(self) -> &'static str {
        match self {
            Show::Undecided => "Undecided",
            Show::Remove => "Remove",
            Show::Keep => "Keep",
            Show::All => "All",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        Self::EACH.into_iter().find(|show| show.name() == name)
    }

    fn has(self, member: &AccessReviewMember) -> bool {
        let action = member.decision.as_ref().map(|decision| decision.action);
        match self {
            Show::Undecided => action.is_none(),
            Show::Remove => action == Some(AccessReviewAction::Remove),
            Show::Keep => action == Some(AccessReviewAction::Keep),
            Show::All => true,
        }
    }
}

struct Tab {
    href: String,
    words: &'static str,
    number: usize,
    is_current: bool,
}

/// What a reviewer can choose for a member.
struct Choice {
    /// The record with the decision that the page shows, or nothing.
    seen: String,
    /// The decision that the page shows, or nothing.
    saved: &'static str,
    keep: bool,
    remove: bool,
    reason: String,
    /// The page shows a choice that was not saved.
    is_unsaved: bool,
}

enum Pick {
    Choice(Choice),
    Fixed(Label),
}

/// A member in the table.
struct MemberRow {
    id: Uuid,
    name: String,
    initials: Option<String>,
    is_group: bool,
    kind: Option<String>,
    /// The decision and what else the reviewer should know.
    lines: Vec<String>,
    /// A membership that ends by itself.
    ends: Option<Label>,
    warning: Option<String>,
    /// The reason of the decision, and whose it is.
    quote: Option<(String, String)>,
    pick: Pick,
}

#[derive(Template, WebTemplate)]
#[template(path = "access_review.html")]
struct ReviewPage {
    navbar_ctx: NavbarCtx,
    path: String,
    group: String,
    message: Option<Message>,
    /// What happens with the decisions.
    rule: String,
    way: Way,
    /// Are there choices that could not be saved, because the session was not confirmed?
    is_unconfirmed: bool,
    /// Can something be chosen on this page?
    has_choices: bool,
    tabs: Vec<Tab>,
    show: &'static str,
    page: usize,
    rows: Vec<MemberRow>,
    pager: Option<Pager>,
}

/// Why nothing was saved.
enum Refusal {
    /// The session is not a confirmed one.
    Unconfirmed,
    /// Someone else decided on these members.
    Changed(BTreeSet<Uuid>),
    /// The server refused it, and may have said why.
    Server(Option<String>),
}

/// What a form had, when nothing was saved.
struct Refused {
    why: Refusal,
    /// The members in the form.
    rows: BTreeSet<Uuid>,
    choices: BTreeMap<Uuid, AccessReviewChoice>,
}

/// What the address asks for.
#[derive(Default)]
struct Look {
    show: Option<Show>,
    page: usize,
    /// Did the reviewer come from saving, and was there something new?
    saved: Option<bool>,
}

/// A run as `reader` sees it at `now`.
struct Shown<'a> {
    view: &'a AccessReviewRunView,
    reader: Uuid,
    now: OffsetDateTime,
}

impl Shown<'_> {
    fn is_open(&self) -> bool {
        self.view.run.summary.state == AccessReviewRunState::Open
    }

    fn group(&self) -> String {
        name(&self.view.run.summary.group)
    }

    fn number(&self, show: Show) -> usize {
        self.view
            .run
            .members
            .iter()
            .filter(|member| show.has(member))
            .count()
    }

    /// Can the reader decide on someone whom nobody decided on yet?
    fn waits(&self) -> bool {
        self.view.can_decide
            && self
                .view
                .run
                .members
                .iter()
                .any(|member| member.decision.is_none() && !self.is_conflict(member.uuid))
    }

    fn is_conflict(&self, member: Uuid) -> bool {
        self.view.conflicts.contains(&member)
    }

    fn who(&self, principal: &AccessReviewPrincipal) -> String {
        if principal.uuid == self.reader {
            "you".to_string()
        } else {
            name(principal)
        }
    }

    fn sentence(&self, band: Band) -> Band {
        let run = &self.view.run;
        let group = self.group();
        let closes = format!("It closes on {}.", at(run.summary.deadline));
        let removals = || {
            let number = self.number(Show::Remove);
            let verb = if number == 1 { "is" } else { "are" };
            format!("{} {verb} to be removed. {closes}", count(number, "member"))
        };
        match run.summary.state {
            AccessReviewRunState::Open if self.waits() => {
                band.text("Decide who stays in ").group(group).note(format!(
                    "{} of {} are decided. {closes} {}.",
                    run.summary.decided_count,
                    run.summary.member_count,
                    time_left(self.now, run.summary.deadline)
                ))
            }
            AccessReviewRunState::Open if self.view.can_decide => band
                .text("Everyone you can decide on in ")
                .group(group)
                .text(" is decided")
                .note(removals()),
            AccessReviewRunState::Open => band
                .text("Others decide who stays in ")
                .group(group)
                .note(removals()),
            AccessReviewRunState::Closing | AccessReviewRunState::Unknown => band
                .text("The review of ")
                .group(group)
                .text(" is closing")
                .note("The decisions are carried out within a few minutes."),
            AccessReviewRunState::Closed => band
                .text("The review of ")
                .group(group)
                .text(" is closed")
                .note(self.finished()),
            AccessReviewRunState::Cancelled => band
                .text("The review of ")
                .group(group)
                .text(" was cancelled")
                .note(self.finished()),
        }
    }

    fn finished(&self) -> String {
        let summary = &self.view.run.summary;
        let time = at(summary.finished.unwrap_or(summary.deadline));
        let ended = format!("It ended on {time}.");
        if summary.state != AccessReviewRunState::Cancelled {
            return ended;
        }
        format!(
            "{ended} {}",
            why_cancelled(summary.cancel_reason.as_deref())
        )
    }

    fn rule(&self) -> String {
        let run = &self.view.run;
        match run.summary.state {
            AccessReviewRunState::Open => {
                let undecided = match run.summary.undecided {
                    AccessReviewAction::Keep => "kept",
                    AccessReviewAction::Remove => "removed",
                };
                format!(
                    "Members you remove lose the group when the review closes, not before. Until \
                     then every reviewer can change a decision. Whoever is still undecided at the \
                     end is {undecided}."
                )
            }
            AccessReviewRunState::Closing | AccessReviewRunState::Unknown => {
                "Nobody can decide any more.".to_string()
            }
            AccessReviewRunState::Cancelled => {
                "This server removed nobody, and nobody can decide any more.".to_string()
            }
            AccessReviewRunState::Closed => {
                let mut words =
                    "The decisions were carried out, as far as they could be. The list \
                                 shows the members from when the review started."
                        .to_string();
                if let Some(added) = run.added_since_start.filter(|added| *added > 0) {
                    words.push_str(&format!(
                        " Added later and not reviewed: {}.",
                        count(added as usize, "member")
                    ));
                }
                if run.late_decisions > 0 {
                    words.push_str(
                        " Some decisions reached this server only after the review was closed, and \
                         were not carried out.",
                    );
                }
                words
            }
        }
    }

    /// Who decided what, and when.
    fn decision(&self, decision: &AccessReviewDecision) -> String {
        let did = match decision.action {
            AccessReviewAction::Keep => "Kept",
            AccessReviewAction::Remove => "Removed",
        };
        format!(
            "{did} by {}, {}",
            self.who(&decision.reviewer),
            at(decision.time)
        )
    }

    fn lines(&self, member: &AccessReviewMember) -> Vec<String> {
        let mut lines = Vec::new();
        match &member.decision {
            Some(decision) => lines.push(self.decision(decision)),
            None if self.is_open() => lines.push("Not decided yet".to_string()),
            None => lines.push("Nobody decided".to_string()),
        }
        if let Some(void) = &member.void_decision {
            lines.push(format!(
                "Does not count, as this reviewer could no longer decide when the review closed: {}",
                self.decision(void)
            ));
        }
        if self.view.can_decide && self.is_conflict(member.uuid) {
            lines.push(if member.uuid == self.reader {
                "This is you. Another reviewer decides.".to_string()
            } else {
                "This concerns your own account. Another reviewer decides.".to_string()
            });
        }
        if self.is_open()
            && matches!(
                member.kind,
                AccessReviewMemberKind::Group | AccessReviewMemberKind::DynamicGroup
            )
        {
            lines.push(
                "Remove takes out everyone who is in it only through this group.".to_string(),
            );
        }
        if !member.also_through.is_empty() {
            let through: Vec<_> = member.also_through.iter().map(name).collect();
            let through = names(&through);
            lines.push(if self.is_open() {
                format!("Also a member through {through}, and stays one after Remove.")
            } else {
                format!("Also a member through {through}.")
            });
        }
        lines
    }

    fn warning(&self, member: &AccessReviewMember) -> Option<String> {
        let blocker = member.blocker?;
        if member.outcome.is_some() {
            return Some(format!("Not removed: {blocker}."));
        }
        let why = match blocker {
            AccessReviewBlocker::DynamicRule => {
                "Remove has no effect: a rule makes them a member. The rule has to be changed."
            }
            AccessReviewBlocker::Synchronised => {
                "Remove has no effect: the group comes from another directory, and has to be \
                 changed there."
            }
            AccessReviewBlocker::BuiltIn => {
                "Remove has no effect: this built-in entry has to stay in a protected group."
            }
            AccessReviewBlocker::NoReviewer => {
                "No reviewer may decide on this member. If it stays so, they are kept."
            }
            other => return Some(format!("Remove may have no effect: {other}.")),
        };
        Some(why.to_string())
    }

    fn fixed(&self, member: &AccessReviewMember) -> Label {
        match member.outcome {
            Some(AccessReviewOutcome::Kept) => return Label::new("ok", "Kept"),
            Some(AccessReviewOutcome::Removed) => return Label::new("bad", "Removed"),
            Some(AccessReviewOutcome::StillMember) => {
                return Label::new("wait", "Still a member another way")
            }
            Some(AccessReviewOutcome::AlreadyGone) => return Label::new("", "Had left already"),
            Some(AccessReviewOutcome::NotRemoved) => return Label::new("wait", "Not removed"),
            Some(AccessReviewOutcome::Unknown) => return Label::new("", "Unknown"),
            None => {}
        }
        if self.view.run.summary.state == AccessReviewRunState::Cancelled {
            return Label::new("", "Not carried out");
        }
        if self.view.can_decide && self.is_conflict(member.uuid) {
            return Label::new("own", "Not yours");
        }
        match member.decision.as_ref().map(|decision| decision.action) {
            Some(AccessReviewAction::Keep) => Label::new("ok", "Keep"),
            Some(AccessReviewAction::Remove) => Label::new("bad", "Remove"),
            None => Label::new("", "Undecided"),
        }
    }

    /// `can_choose`: the page has a form. `refused`: what was in it before.
    fn row(
        &self,
        member: &AccessReviewMember,
        can_choose: bool,
        refused: Option<&Refused>,
    ) -> MemberRow {
        let mut lines = self.lines(member);
        let decided = member.decision.as_ref().map(|decision| decision.action);
        let chosen = refused
            .and_then(|refused| refused.choices.get(&member.uuid))
            .filter(|choice| Some(choice.action) != decided);
        let changed = refused.is_some_and(
            |refused| matches!(&refused.why, Refusal::Changed(changed) if changed.contains(&member.uuid)),
        );
        if changed {
            lines.push(
                "This was decided in the meantime, and your choice was not saved.".to_string(),
            );
        }

        let pick = if can_choose && !self.is_conflict(member.uuid) {
            // Whoever was overtaken looks again and chooses again.
            let chosen = chosen.filter(|_| !changed);
            let action = chosen.map(|choice| choice.action).or(decided);
            Pick::Choice(Choice {
                seen: self
                    .view
                    .latest
                    .get(&member.uuid)
                    .map_or_else(String::new, Uuid::to_string),
                saved: match decided {
                    Some(AccessReviewAction::Keep) => "keep",
                    Some(AccessReviewAction::Remove) => "remove",
                    None => "",
                },
                keep: action == Some(AccessReviewAction::Keep),
                remove: action == Some(AccessReviewAction::Remove),
                reason: chosen
                    .and_then(|choice| choice.reason.clone())
                    .unwrap_or_default(),
                is_unsaved: chosen.is_some(),
            })
        } else {
            Pick::Fixed(self.fixed(member))
        };

        let nested = |what: &str| match member.nested_members {
            Some(number) => format!("{what}, {}", count(number as usize, "direct member")),
            None => what.to_string(),
        };
        MemberRow {
            id: member.uuid,
            name: name_of(member.uuid, member.spn.as_deref()),
            initials: member.spn.as_deref().and_then(initials),
            is_group: matches!(
                member.kind,
                AccessReviewMemberKind::Group | AccessReviewMemberKind::DynamicGroup
            ),
            kind: match member.kind {
                AccessReviewMemberKind::Person => None,
                AccessReviewMemberKind::ServiceAccount => Some("Service account".to_string()),
                AccessReviewMemberKind::Group => Some(nested("Group")),
                AccessReviewMemberKind::DynamicGroup => Some(nested("Group with a rule")),
                AccessReviewMemberKind::Other => Some("Other entry".to_string()),
            },
            ends: member.valid_until.filter(|_| self.is_open()).map(|until| {
                Label::new(
                    "wait",
                    match member.valid_from.filter(|from| *from > self.now) {
                        Some(from) => {
                            format!("Starts {}, ends {} anyway", day(from), day(until))
                        }
                        None => format!("Ends {} anyway", day(until)),
                    },
                )
            }),
            warning: self.warning(member),
            quote: member.decision.as_ref().and_then(|decision| {
                let reason = visible(decision.reason.as_deref()?);
                (!reason.is_empty()).then(|| {
                    (
                        format!("Reason of {}", self.who(&decision.reviewer)),
                        reason,
                    )
                })
            }),
            lines,
            pick,
        }
    }

    fn message(&self, look: &Look, refused: Option<&Refused>) -> Option<Message> {
        let Some(refused) = refused else {
            let (class, words) = if look.saved? {
                ("ok", "Your decisions are saved.")
            } else {
                ("", "There was nothing new to save.")
            };
            return Some(Message {
                class,
                lines: vec![words.to_string()],
            });
        };
        let state = self.view.run.summary.state;
        let mut lines = vec!["Your decisions were not saved.".to_string()];
        lines.push(match &refused.why {
            _ if state == AccessReviewRunState::Cancelled => {
                "The review was cancelled in the meantime.".to_string()
            }
            _ if state != AccessReviewRunState::Open => {
                "The review has closed in the meantime.".to_string()
            }
            _ if !self.view.can_decide => "You can't decide in this review any more.".to_string(),
            Refusal::Unconfirmed => {
                "Your session is not confirmed any more. Your choices are still marked below: \
                 confirm in a new tab, then come back to this one and save again."
                    .to_string()
            }
            Refusal::Changed(changed) => {
                let changed: Vec<_> = self
                    .view
                    .run
                    .members
                    .iter()
                    .filter(|member| changed.contains(&member.uuid))
                    .map(|member| name_of(member.uuid, member.spn.as_deref()))
                    .collect();
                format!(
                    "In the meantime there is another decision on {}. Look at it, and choose again \
                     if you disagree. Your other choices are still marked: save them again.",
                    names(&changed)
                )
            }
            Refusal::Server(Some(why)) => format!("The server says: {}.", visible(why)),
            Refusal::Server(None) => {
                "There is a member on whom you can't decide any more. Your other choices are still \
                 marked: save them again."
                    .to_string()
            }
        });
        Some(Message {
            class: "bad",
            lines,
        })
    }
}

impl ReviewPage {
    fn new(
        navbar_ctx: NavbarCtx,
        view: &AccessReviewRunView,
        reader: Uuid,
        now: OffsetDateTime,
        privilege: PrivilegeDecision,
        look: &Look,
        refused: Option<&Refused>,
    ) -> Self {
        let shown = Shown { view, reader, now };
        let path = path(view.run.summary.uuid);
        let show = look.show.unwrap_or(if shown.waits() {
            Show::Undecided
        } else {
            Show::All
        });
        let link = |show: Show, page: usize| format!("{path}?show={}&page={page}", show.name());

        // After a refusal, the members of the form, whatever is decided on them by now.
        let mut members: Vec<_> = view
            .run
            .members
            .iter()
            .filter(|member| match refused {
                Some(refused) => refused.rows.contains(&member.uuid),
                None => show.has(member),
            })
            .collect();
        members.sort_by_cached_key(|member| {
            (name_of(member.uuid, member.spn.as_deref()), member.uuid)
        });
        let total = members.len();
        let pages = total.div_ceil(PER_PAGE).max(1);
        let page = look.page.clamp(1, pages);
        let before = (page - 1) * PER_PAGE;

        let way = Way::new(view.can_decide, privilege);
        let is_unconfirmed = matches!(way, Way::Confirm)
            && refused.is_some_and(|refused| matches!(refused.why, Refusal::Unconfirmed));
        let can_choose = is_unconfirmed || matches!(way, Way::Decide);
        let rows: Vec<_> = members
            .into_iter()
            .skip(before)
            .take(PER_PAGE)
            .map(|member| shown.row(member, can_choose, refused))
            .collect();

        ReviewPage {
            group: shown.group(),
            message: shown.message(look, refused),
            rule: shown.rule(),
            way,
            is_unconfirmed,
            has_choices: rows.iter().any(|row| matches!(row.pick, Pick::Choice(_))),
            tabs: Show::EACH
                .into_iter()
                .map(|each| Tab {
                    href: link(each, 1),
                    words: each.words(),
                    number: shown.number(each),
                    is_current: each == show,
                })
                .collect(),
            show: show.name(),
            page,
            pager: (pages > 1).then(|| Pager {
                first: before + 1,
                last: before + rows.len(),
                total,
                page,
                pages,
                previous: (page > 1).then(|| link(show, page - 1)),
                next: (page < pages).then(|| link(show, page + 1)),
            }),
            rows,
            navbar_ctx: navbar_ctx.say(|band| shown.sentence(band)),
            path,
        }
    }
}

/// What the form sent.
struct Sent {
    look: Look,
    rows: BTreeSet<Uuid>,
    choices: BTreeMap<Uuid, AccessReviewChoice>,
}

/// `None` if our page can't have sent this.
fn parse(fields: Vec<(String, String)>) -> Option<Sent> {
    let mut look = Look::default();
    let mut seen: BTreeMap<Uuid, Option<Uuid>> = BTreeMap::new();
    let mut actions = BTreeMap::new();
    let mut reasons = BTreeMap::new();
    for (field, value) in fields {
        let Some((what, member)) = field.split_once('.') else {
            match field.as_str() {
                "show" => look.show = Show::parse(&value),
                "page" => look.page = value.parse().unwrap_or(1),
                _ => return None,
            }
            continue;
        };
        let member = Uuid::parse_str(member).ok()?;
        match (what, value.as_str()) {
            ("seen", "") => {
                seen.insert(member, None);
            }
            ("seen", record) => {
                seen.insert(member, Some(Uuid::parse_str(record).ok()?));
            }
            ("do", "keep") => {
                actions.insert(member, AccessReviewAction::Keep);
            }
            ("do", "remove") => {
                actions.insert(member, AccessReviewAction::Remove);
            }
            ("why", reason) => {
                reasons.insert(member, reason.trim().to_string());
            }
            _ => return None,
        }
    }
    let choices = actions
        .into_iter()
        .map(|(member, action)| {
            // The page asks for a reason only with Remove.
            let reason = reasons
                .remove(&member)
                .filter(|reason| action == AccessReviewAction::Remove && !reason.is_empty());
            let choice = AccessReviewChoice {
                member,
                seen: *seen.get(&member)?,
                action,
                reason,
            };
            Some((member, choice))
        })
        .collect::<Option<BTreeMap<_, _>>>()?;
    Some(Sent {
        look,
        rows: seen.into_keys().collect(),
        choices,
    })
}

pub(super) async fn view_reviews_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    let (open, rows) = state
        .qe_r_ref
        .handle_all_reviews(client_auth_info.clone(), kopid.eventid)
        .await
        .map_err(|err| HtmxError::new(&kopid, err, domain_info.clone()))?;
    let navbar_ctx =
        NavbarCtx::with_decisions(&client_auth_info, &domain_info, Page::Reviews, Some(&open));
    Ok(ReviewsPage::new(navbar_ctx, &open, &rows).into_response())
}

async fn render(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    domain_info: &DomainInfoRead,
    run: Uuid,
    look: &Look,
    refused: Option<&Refused>,
) -> axum::response::Result<Response> {
    let failed = |err| HtmxError::new(kopid, err, domain_info.clone());
    let (open, view) = match state
        .qe_r_ref
        .handle_access_review(client_auth_info.clone(), run, kopid.eventid)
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
        NavbarCtx::with_decisions(client_auth_info, domain_info, Page::Review, Some(&open));
    let page = ReviewPage::new(
        navbar_ctx,
        &view,
        session.uuid,
        open.now,
        session.privilege_decision(),
        look,
        refused,
    );
    Ok((status, page).into_response())
}

/// As text, so that an address with nonsense in it still shows the page.
#[derive(Deserialize)]
pub(super) struct LookQuery {
    show: Option<String>,
    page: Option<String>,
    saved: Option<String>,
}

impl From<LookQuery> for Look {
    fn from(query: LookQuery) -> Self {
        Look {
            show: query.show.as_deref().and_then(Show::parse),
            page: query
                .page
                .and_then(|page| page.parse().ok())
                .unwrap_or_default(),
            saved: query.saved.map(|saved| saved != "0"),
        }
    }
}

pub(super) async fn view_review_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Path(run): Path<String>,
    Query(query): Query<LookQuery>,
) -> axum::response::Result<Response> {
    let Ok(run) = Uuid::parse_str(&run) else {
        return Ok(failure::not_found().await);
    };
    render(
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        run,
        &query.into(),
        None,
    )
    .await
}

pub(super) async fn view_review_confirm_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Path(run): Path<String>,
    jar: CookieJar,
) -> axum::response::Result<Response> {
    let Ok(run) = Uuid::parse_str(&run) else {
        return Ok(failure::not_found().await);
    };
    confirm(
        state,
        kopid,
        client_auth_info,
        domain_info,
        jar,
        &path(run),
        "an access review",
    )
    .await
}

/// Only reached through [`super::guard::own_pages_only`].
pub(super) async fn view_review_post(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
    Path(run): Path<String>,
    Form(fields): Form<Vec<(String, String)>>,
) -> axum::response::Result<Response> {
    let Ok(run) = Uuid::parse_str(&run) else {
        return Ok(failure::not_found().await);
    };
    let Some(sent) = parse(fields) else {
        return Ok(StatusCode::UNPROCESSABLE_ENTITY.into_response());
    };
    let failed = |err| HtmxError::new(&kopid, err, domain_info.clone());
    let session = client_auth_info
        .pre_validated_session_metadata()
        .map_err(failed)?;

    // The server checks this again. Asked here, the answer can say what to do.
    let why = if matches!(session.privilege_decision(), PrivilegeDecision::Proceed) {
        let choices: Vec<_> = sent.choices.values().cloned().collect();
        let saved = state
            .qe_w_ref
            .handle_access_review_save(client_auth_info.clone(), run, &choices, kopid.eventid)
            .await;
        match saved {
            Ok(AccessReviewSaved::Recorded(number)) => {
                // Without `show`, the page chooses: the next undecided ones, or everybody.
                let look = match sent.look.show {
                    Some(show) if show != Show::Undecided => {
                        format!("show={}&page={}&", show.name(), sent.look.page)
                    }
                    _ => String::new(),
                };
                let to = format!("{}?{look}saved={}", path(run), u8::from(number > 0));
                return Ok(Redirect::to(&to).into_response());
            }
            Ok(AccessReviewSaved::Changed(members)) => Refusal::Changed(members),
            Err(
                OperationError::AccessDenied
                | OperationError::AR0001AccessReviewNotOpen
                | OperationError::AR0002AccessReviewOwnMembership,
            ) => Refusal::Server(None),
            // Such as too many decisions of one person.
            Err(OperationError::InvalidAttribute(why)) => Refusal::Server(Some(why)),
            Err(err) => return Err(failed(err).into()),
        }
    } else {
        Refusal::Unconfirmed
    };
    let refused = Refused {
        why,
        rows: sent.rows,
        choices: sent.choices,
    };
    render(
        &state,
        &kopid,
        &client_auth_info,
        &domain_info,
        run,
        &sent.look,
        Some(&refused),
    )
    .await
}

#[cfg(test)]
#[path = "reviews_tests.rs"]
mod tests;
