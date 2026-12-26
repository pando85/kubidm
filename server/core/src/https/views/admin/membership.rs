//! Kubidm: how long memberships last, in words, and adding someone to a group. The pages of a group
//! and of a person share it. The rules are in the library, see `kubidmd_lib::server::time_bounded`.

use super::shared::{is_rule_error, is_unknown_name, Refusal, Visit};
use crate::https::views::{
    requests::{at, Label},
    reviews::day,
};
use axum::http::StatusCode;
use kubidm_proto::{
    attribute::Attribute, internal::OperationError, v1::TimeBoundedMemberGrantRequest,
};
use kubidmd_lib::{
    constants::EntryClass,
    filter::{f_eq, Filter},
    prelude::Uuid,
    server::directory::{DirectoryRecord, DirectoryTerm},
};
use std::collections::BTreeMap;
use time::{Date, Month, OffsetDateTime, Time};

/// The last second of a day. The pages let people choose a day, and it is still part of the
/// membership.
const END_OF_DAY: Time = match Time::from_hms(23, 59, 59) {
    Ok(time) => time,
    Err(_) => Time::MIDNIGHT,
};

/// When a membership ends. A membership that ends with a day needs no time.
fn end(until: OffsetDateTime) -> String {
    let utc = until
        .checked_to_offset(time::UtcOffset::UTC)
        .unwrap_or(until);
    if utc.time().as_hms() == END_OF_DAY.as_hms() {
        day(utc)
    } else {
        at(utc)
    }
}

/// The end of a membership. `None` if it has no end.
pub(super) fn end_label(term: &DirectoryTerm) -> Option<Label> {
    let words = match term {
        DirectoryTerm::Lasting => return None,
        DirectoryTerm::Until(until) | DirectoryTerm::Approved(Some(until)) => {
            format!("Until {}", end(*until))
        }
        DirectoryTerm::Later(from, until) => {
            format!("From {} until {}", day(*from), end(*until))
        }
        DirectoryTerm::Approved(None) => "For a limited time".to_string(),
    };
    Some(Label::new("wait", words))
}

/// The ends that the reader can see, the first one first.
pub(super) fn ends(terms: &BTreeMap<Uuid, DirectoryTerm>) -> Vec<OffsetDateTime> {
    let mut ends: Vec<_> = terms
        .values()
        .filter_map(|term| match term {
            DirectoryTerm::Until(until)
            | DirectoryTerm::Later(_, until)
            | DirectoryTerm::Approved(Some(until)) => Some(*until),
            DirectoryTerm::Lasting | DirectoryTerm::Approved(None) => None,
        })
        .collect();
    ends.sort_unstable();
    ends
}

/// A line about the memberships of one person that end.
pub(super) fn ends_note(terms: &BTreeMap<Uuid, DirectoryTerm>) -> Option<String> {
    match ends(terms).as_slice() {
        [] => None,
        [only] => Some(format!("One membership ends on {}.", end(*only))),
        [first, others @ ..] => Some(format!(
            "{} memberships have an end date, the first on {}.",
            others.len() + 1,
            end(*first)
        )),
    }
}

/// What follows "was added".
pub(super) fn until_words(until: Option<OffsetDateTime>) -> String {
    until.map_or_else(String::new, |until| format!(" until {}", end(until)))
}

/// As the value of a date field.
pub(super) fn field_value(date: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

/// The days on which a new membership of a group can end.
pub(super) struct EndDate {
    /// For a date field.
    pub(super) first: String,
    pub(super) last: String,
    /// In words.
    pub(super) last_day: String,
}

impl EndDate {
    /// `None` if the group takes no memberships with an end, or not from this reader.
    pub(super) fn of(group: &DirectoryRecord, now: OffsetDateTime) -> Option<Self> {
        let latest = now.saturating_add(group.longest_term?);
        Some(EndDate {
            first: field_value(now.date()),
            last: field_value(latest.date()),
            last_day: day(latest),
        })
    }
}

/// The end of the day in a date field, or as long as the group allows if that is earlier.
fn end_of(
    text: &str,
    now: OffsetDateTime,
    longest: time::Duration,
) -> Result<OffsetDateTime, Refusal> {
    let refuse = |what: String| Refusal::new(StatusCode::BAD_REQUEST, what);
    let mut parts = text.trim().splitn(3, '-');
    let mut part = || parts.next().unwrap_or_default();
    let (year, month, day_of_month) = (part(), part(), part());
    let date = year
        .parse::<i32>()
        .ok()
        .zip(
            month
                .parse::<u8>()
                .ok()
                .and_then(|month| Month::try_from(month).ok()),
        )
        .zip(day_of_month.parse::<u8>().ok())
        .and_then(|((year, month), day)| Date::from_calendar_date(year, month, day).ok())
        .ok_or_else(|| {
            refuse("This is not a day.".to_string()).next("Enter it as year-month-day.")
        })?;
    if date < now.date() {
        return Err(refuse("This day is in the past.".to_string()));
    }
    let latest = now.saturating_add(longest);
    if date > latest.date() {
        return Err(refuse(format!(
            "A membership of this group can last until {} at most.",
            day(latest)
        )));
    }
    Ok(date.with_time(END_OF_DAY).assume_utc().min(latest))
}

/// Someone to add to a group.
pub(super) struct NewMember<'a> {
    pub(super) uuid: Uuid,
    /// What the reader calls them.
    pub(super) name: &'a str,
    /// The last day as in a date field. Empty for a membership without an end.
    pub(super) until: &'a str,
}

impl NewMember<'_> {
    /// Adds them, and says when the membership ends.
    pub(super) async fn add_to(
        &self,
        visit: &Visit,
        group: &DirectoryRecord,
        now: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, Refusal> {
        let until = self.check(group, now)?;
        match until {
            Some(valid_until) => visit
                .state
                .qe_w_ref
                .handle_group_time_bounded_member_grant(
                    visit.auth.clone(),
                    group.row.uuid.to_string(),
                    TimeBoundedMemberGrantRequest {
                        member: self.uuid.to_string(),
                        valid_from: None,
                        valid_until,
                    },
                    visit.kopid.eventid,
                )
                .await
                .map_err(|err| not_added(err, group))?,
            None => visit
                .state
                .qe_w_ref
                .handle_appendattribute(
                    visit.auth.clone(),
                    group.row.uuid.to_string(),
                    Attribute::Member.to_string(),
                    vec![self.uuid.to_string()],
                    filter_all!(f_eq(Attribute::Class, EntryClass::Group.into())),
                    visit.kopid.eventid,
                )
                .await
                .map_err(|err| not_added(err, group))?,
        }
        Ok(until)
    }

    /// What can be known before asking the server to do it, to explain it better than an error can.
    fn check(
        &self,
        group: &DirectoryRecord,
        now: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, Refusal> {
        let name = &group.row.name;
        let wants_end = !self.until.trim().is_empty();
        if group.dynamic {
            return Err(Refusal::new(
                StatusCode::BAD_REQUEST,
                format!("A rule decides who is in {name}, so nobody can be added to it."),
            ));
        }
        if !group.rights.add_members {
            return Err(refusal(&OperationError::AccessDenied, group));
        }
        if group.terms.get(&self.uuid) == Some(&DirectoryTerm::Lasting) {
            let already = Refusal::new(
                StatusCode::CONFLICT,
                format!("{} is already a member of {name}.", self.name),
            );
            return Err(if wants_end {
                already.next("That membership has no end date. To give it one, remove them from the group and add them again.")
            } else {
                already
            });
        }
        if !wants_end {
            return Ok(None);
        }
        if group.high_privilege {
            return Err(Refusal::new(
                StatusCode::FORBIDDEN,
                "This group needs an approved request.",
            )
            .next(format!(
                "{name} is a high privilege group. Someone who needs it only for a while asks for it with the command line tool, and someone else approves it."
            ))
            .command(jit_command(group)));
        }
        match group.longest_term {
            Some(longest) => end_of(self.until, now, longest).map(Some),
            None => Err(Refusal::new(
                StatusCode::BAD_REQUEST,
                format!("{name} takes no memberships with an end date."),
            )
            .next("Add them without one, or allow end dates for this group with the command line tool.")
            .command(format!("kubidm group enable-temporary {}", group.row.uuid))),
        }
    }
}

fn jit_command(group: &DirectoryRecord) -> String {
    format!(
        "kubidm jit request {} --duration 1h --justification \"<why>\"",
        group.row.uuid
    )
}

/// Why someone who was found can't be added.
fn not_added(err: OperationError, group: &DirectoryRecord) -> Refusal {
    match err {
        err if is_rule_error(&err) => Refusal::from_error(&err),
        // A rule that this page does not know. The library has the words for it.
        OperationError::InvalidAttribute(reason) => Refusal::new(
            StatusCode::BAD_REQUEST,
            "The server refused this membership.",
        )
        .next(reason),
        err => refusal(&err, group),
    }
}

/// Why a member can't be added or removed.
pub(super) fn refusal(err: &OperationError, group: &DirectoryRecord) -> Refusal {
    match err {
        // The approval gate. There is no way around it, here or elsewhere.
        OperationError::AP0002ApprovalRequired => Refusal::new(
            StatusCode::FORBIDDEN,
            "Someone else has to approve this first.",
        )
        .next(format!(
            "{} is a high privilege group, so nobody can be added to it directly. File a request with the command line tool, and carry it out once it is approved. Someone who needs the group only for a while can ask for it with the last command.",
            group.row.name
        ))
        .command(format!(
            "kubidm system approval request create --policy <policy> --operation group_membership_high_privilege --target {} --details '{{\"member\": \"<uuid of the new member>\"}}'",
            group.row.uuid
        ))
        .command("kubidm system approval request execute <uuid of the request>")
        .command(jit_command(group)),
        OperationError::AP0005GroupMembersHeld(request) => Refusal::new(
            StatusCode::CONFLICT,
            "Nobody can be added to this group for now.",
        )
        .next(format!(
            "Someone asked for approval to add {}, or a group it is in, to a high privilege group. That is for the members it had then, so nobody new can join until the request {request} is carried out or ends. You can still remove members. Whoever filed the request, or an approval admin, can cancel it with the command line tool.",
            group.row.name
        ))
        .command(format!("kubidm system approval request cancel {request}")),
        OperationError::AccessDenied | OperationError::SystemProtectedObject => Refusal::new(
            StatusCode::FORBIDDEN,
            "Your account doesn't have the right to change the members of this group.",
        ),
        err if is_unknown_name(err) => Refusal::new(
            StatusCode::NOT_FOUND,
            "No person or group has this name.",
        )
        .next("Enter a username, the name of a group, or a UUID."),
        err => Refusal::from_error(err),
    }
}

#[cfg(test)]
#[path = "membership_tests.rs"]
mod tests;
