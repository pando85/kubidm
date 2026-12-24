//! Kubidm: what the signed in person has access to: their groups, when they leave them, and their
//! requests that wait. The library decides what is in it, see `kubidmd_lib::server::my_access`.
//!
//! It only shows something, so an ordinary session has to do, also one that can only read. API
//! tokens are no sessions, and are sent to the sign-in page as on the other pages of "My account".

use super::{
    band::Band,
    constants::Urls,
    decisions::time_left,
    errors::HtmxError,
    navbar::{NavbarCtx, Page},
    requests::{at, count, Label, RequestRow},
};
use crate::https::{
    extractors::{DomainInfo, VerifiedClientInformation},
    middleware::KOpId,
    ServerState,
};
use askama::Template;
use askama_web::WebTemplate;
use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Extension,
};
use kubidmd_lib::server::{approval::OwnApprovalRequests, my_access::MyGroup};
use time::OffsetDateTime;

/// How many groups of a list are shown. The others are one click away.
const SHOWN: usize = 20;

#[derive(Template, WebTemplate)]
#[template(path = "access.html")]
struct AccessView {
    navbar_ctx: NavbarCtx,
    /// Groups that the person leaves by themselves, the first one first.
    ending: Option<GroupList>,
    /// A rule about memberships decides on these, and there is no planned end.
    ruled: Option<GroupList>,
    /// The person is in these directly.
    lasting: Option<GroupList>,
    /// The person is in these because another one of their groups is.
    nested: Option<GroupList>,
    /// There is no group besides those of `everyone`.
    is_empty: bool,
    /// The built-in groups that come with the account. They are folded, and not counted.
    everyone: Vec<GroupRow>,
    requests: Vec<RequestRow>,
    /// There are requests that are over.
    has_closed: bool,
}

struct GroupList {
    title: &'static str,
    about: Option<&'static str>,
    rows: Vec<GroupRow>,
    /// Those after the first ones.
    more: Vec<GroupRow>,
}

struct GroupRow {
    name: String,
    detail: Option<String>,
    label: Option<Label>,
}

impl GroupRow {
    fn new(group: &MyGroup, now: OffsetDateTime) -> Self {
        let mut detail = Vec::new();
        if let Some(until) = group.until {
            let left = time_left(now, until);
            if group.by_rule {
                detail.push(format!("{left} at most"));
                detail.push("A rule can end it earlier".to_string());
            } else {
                detail.push(left);
            }
        }
        // The others have a list of their own.
        if group.nested && (group.until.is_some() || group.by_rule) {
            detail.push("Through another group".to_string());
        }
        GroupRow {
            name: group.name.clone(),
            detail: (!detail.is_empty()).then(|| detail.join(". ")),
            label: group
                .until
                .map(|until| Label::new("wait", format!("Until {}", at(until)))),
        }
    }
}

impl GroupList {
    /// `None` if there is nothing to list.
    fn new(
        title: &'static str,
        about: Option<&'static str>,
        groups: &[&MyGroup],
        now: OffsetDateTime,
    ) -> Option<Self> {
        let mut rows: Vec<_> = groups
            .iter()
            .map(|group| GroupRow::new(group, now))
            .collect();
        let more = rows.split_off(SHOWN.min(rows.len()));
        (!rows.is_empty()).then_some(GroupList {
            title,
            about,
            rows,
            more,
        })
    }

    fn more_words(&self) -> String {
        format!("Show {}", count(self.more.len(), "more group"))
    }
}

/// `ending` has the groups that the person leaves, the first one first. `ruled` is how many of the
/// others follow a rule.
fn sentence(band: Band, all: usize, ending: &[&MyGroup], ruled: usize) -> Band {
    let band = band.text("You are in ");
    if all == 0 {
        return band.strong("no group");
    }
    let band = band.strong(count(all, "group"));
    let Some(first) = ending.first().and_then(|group| group.until) else {
        let can_end = "and can end when your other groups change.";
        return band.note(match (ruled, all) {
            (0, 1) => "It has no end date.".to_string(),
            (0, _) => "None of them has an end date.".to_string(),
            (1, 1) => format!("It follows a rule, {can_end}"),
            (1, _) => format!("1 of them follows a rule, {can_end}"),
            (ruled, _) => format!("{ruled} of them follow a rule, {can_end}"),
        });
    };
    let band = if ending.len() == all {
        band.text(", for a limited time")
    } else {
        band.text(", ")
            .strong(ending.len().to_string())
            .text(" of them for a limited time")
    };
    let which = if ending.len() == 1 {
        "That one"
    } else {
        "The first one"
    };
    let latest = if ending.iter().any(|group| group.by_rule) {
        " at the latest"
    } else {
        ""
    };
    band.note(format!("{which} ends on {}{latest}.", at(first)))
}

impl AccessView {
    fn new(
        navbar_ctx: NavbarCtx,
        groups: &[MyGroup],
        requests: &OwnApprovalRequests,
        now: OffsetDateTime,
    ) -> Self {
        let (everyone, own): (Vec<_>, Vec<_>) = groups.iter().partition(|group| group.everyone);
        let all = own.len();
        let (mut ending, rest): (Vec<_>, Vec<_>) =
            own.into_iter().partition(|group| group.until.is_some());
        // They come sorted by name, which stays for the same time.
        ending.sort_by_key(|group| group.until);
        let (ruled, rest): (Vec<_>, Vec<_>) = rest.into_iter().partition(|group| group.by_rule);
        let (nested, lasting): (Vec<_>, Vec<_>) = rest.into_iter().partition(|group| group.nested);

        AccessView {
            navbar_ctx: navbar_ctx.say(|band| sentence(band, all, &ending, ruled.len())),
            lasting: GroupList::new(
                if ending.is_empty() && ruled.is_empty() {
                    "Your groups"
                } else {
                    "Without an end date"
                },
                None,
                &lasting,
                now,
            ),
            nested: GroupList::new(
                "Through another group",
                Some("You are in these because another group of yours is."),
                &nested,
                now,
            ),
            ruled: GroupList::new(
                "By a rule",
                Some("They can end when your other groups change, for example when one of them ends."),
                &ruled,
                now,
            ),
            ending: GroupList::new(
                "For a limited time",
                Some("These end by themselves. If you need one for longer, ask before it ends."),
                &ending,
                now,
            ),
            is_empty: all == 0,
            everyone: everyone
                .into_iter()
                .map(|group| GroupRow::new(group, now))
                .collect(),
            requests: requests
                .open
                .iter()
                .map(|request| RequestRow::new(request, now))
                .collect(),
            has_closed: requests.has_closed,
        }
    }

    fn everyone_words(&self) -> String {
        let number = self.everyone.len();
        format!(
            "Show {} that {} with your account",
            count(number, "group"),
            if number == 1 { "comes" } else { "come" }
        )
    }
}

pub(super) async fn view_access_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    client_auth_info
        .pre_validated_session_metadata()
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let (open, access) = state
        .qe_r_ref
        .handle_my_access(client_auth_info.clone(), kopid.eventid)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let navbar_ctx =
        NavbarCtx::with_decisions(&client_auth_info, &domain_info, Page::Access, Some(&open));
    Ok(AccessView::new(navbar_ctx, &access.groups, &access.requests, open.now).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::https::views::requests::tests::{summary, EVIL};
    use kubidm_proto::v1::ApprovalOperationType;
    use std::collections::BTreeSet;
    use time::Duration;

    const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

    fn group(name: &str, nested: bool, days: Option<i64>) -> MyGroup {
        MyGroup {
            name: name.to_string(),
            nested,
            until: days.map(|days| NOW + Duration::days(days)),
            by_rule: false,
            everyone: false,
        }
    }

    fn by_rule(name: &str, nested: bool, days: Option<i64>) -> MyGroup {
        MyGroup {
            by_rule: true,
            ..group(name, nested, days)
        }
    }

    fn everyone(name: &str) -> MyGroup {
        MyGroup {
            everyone: true,
            ..group(name, false, None)
        }
    }

    fn page(groups: &[MyGroup], requests: &OwnApprovalRequests) -> String {
        let navbar_ctx = NavbarCtx::from_parts(
            &kubidmd_lib::server::DomainInfo::new_test().read(),
            &BTreeSet::new(),
            "ines.varga@example.com",
            Page::Access,
            0,
        );
        AccessView::new(navbar_ctx, groups, requests, NOW)
            .render()
            .expect("Failed to render")
    }

    fn no_requests() -> OwnApprovalRequests {
        OwnApprovalRequests {
            open: Vec::new(),
            has_closed: false,
        }
    }

    #[track_caller]
    fn in_order(html: &str, texts: &[&str]) {
        let places: Vec<_> = texts
            .iter()
            .map(|text| html.find(text).unwrap_or_else(|| panic!("{text}")))
            .collect();
        assert!(places.is_sorted(), "{places:?}");
    }

    #[test]
    fn everyday_groups_are_a_short_page() {
        let html = page(
            &[group("design", false, None), group("company", true, None)],
            &no_requests(),
        );
        in_order(
            &html,
            &[
                "<h1>You are in <b>2 groups</b></h1>",
                "None of them has an end date.",
                "<h2>Your groups</h2>",
                "<b>design</b>",
                "<h2>Through another group</h2>",
                "<b>company</b>",
            ],
        );
        for hidden in [
            "limited time",
            "Until",
            "Waiting for approval",
            "/ui/decisions",
            "<details",
        ] {
            assert!(!html.contains(hidden), "{hidden}");
        }
    }

    #[test]
    fn what_ends_comes_first() {
        let mut own = summary(ApprovalOperationType::GroupMembershipJustInTime);
        own.is_own = true;
        own.can_decide = false;
        let html = page(
            &[
                group("design", false, None),
                group("on_call", false, Some(6)),
                group("pager", true, Some(6)),
                group("release", false, Some(1)),
            ],
            &OwnApprovalRequests {
                open: vec![own],
                has_closed: true,
            },
        );
        in_order(
            &html,
            &[
                "<h1>You are in <b>4 groups</b>, <b>3</b> of them for a limited time</h1>",
                "The first one ends on 2 January 1970, 00:00 UTC.",
                "<h2>For a limited time</h2>",
                "<b>release</b><small>1 day left</small>",
                "Until 2 January 1970, 00:00 UTC",
                "<b>on_call</b><small>6 days left</small>",
                "<b>pager</b><small>6 days left. Through another group</small>",
                "<h2>Waiting for approval</h2>",
                r#"href="/ui/decisions/request/00000000-0000-0000-0000-000000000000""#,
                "You ask to join idm_admins for a time",
                "0 of 2 approvals",
                "<h2>Without an end date</h2>",
                "<b>design</b>",
                "Your requests that are over",
            ],
        );
        assert!(!html.contains("<h2>Through another group</h2>"));
    }

    #[test]
    fn one_group_or_none() {
        let html = page(&[], &no_requests());
        assert!(html.contains("<h1>You are in <b>no group</b></h1>"));
        assert!(html.contains("Groups decide which apps you can open."));

        let html = page(&[group("design", false, None)], &no_requests());
        assert!(html.contains("<h1>You are in <b>1 group</b></h1>"));
        assert!(html.contains("It has no end date."));

        let html = page(&[group("on_call", false, Some(6))], &no_requests());
        assert!(html.contains("<h1>You are in <b>1 group</b>, for a limited time</h1>"));
        assert!(html.contains("That one ends on 7 January 1970, 00:00 UTC."));
    }

    /// The admin pages store the last second of the day that somebody chose. Elsewhere in the world
    /// that is in the middle of the day, or on the next one.
    #[test]
    fn the_end_of_a_day_has_a_time() {
        let mut on_call = group("on_call", false, Some(7));
        on_call.until = on_call.until.map(|until| until - Duration::seconds(1));
        let html = page(&[on_call], &no_requests());
        assert!(html.contains("That one ends on 7 January 1970, 23:59 UTC."));
        assert!(html.contains("Until 7 January 1970, 23:59 UTC"));
    }

    #[test]
    fn a_rule_is_never_lasting() {
        let html = page(
            &[
                group("design", false, None),
                by_rule("door", true, None),
                by_rule("rota", false, None),
            ],
            &no_requests(),
        );
        in_order(
            &html,
            &[
                "<h1>You are in <b>3 groups</b></h1>",
                "2 of them follow a rule, and can end when your other groups change.",
                "<h2>By a rule</h2>",
                "They can end when your other groups change, for example when one of them ends.",
                "<b>door</b><small>Through another group</small>",
                "<b>rota</b>",
                "<h2>Without an end date</h2>",
                "<b>design</b>",
            ],
        );
        for hidden in ["None of them", "limited time", "<h2>Your groups</h2>"] {
            assert!(!html.contains(hidden), "{hidden}");
        }

        let html = page(&[by_rule("rota", false, None)], &no_requests());
        assert!(html.contains("It follows a rule, and can end when your other groups change."));
        assert!(!html.contains("end date"));

        // With a last day.
        let html = page(&[by_rule("keys", true, Some(6))], &no_requests());
        for text in [
            "That one ends on 7 January 1970, 00:00 UTC at the latest.",
            "<small>6 days left at most. A rule can end it earlier. Through another group</small>",
            "Until 7 January 1970, 00:00 UTC",
        ] {
            assert!(html.contains(text), "{text}");
        }
        assert!(!html.contains("<h2>By a rule</h2>"));
    }

    #[test]
    fn groups_that_come_with_the_account_are_apart() {
        let html = page(
            &[
                everyone("idm_all_accounts"),
                everyone("idm_all_persons"),
                group("idm_admins", false, None),
            ],
            &no_requests(),
        );
        in_order(
            &html,
            &[
                "<h1>You are in <b>1 group</b></h1>",
                "<h2>Your groups</h2>",
                "<b>idm_admins</b>",
                "Show 2 groups that come with your account</summary>",
                "<b>idm_all_accounts</b>",
                "<b>idm_all_persons</b>",
            ],
        );
        assert!(!html.contains("You are in no group"));

        // Somebody new.
        let html = page(&[everyone("idm_all_accounts")], &no_requests());
        in_order(
            &html,
            &[
                "<h1>You are in <b>no group</b></h1>",
                "Groups decide which apps you can open.",
                "Show 1 group that comes with your account</summary>",
                "<b>idm_all_accounts</b>",
            ],
        );
        assert!(!html.contains("<h2>Your groups</h2>"));
    }

    #[test]
    fn a_long_list_is_folded() {
        let many = |number: usize| {
            let groups: Vec<_> = (0..number)
                .map(|n| group(&format!("project_{n:03}"), false, None))
                .collect();
            page(&groups, &no_requests())
        };
        assert!(!many(SHOWN).contains("<details"));
        let html = many(SHOWN + 1);
        assert!(html.contains("Show 1 more group</summary>"));
        let html = many(300);
        in_order(
            &html,
            &[
                "project_019",
                "Show 280 more groups</summary>",
                "project_020",
            ],
        );
        // All of them are on the page, once, and it works without scripts.
        assert_eq!(html.matches("<b>project_").count(), 300);
    }

    #[test]
    fn names_are_escaped() {
        let html = page(&[group(EVIL, false, Some(1))], &no_requests());
        assert!(!html.contains(EVIL));
        assert!(html.contains("&#60;script&#62;"));
    }
}
