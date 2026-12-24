//! Kubidm: the decisions that wait for the signed in person. The navigation counts them and links
//! here.

use super::{
    band::Band,
    constants::Urls,
    errors::HtmxError,
    navbar::{NavbarCtx, Page},
    requests::{Lists, RequestRow},
    reviews,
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
    extract::State,
    response::{IntoResponse, Response},
    Extension,
};
use kubidm_proto::v1::{AccessReviewRunSummary, ApprovalDecisionAction};
use kubidmd_lib::{prelude::ClientAuthInfo, server::approval::ApprovalRequestSummary};
use time::OffsetDateTime;

#[derive(Template, WebTemplate)]
#[template(path = "decisions.html")]
struct DecisionsView {
    navbar_ctx: NavbarCtx,
    /// What just happened, when there is no better page to say it.
    news: Option<&'static str>,
    requests: Vec<RequestRow>,
    reviews: Vec<ReviewRow>,
    history: Lists,
}

/// An access review that waits. `reviews.rs` has the others.
struct ReviewRow {
    href: String,
    what: String,
    detail: String,
    left: String,
}

fn sentence(band: Band, count: usize) -> Band {
    match count {
        0 => band.strong("Nothing").text(" needs your decision"),
        1 => band.strong("1 decision").text(" is waiting for you"),
        count => band
            .strong(format!("{count} decisions"))
            .text(" are waiting for you"),
    }
}

/// A name without the domain.
pub(super) fn short(spn: &str) -> &str {
    spn.split('@').next().unwrap_or(spn)
}

/// In the largest unit that is not zero, rounded down.
pub(super) fn time_left(now: OffsetDateTime, until: OffsetDateTime) -> String {
    let minutes = (until - now).whole_minutes().max(0);
    let (count, unit) = match minutes {
        0 => return "Less than a minute left".to_string(),
        1..60 => (minutes, "minute"),
        60..1440 => (minutes / 60, "hour"),
        _ => (minutes / 1440, "day"),
    };
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {unit}{plural} left")
}

impl ReviewRow {
    fn new(run: &AccessReviewRunSummary, now: OffsetDateTime) -> Self {
        let group = run.group.spn.as_deref().map_or("a group", short);
        ReviewRow {
            href: reviews::path(run.uuid),
            what: format!("Review who stays in {group}"),
            detail: format!("{} of {} are decided", run.decided_count, run.member_count),
            left: time_left(now, run.deadline),
        }
    }
}

impl DecisionsView {
    fn new(
        navbar_ctx: NavbarCtx,
        news: Option<&'static str>,
        open: &OpenDecisions,
        history: &[ApprovalRequestSummary],
    ) -> Self {
        let now = open.now;
        DecisionsView {
            navbar_ctx: navbar_ctx.say(|band| sentence(band, open.count())),
            news,
            requests: open
                .requests
                .iter()
                .map(|request| RequestRow::new(request, now))
                .collect(),
            reviews: open
                .reviews
                .iter()
                .map(|run| ReviewRow::new(run, now))
                .collect(),
            history: Lists::new(history, now),
        }
    }
}

async fn render(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    domain_info: &DomainInfoRead,
    news: Option<&'static str>,
) -> axum::response::Result<Response> {
    let (open, history) = state
        .qe_r_ref
        .handle_all_decisions(client_auth_info.clone(), kopid.eventid)
        .await
        .map_err(|op_err| HtmxError::new(kopid, op_err, domain_info.clone()))?;
    let navbar_ctx =
        NavbarCtx::with_decisions(client_auth_info, domain_info, Page::Decisions, Some(&open));
    Ok(DecisionsView::new(navbar_ctx, news, &open, &history).into_response())
}

pub(super) async fn view_decisions_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    render(&state, &kopid, &client_auth_info, &domain_info, None).await
}

/// After a decision on a request that the person can't see any more.
pub(super) async fn recorded(
    state: &ServerState,
    kopid: &KOpId,
    client_auth_info: &ClientAuthInfo,
    domain_info: &DomainInfoRead,
    action: ApprovalDecisionAction,
) -> axum::response::Result<Response> {
    let news = match action {
        ApprovalDecisionAction::Approve => {
            "Your approval was recorded. You can't open this request any more."
        }
        ApprovalDecisionAction::Reject => {
            "Your rejection was recorded. You can't open this request any more."
        }
    };
    render(state, kopid, client_auth_info, domain_info, Some(news)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::https::views::requests::tests::{summary, EVIL};
    use kubidm_proto::v1::{
        AccessReviewAction, AccessReviewPrincipal, AccessReviewRunState, ApprovalOperationType,
        ApprovalRequestState,
    };
    use time::Duration;
    use uuid::Uuid;

    const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

    fn page(open: &OpenDecisions, history: &[ApprovalRequestSummary]) -> String {
        let navbar_ctx = NavbarCtx::from_parts(
            &kubidmd_lib::server::DomainInfo::new_test().read(),
            Default::default(),
            "ines.varga@example.com",
            Page::Decisions,
            open.count(),
        );
        DecisionsView::new(navbar_ctx, None, open, history)
            .render()
            .expect("Failed to render")
    }

    #[test]
    fn lists_what_waits() {
        let mut second = summary(ApprovalOperationType::PrivilegeGrant);
        second.request.requestor_spn = EVIL.to_string();
        let html = page(
            &OpenDecisions {
                requests: vec![
                    summary(ApprovalOperationType::GroupMembershipJustInTime),
                    second,
                ],
                reviews: vec![AccessReviewRunSummary {
                    uuid: Uuid::nil(),
                    review: Uuid::nil(),
                    review_name: "quarterly".to_string(),
                    group: AccessReviewPrincipal {
                        uuid: Uuid::nil(),
                        spn: Some("vpn_users@example.com".to_string()),
                    },
                    state: AccessReviewRunState::Open,
                    start: NOW,
                    deadline: NOW + Duration::days(6),
                    undecided: AccessReviewAction::Keep,
                    finished: None,
                    cancel_reason: None,
                    member_count: 14,
                    decided_count: 9,
                }],
                admin: Default::default(),
                now: NOW,
            },
            &[],
        );
        for text in [
            "<b>3 decisions</b> are waiting for you",
            "wen asks to join idm_admins for a time",
            "asks for privilege grant on idm_admins",
            "&#60;script&#62;",
            "15 minutes left",
            "0 of 2 approvals",
            r#"href="/ui/decisions/request/00000000-0000-0000-0000-000000000000""#,
            "Review who stays in vpn_users",
            "9 of 14 are decided",
            "6 days left",
            r#"href="/ui/decisions/review/00000000-0000-0000-0000-000000000000""#,
        ] {
            assert!(html.contains(text), "{text}");
        }
        assert!(!html.contains(EVIL));
        assert!(!html.contains("kubidm jit"));
        assert!(!html.contains("Your own requests"));
    }

    #[test]
    fn lists_what_does_not_wait() {
        let make = |own, state| {
            let mut summary = summary(ApprovalOperationType::GroupMembershipJustInTime);
            summary.is_own = own;
            summary.can_decide = false;
            summary.request.state = state;
            summary
        };
        let html = page(
            &OpenDecisions {
                requests: Vec::new(),
                reviews: Vec::new(),
                admin: Default::default(),
                now: NOW,
            },
            &[
                make(true, ApprovalRequestState::Pending),
                make(false, ApprovalRequestState::Pending),
                make(false, ApprovalRequestState::Rejected),
            ],
        );
        let at = |text: &str| html.find(text).unwrap_or_else(|| panic!("{text}"));
        let order = [
            at("Your own requests"),
            at("You ask to join idm_admins for a time"),
            at("Other open requests"),
            at("wen asks to join idm_admins for a time"),
            at("<h2>Decided"),
            at("wen asked to join idm_admins for a time"),
        ];
        assert!(order.is_sorted(), "{order:?}");
        assert!(html.contains("<b>Nothing</b> needs your decision"));
        assert!(!html.contains("Nothing is waiting for you"));
    }

    #[test]
    fn nothing_waits() {
        let html = page(
            &OpenDecisions {
                requests: Vec::new(),
                reviews: Vec::new(),
                admin: Default::default(),
                now: NOW,
            },
            &[],
        );
        assert!(html.contains("<b>Nothing</b> needs your decision"));
        assert!(html.contains("Nothing is waiting for you"));
        assert!(!html.contains("k-count"));
    }

    #[test]
    fn time_left_in_words() {
        for (seconds, words) in [
            (-5, "Less than a minute left"),
            (59, "Less than a minute left"),
            (60, "1 minute left"),
            (3599, "59 minutes left"),
            (7200, "2 hours left"),
            (86400, "1 day left"),
            (6 * 86400 + 5, "6 days left"),
        ] {
            assert_eq!(time_left(NOW, NOW + Duration::seconds(seconds)), words);
        }
    }
}
