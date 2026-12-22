//! Kubidm: the decisions that wait for the signed in person. The navigation counts them and links
//! here.

use super::{
    band::Band,
    constants::Urls,
    errors::HtmxError,
    navbar::{NavbarCtx, Page},
};
use crate::{
    actors::decisions::OpenDecisions,
    https::{
        extractors::{DomainInfo, VerifiedClientInformation},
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
use kubidm_proto::v1::{AccessReviewRunSummary, ApprovalOperationType, ApprovalRequest};
use time::OffsetDateTime;

#[derive(Template, WebTemplate)]
#[template(path = "decisions.html")]
struct DecisionsView {
    navbar_ctx: NavbarCtx,
    rows: Vec<Row>,
}

struct Row {
    is_review: bool,
    what: String,
    detail: String,
    /// How to decide.
    command: String,
    left: Option<String>,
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
fn short(spn: &str) -> &str {
    spn.split('@').next().unwrap_or(spn)
}

/// In the largest unit that is not zero, rounded down.
fn time_left(now: OffsetDateTime, until: OffsetDateTime) -> String {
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

impl Row {
    fn request(request: &ApprovalRequest, now: OffsetDateTime) -> Self {
        let who = short(&request.requestor_spn);
        let target = short(&request.target_spn);
        let (what, tool) = match request.operation_type {
            ApprovalOperationType::GroupMembershipJustInTime => {
                (format!("{who} asks to join {target} for a time"), "jit")
            }
            ApprovalOperationType::GroupMembershipHighPrivilege => {
                let member = request
                    .operation_member
                    .as_ref()
                    .and_then(|member| member.name.as_deref())
                    .unwrap_or("a member");
                (
                    format!("{who} wants to add {member} to {target}"),
                    "system approval request",
                )
            }
            _ => (
                format!(
                    "{who} asks for {} on {target}",
                    request.operation_type.as_str().replace('_', " ")
                ),
                "system approval request",
            ),
        };
        Row {
            is_review: false,
            what,
            detail: format!(
                "{} of {} approvals",
                request.decisions.len(),
                request.required_decisions
            ),
            command: format!("kubidm {tool} get {}", request.uuid),
            left: request.expires_at.map(|at| time_left(now, at)),
        }
    }

    fn review(run: &AccessReviewRunSummary, now: OffsetDateTime) -> Self {
        let group = run.group.spn.as_deref().map_or("a group", short);
        Row {
            is_review: true,
            what: format!("Review who stays in {group}"),
            detail: format!("{} of {} are decided", run.decided_count, run.member_count),
            command: format!("kubidm access-review run get {}", run.uuid),
            left: Some(time_left(now, run.deadline)),
        }
    }
}

fn rows(open: &OpenDecisions) -> Vec<Row> {
    let requests = open.requests.iter().map(|r| Row::request(r, open.now));
    let reviews = open.reviews.iter().map(|r| Row::review(r, open.now));
    requests.chain(reviews).collect()
}

pub(super) async fn view_decisions_get(
    State(state): State<ServerState>,
    Extension(kopid): Extension<KOpId>,
    VerifiedClientInformation(client_auth_info): VerifiedClientInformation,
    DomainInfo(domain_info): DomainInfo,
) -> axum::response::Result<Response> {
    let open = state
        .qe_r_ref
        .handle_open_decisions(client_auth_info.clone(), kopid.eventid)
        .await
        .map_err(|op_err| HtmxError::new(&kopid, op_err, domain_info.clone()))?;
    let count = open.count();
    let navbar_ctx =
        NavbarCtx::with_decisions(&client_auth_info, &domain_info, Page::Decisions, count)
            .say(|band| sentence(band, count));
    Ok(DecisionsView {
        navbar_ctx,
        rows: rows(&open),
    }
    .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kubidm_proto::v1::{
        AccessReviewAction, AccessReviewPrincipal, AccessReviewRunState, ApprovalRequestState,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use time::Duration;
    use uuid::Uuid;

    const EVIL: &str = "<script>alert(1)</script>";
    const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

    fn request(operation_type: ApprovalOperationType, who: &str) -> ApprovalRequest {
        ApprovalRequest {
            uuid: Uuid::nil(),
            policy_uuid: None,
            policy_name: None,
            operation_type,
            target_uuid: None,
            target_spn: "idm_admins@example.com".to_string(),
            requestor_uuid: None,
            requestor_spn: who.to_string(),
            created_at: NOW,
            expires_at: Some(NOW + Duration::minutes(15)),
            state: ApprovalRequestState::Pending,
            decisions: Vec::new(),
            escalation_level: 0,
            required_decisions: 2,
            operation_details: BTreeMap::new(),
            operation_member: None,
        }
    }

    fn page(open: &OpenDecisions) -> String {
        let count = open.count();
        DecisionsView {
            navbar_ctx: NavbarCtx::from_parts(
                &kubidmd_lib::server::DomainInfo::new_test().read(),
                &BTreeSet::new(),
                "ines.varga@example.com",
                Page::Decisions,
                count,
            )
            .say(|band| sentence(band, count)),
            rows: rows(open),
        }
        .render()
        .expect("Failed to render")
    }

    #[test]
    fn lists_what_waits() {
        let html = page(&OpenDecisions {
            requests: vec![
                request(ApprovalOperationType::GroupMembershipJustInTime, "wen@x"),
                request(ApprovalOperationType::PrivilegeGrant, EVIL),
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
            now: NOW,
        });
        for text in [
            "<b>3 decisions</b> are waiting for you",
            "wen asks to join idm_admins for a time",
            "asks for privilege grant on idm_admins",
            "&#60;script&#62;",
            "15 minutes left",
            "Review who stays in vpn_users",
            "9 of 14 are decided",
            "6 days left",
            "kubidm jit get 0000",
            "kubidm system approval request get 0000",
            "kubidm access-review run get 0000",
        ] {
            assert!(html.contains(text), "{text}");
        }
        assert!(!html.contains(EVIL));
    }

    #[test]
    fn nothing_waits() {
        let html = page(&OpenDecisions {
            requests: Vec::new(),
            reviews: Vec::new(),
            now: NOW,
        });
        assert!(html.contains("<b>Nothing</b> needs your decision"));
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
