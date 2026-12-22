//! Kubidm: deciding on access requests in the web interface, with what its page posts.

use kubidm_client::{KubidmClient, StatusCode};
use kubidm_proto::v1::{
    ApprovalOperationType, ApprovalPattern, ApprovalPolicyCreateRequest,
    ApprovalRequestCreateRequest, ApprovalRequestState, JitAccessRequestCreate, JitAccessStatus,
};
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD,
};
use reqwest::{header, Response};
use std::collections::BTreeMap;
use uuid::Uuid;

const REQUESTER: &str = "web_requester";
const MANAGER: &str = "web_manager";
const APPROVER_A: &str = "web_approver_a";
const APPROVER_B: &str = "web_approver_b";
const OUTSIDER: &str = "web_outsider";
const EVERYONE: [&str; 5] = [REQUESTER, MANAGER, APPROVER_A, APPROVER_B, OUTSIDER];
const GROUP: &str = "web_group";
const POLICY: &str = "web_policy";
const EVIL: &str = "<b>Approved</b> https://example.com/ \u{202e}";

struct Web {
    sessions: BTreeMap<&'static str, KubidmClient>,
    http: reqwest::Client,
}

/// Where a form was sent from.
enum From {
    Here,
    /// Another host, by each of the headers that tell.
    Sibling,
    Elsewhere,
    Unknown,
}

fn path(request: Uuid) -> String {
    format!("/ui/decisions/request/{request}")
}

impl Web {
    async fn page_as(&self, session: &KubidmClient, path: &str) -> (StatusCode, String) {
        let response = self
            .http
            .get(session.get_origin().join(path).expect("Invalid url"))
            .bearer_auth(session.get_token().await.expect("No session"))
            .header(header::ACCEPT, "text/html")
            .send()
            .await
            .expect("Failed to send the request");
        let status = response.status();
        (status, response.text().await.expect("Failed to read"))
    }

    async fn page(&self, who: &str, request: Uuid) -> String {
        let (status, html) = self.page_as(&self.sessions[who], &path(request)).await;
        assert_eq!(status, StatusCode::OK, "{who}");
        html
    }

    async fn post_as(
        &self,
        session: &KubidmClient,
        path: &str,
        action: &str,
        comment: &str,
        from: From,
    ) -> Response {
        let url = session.get_origin().join(path).expect("Invalid url");
        let origin = url.origin().ascii_serialization();
        let mut post = self
            .http
            .post(url)
            .bearer_auth(session.get_token().await.expect("No session"))
            .form(&[("comment", comment), ("action", action)]);
        post = match from {
            From::Here => post.header("sec-fetch-site", "same-origin"),
            From::Sibling => post
                .header("sec-fetch-site", "same-site")
                .header(header::ORIGIN, origin),
            From::Elsewhere => post.header(header::ORIGIN, "https://example.com"),
            From::Unknown => post,
        };
        post.send().await.expect("Failed to send the request")
    }

    /// Press a button. Returns the page that says what became of it, and whether it was recorded.
    async fn decide(
        &self,
        who: &str,
        request: Uuid,
        action: &str,
        comment: &str,
    ) -> (bool, String) {
        let session = &self.sessions[who];
        let response = self
            .post_as(session, &path(request), action, comment, From::Here)
            .await;
        if response.status() == StatusCode::SEE_OTHER {
            assert_eq!(response.headers()[header::LOCATION], path(request).as_str());
            return (true, self.page(who, request).await);
        }
        assert_eq!(response.status(), StatusCode::CONFLICT);
        (false, response.text().await.expect("Failed to read"))
    }

    async fn setup(rsclient: &KubidmClient, operation: ApprovalOperationType) -> Self {
        let admin = rsclient.new_session().expect("Failed to create a session");
        admin
            .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to login as admin");
        rsclient
            .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to login as idm_admin");
        for id in EVERYONE {
            rsclient
                .idm_person_account_create(id, id)
                .await
                .expect("Failed to create person");
            rsclient
                .idm_person_account_primary_credential_set_password(id, NOT_ADMIN_TEST_PASSWORD)
                .await
                .expect("Failed to set password");
        }
        rsclient
            .idm_group_create(GROUP, Some(MANAGER))
            .await
            .expect("Failed to create the group");
        admin
            .idm_group_add_members("idm_high_privilege", &[APPROVER_A, APPROVER_B, GROUP])
            .await
            .expect("Failed to make them high privilege");
        rsclient
            .approval_policy_create(&ApprovalPolicyCreateRequest {
                name: POLICY.to_string(),
                description: None,
                operation_types: vec![operation],
                approvers: vec![
                    uuid_of(rsclient, APPROVER_A).await,
                    uuid_of(rsclient, APPROVER_B).await,
                ],
                backup_approvers: vec![],
                pattern: ApprovalPattern::All,
                timeout_seconds: 3600,
                escalation_timeout_seconds: None,
                target_groups: vec![],
            })
            .await
            .expect("Failed to create the policy");

        let mut sessions = BTreeMap::new();
        for id in EVERYONE {
            let session = signed_in(rsclient, id).await;
            session
                .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
                .await
                .expect("Failed to reauth");
            sessions.insert(id, session);
        }
        sessions[MANAGER]
            .idm_group_time_bounded_enable(GROUP, Some(900))
            .await
            .expect("Failed to open the group");
        Web {
            sessions,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
                .expect("Failed to create client"),
        }
    }

    async fn ask(&self, justification: &str) -> Uuid {
        self.sessions[REQUESTER]
            .jit_access_request(&JitAccessRequestCreate {
                group: GROUP.to_string(),
                duration_seconds: 600,
                justification: justification.to_string(),
            })
            .await
            .expect("Failed to request")
            .uuid
    }

    async fn status(&self, request: Uuid) -> (JitAccessStatus, usize) {
        let access = self.sessions[REQUESTER]
            .jit_access_get(request)
            .await
            .expect("Failed to read the request");
        (access.status, access.decisions.len())
    }
}

/// Signed in, but not confirmed.
async fn signed_in(rsclient: &KubidmClient, id: &str) -> KubidmClient {
    let session = rsclient.new_session().expect("Failed to create a session");
    session
        .auth_simple_password(id, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login");
    session
}

async fn uuid_of(rsclient: &KubidmClient, id: &str) -> Uuid {
    rsclient
        .idm_person_account_get(id)
        .await
        .expect("Failed to get the person")
        .expect("No such person")
        .attrs["uuid"][0]
        .parse()
        .expect("Invalid uuid")
}

#[track_caller]
fn has(html: &str, texts: &[&str]) {
    for text in texts {
        assert!(html.contains(text), "{text} in {html}");
    }
}

const FORM: &str = "<form method=\"post\"";

#[kubidmd_testkit::test]
async fn test_web_request_two_approvals(rsclient: &KubidmClient) {
    let web = Web::setup(rsclient, ApprovalOperationType::GroupMembershipJustInTime).await;
    let evil = EVIL.trim();
    let request = web.ask(evil).await;

    // The requester sees their request, and that others decide.
    let html = web.page(REQUESTER, request).await;
    has(&html, &["This is your own request."]);
    assert!(!html.contains(FORM));
    // So does an approval admin who is no approver.
    let (status, html) = web.page_as(rsclient, &path(request)).await;
    assert_eq!(status, StatusCode::OK);
    has(&html, &["You can see this request, but not decide on it."]);
    assert!(!html.contains(FORM));

    // The approver sees it all. What the requester wrote is only text.
    let html = web.page(APPROVER_A, request).await;
    has(
        &html,
        &[
            FORM,
            "<b>10 minutes</b>",
            "2 approvals are needed.",
            "High privilege group",
            POLICY,
            "&#60;b&#62;Approved&#60;/b&#62; https://example.com/ \u{fffd}",
            "<span class=\"k-count\">1</span>",
        ],
    );
    assert!(!html.contains('\u{202e}') && !html.contains("<b>Approved"));
    // Looking at it, more than once, decides nothing.
    let query = format!("{}?action=approve&comment=x", path(request));
    web.page_as(&web.sessions[APPROVER_A], &query).await;
    assert_eq!(web.status(request).await, (JitAccessStatus::Pending, 0));

    // The first approval is not the last one, and the page says so.
    let (recorded, html) = web
        .decide(
            APPROVER_A,
            request,
            "approve",
            " Checked\r\nwith <i>HR</i> ",
        )
        .await;
    assert!(recorded);
    has(
        &html,
        &[
            "You approved this on",
            "The request is still open: 1 more approval is needed.",
            "Approvals, 1 of 2",
            "Checked\nwith &#60;i&#62;HR&#60;/i&#62;",
        ],
    );
    assert!(!html.contains("k-count") && !html.contains(FORM));
    assert_eq!(web.status(request).await, (JitAccessStatus::Pending, 1));

    // The same again counts once. The opposite is refused.
    let (recorded, _) = web.decide(APPROVER_A, request, "approve", "").await;
    assert!(recorded);
    let (recorded, html) = web.decide(APPROVER_A, request, "reject", "").await;
    assert!(!recorded);
    has(
        &html,
        &["Your rejection was not recorded.", "You approved this on"],
    );
    assert_eq!(web.status(request).await, (JitAccessStatus::Pending, 1));

    // Nor can the others who see it.
    for (who, session) in [("requester", &web.sessions[REQUESTER]), ("admin", rsclient)] {
        let response = web
            .post_as(session, &path(request), "approve", "", From::Here)
            .await;
        assert_eq!(response.status(), StatusCode::CONFLICT, "{who}");
    }
    assert_eq!(web.status(request).await, (JitAccessStatus::Pending, 1));

    // The second approver reads the first comment, and completes it.
    let html = web.page(APPROVER_B, request).await;
    has(
        &html,
        &["1 more approval is needed.", "Checked\nwith", FORM],
    );
    let (recorded, html) = web.decide(APPROVER_B, request, "approve", "").await;
    assert!(recorded);
    has(
        &html,
        &[
            " is a member of ",
            "It ends by itself on",
            "Approvals, 2 of 2",
        ],
    );
    assert_eq!(web.status(request).await, (JitAccessStatus::Active, 2));

    // The list has it under what was decided.
    let (_, html) = web
        .page_as(&web.sessions[APPROVER_A], "/ui/decisions")
        .await;
    has(
        &html,
        &[
            "<b>Nothing</b> needs your decision",
            "web_requester asked to join web_group for a time",
        ],
    );
    let (_, html) = web.page_as(&web.sessions[REQUESTER], "/ui/decisions").await;
    has(
        &html,
        &[
            "Your own requests",
            "You asked to join web_group for a time",
        ],
    );
}

#[kubidmd_testkit::test]
async fn test_web_request_changed_meanwhile(rsclient: &KubidmClient) {
    let web = Web::setup(rsclient, ApprovalOperationType::GroupMembershipJustInTime).await;

    // One rejection ends it when all have to approve. The other approver still has the old page.
    let request = web.ask("one").await;
    let (recorded, html) = web
        .decide(APPROVER_A, request, "reject", "Use the runbook account")
        .await;
    assert!(recorded);
    has(&html, &["was rejected", "You rejected this on"]);
    let (recorded, html) = web.decide(APPROVER_B, request, "approve", "").await;
    assert!(!recorded);
    has(
        &html,
        &[
            "Your approval was not recorded.",
            "The request was rejected in the meantime.",
            "Use the runbook account",
        ],
    );
    assert_eq!(web.status(request).await, (JitAccessStatus::Rejected, 1));

    // Withdrawn by the requester.
    let request = web.ask("two").await;
    web.sessions[REQUESTER]
        .approval_request_cancel(&request.to_string())
        .await
        .expect("Failed to cancel");
    let (recorded, html) = web.decide(APPROVER_A, request, "approve", "").await;
    assert!(!recorded);
    has(&html, &["The request was cancelled in the meantime."]);

    // What was asked for can no longer be granted: the last approval is refused.
    let request = web.ask("three").await;
    assert!(web.decide(APPROVER_A, request, "approve", "").await.0);
    web.sessions[MANAGER]
        .idm_group_purge_attr(GROUP, "max_grant_duration")
        .await
        .expect("Failed to close the group");
    let (recorded, html) = web.decide(APPROVER_B, request, "approve", "").await;
    assert!(!recorded);
    has(&html, &["The request is still open, but the group"]);
    assert_eq!(web.status(request).await, (JitAccessStatus::Pending, 1));

    // The rule was turned off.
    rsclient
        .approval_policy_disable(POLICY)
        .await
        .expect("Failed to disable the policy");
    let (recorded, html) = web.decide(APPROVER_B, request, "approve", "").await;
    assert!(!recorded);
    has(&html, &["The request was cancelled in the meantime."]);
    assert_eq!(web.status(request).await, (JitAccessStatus::Cancelled, 1));
}

#[kubidmd_testkit::test]
async fn test_web_request_who_may(rsclient: &KubidmClient) {
    let web = Web::setup(rsclient, ApprovalOperationType::GroupMembershipJustInTime).await;
    let request = web.ask("secret reason").await;
    let approver = &web.sessions[APPROVER_A];

    // A request that someone may not see looks like one that does not exist, or no request at all.
    let outsider = &web.sessions[OUTSIDER];
    let missing = path(Uuid::new_v4());
    let nonsense = "/ui/decisions/request/nonsense".to_string();
    let expected = web.page_as(outsider, &missing).await;
    assert_eq!(expected.0, StatusCode::NOT_FOUND);
    for path in [&path(request), &nonsense] {
        assert_eq!(web.page_as(outsider, path).await, expected);
    }
    for path in [&path(request), &missing, &nonsense] {
        let response = web.post_as(outsider, path, "approve", "", From::Here).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    let (status, _) = web.page_as(rsclient, &missing).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Forms of other sites, also of one below the same domain, or without a sender.
    for from in [From::Sibling, From::Elsewhere, From::Unknown] {
        let response = web
            .post_as(approver, &path(request), "approve", "", from)
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
    // Nothing but the two answers, and nothing without a session.
    let response = web
        .post_as(approver, &path(request), "consume", "", From::Here)
        .await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let url = rsclient
        .get_origin()
        .join(&path(request))
        .expect("Invalid url");
    let response = web
        .http
        .post(url)
        .header("sec-fetch-site", "same-origin")
        .form(&[("action", "approve")])
        .send()
        .await
        .expect("Failed to send the request");
    assert_ne!(response.status(), StatusCode::CONFLICT);
    assert_eq!(web.status(request).await, (JitAccessStatus::Pending, 0));

    // Without a confirmed session there are no buttons, and a decision is not recorded.
    let unconfirmed = signed_in(rsclient, APPROVER_A).await;
    let (_, html) = web.page_as(&unconfirmed, &path(request)).await;
    let confirm = format!("{}/confirm", path(request));
    has(&html, &["secret reason", &format!("href=\"{confirm}\"")]);
    assert!(!html.contains(FORM));
    let response = web
        .post_as(&unconfirmed, &path(request), "approve", "mine", From::Here)
        .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let html = response.text().await.expect("Failed to read");
    has(
        &html,
        &["Your approval was not recorded.", "Confirm again", "mine"],
    );
    let (status, html) = web.page_as(&unconfirmed, &confirm).await;
    assert_eq!(status, StatusCode::OK);
    has(&html, &["You are about to decide on an access request."]);
    assert_eq!(web.status(request).await, (JitAccessStatus::Pending, 0));

    // A confirmed session goes straight back.
    let response = web
        .http
        .get(approver.get_origin().join(&confirm).expect("Invalid url"))
        .bearer_auth(approver.get_token().await.expect("No session"))
        .send()
        .await
        .expect("Failed to send the request");
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], path(request).as_str());

    // Not in a frame, and not from a cache.
    let response = web
        .http
        .get(
            approver
                .get_origin()
                .join(&path(request))
                .expect("Invalid url"),
        )
        .bearer_auth(approver.get_token().await.expect("No session"))
        .send()
        .await
        .expect("Failed to send the request");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let csp = response.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .expect("Invalid policy");
    assert!(csp.contains("frame-ancestors 'none'") && csp.contains("form-action 'self'"));
}

#[kubidmd_testkit::test]
async fn test_web_request_permanent_member(rsclient: &KubidmClient) {
    let web = Web::setup(
        rsclient,
        ApprovalOperationType::GroupMembershipHighPrivilege,
    )
    .await;
    let manager = &web.sessions[MANAGER];
    let file = |member: Uuid| ApprovalRequestCreateRequest {
        policy_name: POLICY.to_string(),
        operation_type: ApprovalOperationType::GroupMembershipHighPrivilege,
        target: GROUP.to_string(),
        operation_details: BTreeMap::from([("member".to_string(), member.to_string())]),
    };
    let request = manager
        .approval_request_create(&file(uuid_of(rsclient, OUTSIDER).await))
        .await
        .expect("Failed to request");

    // The person who would be added learns nothing about it.
    let (status, _) = web.page_as(&web.sessions[OUTSIDER], &path(request)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let html = web.page(APPROVER_A, request).await;
    has(
        &html,
        &[" wants to add ", OUTSIDER, "Until someone removes it", FORM],
    );
    assert!(web.decide(APPROVER_A, request, "approve", "").await.0);
    let (recorded, html) = web.decide(APPROVER_B, request, "approve", "").await;
    assert!(recorded);
    // Approved is not added yet.
    has(
        &html,
        &[
            " can now be added to ",
            "web_manager can do this once, until",
        ],
    );
    let state = |request: Uuid| async move {
        web.sessions[MANAGER]
            .approval_request_get(&request.to_string())
            .await
            .expect("Failed to read")
            .state
    };
    assert_eq!(state(request).await, ApprovalRequestState::Approved);
    manager
        .approval_request_execute(&request.to_string())
        .await
        .expect("Failed to execute");
    let (status, html) = {
        let session = signed_in(rsclient, APPROVER_B).await;
        let http = reqwest::Client::builder().no_proxy().build().expect("http");
        let response = http
            .get(rsclient.get_origin().join(&path(request)).expect("url"))
            .bearer_auth(session.get_token().await.expect("No session"))
            .send()
            .await
            .expect("Failed to send the request");
        (response.status(), response.text().await.expect("text"))
    };
    assert_eq!(status, StatusCode::OK);
    has(&html, &[" was added to "]);
}
