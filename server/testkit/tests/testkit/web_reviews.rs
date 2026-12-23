//! Kubidm: deciding in access reviews in the web interface, with what its page posts.

use kubidm_client::{KubidmClient, StatusCode};
use kubidm_proto::v1::{
    AccessReviewAction, AccessReviewCreateRequest, AccessReviewDecision,
    AccessReviewMemberDecision, AccessReviewRunState,
};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD};
use reqwest::{header, Response};
use std::collections::BTreeMap;
use uuid::Uuid;

const REVIEWER_A: &str = "web_reviewer_a";
const REVIEWER_B: &str = "web_reviewer_b";
const LEAVER: &str = "web_leaver";
const STAYER: &str = "web_stayer";
const OUTSIDER: &str = "web_outsider";
const EVERYONE: [&str; 5] = [REVIEWER_A, REVIEWER_B, LEAVER, STAYER, OUTSIDER];
const GROUP: &str = "web_reviewed";
const LIST: &str = "/ui/decisions/reviews";

struct Web {
    sessions: BTreeMap<&'static str, KubidmClient>,
    uuids: BTreeMap<&'static str, Uuid>,
    http: reqwest::Client,
    run: Uuid,
}

fn path(run: Uuid) -> String {
    format!("/ui/decisions/review/{run}")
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

impl Web {
    /// A review of a group that also has one of its reviewers in it.
    async fn setup(rsclient: &KubidmClient) -> Self {
        rsclient
            .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to login as idm_admin");
        let mut sessions = BTreeMap::new();
        let mut uuids = BTreeMap::new();
        for id in EVERYONE {
            rsclient
                .idm_person_account_create(id, id)
                .await
                .expect("Failed to create person");
            rsclient
                .idm_person_account_primary_credential_set_password(id, NOT_ADMIN_TEST_PASSWORD)
                .await
                .expect("Failed to set password");
            let session = signed_in(rsclient, id).await;
            session
                .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
                .await
                .expect("Failed to reauth");
            sessions.insert(id, session);
            let uuid = rsclient
                .idm_person_account_get(id)
                .await
                .expect("Failed to get the person")
                .expect("No such person")
                .attrs["uuid"][0]
                .parse()
                .expect("Invalid uuid");
            uuids.insert(id, uuid);
        }
        rsclient
            .idm_group_create(GROUP, None)
            .await
            .expect("Failed to create the group");
        rsclient
            .idm_group_add_members(GROUP, &[REVIEWER_A, LEAVER, STAYER])
            .await
            .expect("Failed to add members");
        rsclient
            .access_review_create(&AccessReviewCreateRequest {
                name: "web_review".to_string(),
                description: None,
                group: GROUP.to_string(),
                reviewers: vec![REVIEWER_A.to_string(), REVIEWER_B.to_string()],
                start: None,
                duration_secs: 86400,
                repeat_secs: None,
                undecided: AccessReviewAction::Keep,
            })
            .await
            .expect("Failed to create the review");
        let run = rsclient
            .access_review_run_list()
            .await
            .expect("Failed to list")[0]
            .uuid;
        Web {
            sessions,
            uuids,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
                .expect("Failed to create client"),
            run,
        }
    }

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

    /// The page of the review, with everybody on it.
    async fn page(&self, who: &str) -> String {
        let path = format!("{}?show=all", path(self.run));
        let (status, html) = self.page_as(&self.sessions[who], &path).await;
        assert_eq!(status, StatusCode::OK, "{who}");
        html
    }

    /// The fields for one member, with what `html` says about them.
    fn choose(
        &self,
        html: &str,
        member: &str,
        action: &str,
        reason: &str,
    ) -> Vec<(String, String)> {
        let uuid = self.uuids[member];
        let (_, rest) = html
            .split_once(&format!("name=\"seen.{uuid}\" value=\""))
            .expect("Nothing to choose");
        let (seen, _) = rest.split_once('"').expect("Broken page");
        vec![
            (format!("seen.{uuid}"), seen.to_string()),
            (format!("do.{uuid}"), action.to_string()),
            (format!("why.{uuid}"), reason.to_string()),
        ]
    }

    async fn post_as(
        &self,
        session: &KubidmClient,
        path: &str,
        fields: &[(String, String)],
        sender: Option<(&'static str, &'static str)>,
    ) -> Response {
        let mut post = self
            .http
            .post(session.get_origin().join(path).expect("Invalid url"))
            .bearer_auth(session.get_token().await.expect("No session"))
            .form(fields);
        if let Some((name, value)) = sender {
            post = post.header(name, value);
        }
        post.send().await.expect("Failed to send the request")
    }

    /// Save. Returns the address of the next page, or the page that says why nothing was saved.
    async fn save(&self, who: &str, fields: &[(String, String)]) -> Result<String, String> {
        let response = self
            .post_as(&self.sessions[who], &path(self.run), fields, HERE)
            .await;
        if response.status() == StatusCode::SEE_OTHER {
            let to = response.headers()[header::LOCATION].to_str();
            return Ok(to.expect("Invalid address").to_string());
        }
        assert_eq!(response.status(), StatusCode::CONFLICT);
        Err(response.text().await.expect("Failed to read"))
    }

    async fn decision(&self, member: &str) -> Option<AccessReviewDecision> {
        let run = self.sessions[REVIEWER_B]
            .access_review_run_get(self.run)
            .await
            .expect("Failed to read the run");
        let uuid = self.uuids[member];
        run.members
            .into_iter()
            .find(|found| found.uuid == uuid)
            .expect("Not in the run")
            .decision
    }

    async fn action(&self, member: &str) -> Option<AccessReviewAction> {
        self.decision(member).await.map(|decision| decision.action)
    }
}

const HERE: Option<(&str, &str)> = Some(("sec-fetch-site", "same-origin"));

#[track_caller]
fn has(html: &str, texts: &[&str]) {
    for text in texts {
        assert!(html.contains(text), "{text} in {html}");
    }
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_review_several_at_once(rsclient: &KubidmClient) {
    let web = Web::setup(rsclient).await;

    // The list leads to it.
    let (status, html) = web.page_as(&web.sessions[REVIEWER_A], LIST).await;
    assert_eq!(status, StatusCode::OK);
    has(
        &html,
        &[
            "<b>1 access review</b> needs your decisions",
            "web_review. 0 of 3 members decided.",
            &format!("href=\"{}\"", path(web.run)),
            "Reviews <span class=\"k-count\">1</span>",
        ],
    );

    // A reviewer who is a member does not decide on themselves.
    let html = web.page(REVIEWER_A).await;
    has(&html, &["This is you. Another reviewer decides."]);
    let own = web.uuids[REVIEWER_A];
    assert!(!html.contains(&format!("do.{own}")));

    // Two decisions with one save. The same again is not recorded a second time.
    let mut fields = web.choose(&html, LEAVER, "remove", "Moved <b>away</b>");
    fields.extend(web.choose(&html, STAYER, "keep", ""));
    let next = web.save(REVIEWER_A, &fields).await.expect("Not saved");
    assert_eq!(next, format!("{}?saved=1", path(web.run)));
    let first = web.decision(LEAVER).await.expect("No decision");
    assert_eq!(first.action, AccessReviewAction::Remove);
    assert_eq!(first.reason.as_deref(), Some("Moved <b>away</b>"));
    assert_eq!(web.action(STAYER).await, Some(AccessReviewAction::Keep));
    let again = web.save(REVIEWER_A, &fields).await.expect("Not saved");
    assert_eq!(again, format!("{}?saved=0", path(web.run)));
    assert_eq!(web.decision(LEAVER).await, Some(first));

    let (_, html) = web.page_as(&web.sessions[REVIEWER_A], &next).await;
    has(
        &html,
        &[
            "Your decisions are saved.",
            "Everyone you can decide on in ",
            "1 member is to be removed.",
            "Removed by you, ",
            "Moved &#60;b&#62;away&#60;/b&#62;",
        ],
    );
    assert!(!html.contains("k-count"));

    // The other reviewer still has someone to decide on, and sees the reason.
    let html = web.page(REVIEWER_B).await;
    has(
        &html,
        &[
            "Decide who stays in ",
            "Removed by web_reviewer_a",
            "Reviews <span class=\"k-count\">1</span>",
        ],
    );
    let fields = web.choose(&html, REVIEWER_A, "keep", "");
    web.save(REVIEWER_B, &fields).await.expect("Not saved");
    assert_eq!(web.action(REVIEWER_A).await, Some(AccessReviewAction::Keep));

    // All or nothing: one that is not allowed takes the others with it.
    let html = web.page(REVIEWER_A).await;
    let mut fields = web.choose(&html, STAYER, "remove", "");
    let theirs = web.page(REVIEWER_B).await;
    fields.extend(web.choose(&theirs, REVIEWER_A, "remove", ""));
    let html = web
        .save(REVIEWER_A, &fields)
        .await
        .expect_err("Decided on themselves");
    has(&html, &["Your decisions were not saved."]);
    assert_eq!(web.action(STAYER).await, Some(AccessReviewAction::Keep));
    assert_eq!(web.action(REVIEWER_A).await, Some(AccessReviewAction::Keep));
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_review_changed_meanwhile(rsclient: &KubidmClient) {
    let web = Web::setup(rsclient).await;
    let before = web.page(REVIEWER_A).await;

    // The other reviewer is faster, on one of the two.
    web.sessions[REVIEWER_B]
        .access_review_run_decide(
            web.run,
            vec![AccessReviewMemberDecision {
                member: LEAVER.to_string(),
                action: AccessReviewAction::Remove,
                reason: Some("Left in May".to_string()),
            }],
        )
        .await
        .expect("Failed to decide");
    let mut fields = web.choose(&before, LEAVER, "keep", "");
    fields.extend(web.choose(&before, STAYER, "keep", ""));
    let html = web
        .save(REVIEWER_A, &fields)
        .await
        .expect_err("Overruled unseen");
    has(
        &html,
        &[
            "Your decisions were not saved.",
            "there is another decision on web_leaver.",
            "Left in May",
        ],
    );
    assert_eq!(web.action(LEAVER).await, Some(AccessReviewAction::Remove));
    assert_eq!(web.action(STAYER).await, None);

    // Having seen it, they can. The last decision counts.
    let mut fields = web.choose(&html, LEAVER, "keep", "");
    fields.extend(web.choose(&html, STAYER, "keep", ""));
    web.save(REVIEWER_A, &fields).await.expect("Not saved");
    for member in [LEAVER, STAYER] {
        assert_eq!(web.action(member).await, Some(AccessReviewAction::Keep));
    }

    // Cancelled while the page was open.
    let html = web.page(REVIEWER_A).await;
    rsclient
        .access_review_run_cancel(web.run)
        .await
        .expect("Failed to cancel");
    let fields = web.choose(&html, LEAVER, "remove", "");
    let html = web
        .save(REVIEWER_A, &fields)
        .await
        .expect_err("Decided after the end");
    has(&html, &["The review was cancelled in the meantime."]);
    assert!(!html.contains("Save decisions"));
    let run = web.sessions[REVIEWER_A]
        .access_review_run_get(web.run)
        .await
        .expect("Failed to read the run");
    assert_eq!(run.summary.state, AccessReviewRunState::Cancelled);
    assert_eq!(web.action(LEAVER).await, Some(AccessReviewAction::Keep));
    let (_, html) = web.page_as(&web.sessions[REVIEWER_A], LIST).await;
    has(
        &html,
        &[
            "No access review",
            "web_review. An administrator cancelled it.",
        ],
    );
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_review_who_may(rsclient: &KubidmClient) {
    let web = Web::setup(rsclient).await;
    let html = web.page(REVIEWER_A).await;
    let fields = web.choose(&html, LEAVER, "remove", "");
    let here = path(web.run);

    // For anyone else, members included, it looks like a review that does not exist.
    let missing = path(Uuid::new_v4());
    let nonsense = "/ui/decisions/review/nonsense".to_string();
    for who in [OUTSIDER, LEAVER] {
        let session = &web.sessions[who];
        let expected = web.page_as(session, &missing).await;
        assert_eq!(expected.0, StatusCode::NOT_FOUND);
        for path in [&here, &nonsense] {
            assert_eq!(web.page_as(session, path).await, expected);
        }
        for path in [&here, &missing, &nonsense] {
            let response = web.post_as(session, path, &fields, HERE).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
        let (_, html) = web.page_as(session, LIST).await;
        has(&html, &["There is no review for you"]);
        assert!(!html.contains(GROUP));
    }

    // A review administrator who does not review only looks.
    let (status, html) = web.page_as(rsclient, &here).await;
    assert_eq!(status, StatusCode::OK);
    has(&html, &["Others decide who stays in "]);
    assert!(!html.contains("type=\"radio\""));
    let response = web.post_as(rsclient, &here, &fields, HERE).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);

    // Forms of other sites, also of one below the same domain, or without a sender.
    let reviewer = &web.sessions[REVIEWER_A];
    for sender in [
        Some(("sec-fetch-site", "same-site")),
        Some(("sec-fetch-site", "cross-site")),
        Some(("origin", "https://example.com")),
        None,
    ] {
        let response = web.post_as(reviewer, &here, &fields, sender).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{sender:?}");
    }
    // Something that the page does not send.
    let other = [("do.nobody".to_string(), "keep".to_string())];
    let response = web.post_as(reviewer, &here, &other, HERE).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // Looking changes nothing, whatever the address says.
    let leaver = web.uuids[LEAVER];
    let address = format!("{here}?seen.{leaver}=&do.{leaver}=remove&show=nonsense&page=-1");
    let (status, _) = web.page_as(reviewer, &address).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(web.action(LEAVER).await, None);

    // A session that is not confirmed has nothing to choose. One that was confirmed when the page
    // was opened keeps what was chosen, but saves nothing.
    let unconfirmed = signed_in(rsclient, REVIEWER_A).await;
    let confirm = format!("{here}/confirm");
    let (_, html) = web.page_as(&unconfirmed, &here).await;
    has(&html, &[&format!("href=\"{confirm}\"")]);
    assert!(!html.contains("type=\"radio\""));
    let response = web.post_as(&unconfirmed, &here, &fields, HERE).await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let html = response.text().await.expect("Failed to read");
    has(
        &html,
        &[
            "Your session is not confirmed any more.",
            &format!("id=\"remove-{leaver}\" value=\"remove\" checked"),
        ],
    );
    let (status, html) = web.page_as(&unconfirmed, &confirm).await;
    assert_eq!(status, StatusCode::OK);
    has(&html, &["You are about to decide on an access review."]);
    assert_eq!(web.action(LEAVER).await, None);
}
