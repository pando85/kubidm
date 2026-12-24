//! Kubidm: the page "My access", with sessions of every kind.

use kubidm_client::{http::header, KubidmClient, StatusCode};
use kubidm_proto::v1::{
    ApprovalOperationType, ApprovalPattern, ApprovalPolicyCreateRequest, JitAccessRequestCreate,
};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD,
};
use time::{Duration, OffsetDateTime};

/// The current time. Allowed as the server under test runs on the wall clock.
#[allow(clippy::disallowed_methods)]
fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

const PATH: &str = "/ui/access";
const PERSON: &str = "acc_person";
const COLLEAGUE: &str = "acc_colleague";
const MANAGER: &str = "acc_manager";
const APPROVER: &str = "acc_approver";
const ROBOT: &str = "acc_robot";

/// Opens the page like a browser. Returns the status, where it leads to, and the page.
async fn open(rsclient: &KubidmClient, token: Option<String>) -> (StatusCode, String, String) {
    let mut request = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .expect("Failed to create client.")
        .get(rsclient.make_url(PATH))
        .header(header::ACCEPT, "text/html");
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.expect("Failed to send the request");
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let html = response.text().await.expect("Failed to read");
    (status, location, html)
}

async fn page(session: &KubidmClient) -> String {
    let (status, _, html) = open(session, session.get_token().await).await;
    assert_eq!(status, StatusCode::OK);
    html
}

async fn signed_in(rsclient: &KubidmClient, id: &str, password: &str) -> KubidmClient {
    let session = rsclient.new_session().expect("Failed to create a session");
    session
        .auth_simple_password(id, password)
        .await
        .expect("Failed to login");
    session
}

async fn create_group(rsclient: &KubidmClient, name: &str, members: &[&str]) {
    rsclient
        .idm_group_create(name, Some(MANAGER))
        .await
        .expect("Failed to create the group");
    if !members.is_empty() {
        rsclient
            .idm_group_add_members(name, members)
            .await
            .expect("Failed to add members");
    }
}

/// People, a service account, and groups with temporary memberships.
async fn setup(rsclient: &KubidmClient) {
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as idm_admin");
    for id in [PERSON, COLLEAGUE, MANAGER, APPROVER] {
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
        .idm_service_account_create(ROBOT, ROBOT, IDM_ADMIN_TEST_USER)
        .await
        .expect("Failed to create the service account");

    create_group(rsclient, "acc_team", &[PERSON, COLLEAGUE]).await;
    create_group(rsclient, "acc_company", &["acc_team"]).await;
    create_group(rsclient, "acc_foreign", &[COLLEAGUE]).await;
    let now = now();
    for (group, from, days) in [("acc_on_call", None, 6), ("acc_later", Some(1), 9)] {
        create_group(rsclient, group, &[]).await;
        rsclient
            .idm_group_time_bounded_enable(group, None)
            .await
            .expect("Failed to enable temporary memberships");
        // The colleague leaves it a month later.
        for (member, more) in [(PERSON, 0), (COLLEAGUE, 30), (ROBOT, 0)] {
            rsclient
                .idm_group_time_bounded_member_grant(
                    group,
                    member,
                    from.map(|days| now + Duration::days(days)),
                    now + Duration::days(days + more) + Duration::minutes(5),
                )
                .await
                .expect("Failed to grant");
        }
    }
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_access_of_a_person(rsclient: &KubidmClient) {
    setup(rsclient).await;
    // Signed in, and not confirmed: this session can only read.
    let person = signed_in(rsclient, PERSON, NOT_ADMIN_TEST_PASSWORD).await;
    // The group tells them nothing.
    assert!(!person
        .idm_group_get("acc_on_call")
        .await
        .is_ok_and(|group| group.is_some()));

    let html = page(&person).await;
    for text in [
        "<title>My access</title>",
        "You are in <b>3 groups</b>, <b>1</b> of them for a limited time",
        "<h2>For a limited time</h2>",
        "<b>acc_on_call</b><small>6 days left</small>",
        "<h2>Without an end date</h2>",
        "<b>acc_team</b>",
        "<h2>Through another group</h2>",
        "<b>acc_company</b>",
    ] {
        assert!(html.contains(text), "{text}");
    }
    for text in [
        "acc_later",
        "acc_foreign",
        COLLEAGUE,
        MANAGER,
        "36 days left",
        "idm_admin",
        "Waiting for approval",
        "memberof",
    ] {
        assert!(!html.contains(text), "{text}");
    }
    let colleague = signed_in(rsclient, COLLEAGUE, NOT_ADMIN_TEST_PASSWORD).await;
    let html = page(&colleague).await;
    assert!(html.contains("<b>acc_on_call</b><small>36 days left</small>"));
    assert!(html.contains("<b>acc_foreign</b>"));

    // Someone new. The built-in groups of every account are apart.
    let html = page(&signed_in(rsclient, MANAGER, NOT_ADMIN_TEST_PASSWORD).await).await;
    for text in [
        "<h1>You are in <b>no group</b></h1>",
        "Show 4 groups that come with your account",
        "<b>idm_all_persons</b>",
    ] {
        assert!(html.contains(text), "{text}");
    }
    // Managing the groups does not put them on this page.
    for text in ["limited time", "acc_team", "acc_on_call"] {
        assert!(!html.contains(text), "{text}");
    }
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_access_of_other_sessions(rsclient: &KubidmClient) {
    setup(rsclient).await;

    // An API token is not a session of the web interface, whatever its account is in. The same goes
    // for no token at all.
    let api_token = rsclient
        .idm_service_account_generate_api_token(ROBOT, "test", None, false, false)
        .await
        .expect("Failed to create the token");
    for token in [Some(api_token), None] {
        let (status, location, html) = open(rsclient, token).await;
        assert_eq!((status, location.as_str()), (StatusCode::SEE_OTHER, "/ui"));
        assert!(!html.contains("acc_"));
    }

    // Everybody can be anonymous, so there is nothing of their own to show.
    let anonymous = rsclient.new_session().expect("Failed to create a session");
    anonymous
        .auth_anonymous()
        .await
        .expect("Failed to login as anonymous");
    let (status, _, html) = open(&anonymous, anonymous.get_token().await).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(html.contains("open this page</h1>"));
    assert!(!html.contains("idm_all"));

    // The built-in administrators are service accounts that sign in here. They see their own.
    let html = page(rsclient).await;
    let (own, everyone) = html
        .split_once("Show 1 group that comes with your account")
        .expect("No groups that come with the account");
    assert!(own.contains("<b>idm_admins</b>"));
    assert!(!own.contains("idm_all_accounts"));
    assert!(everyone.contains("<b>idm_all_accounts</b>"));
    assert!(!html.contains("acc_"));
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_access_with_a_request(rsclient: &KubidmClient) {
    setup(rsclient).await;
    let group = "acc_production";
    create_group(rsclient, group, &[]).await;
    signed_in(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .idm_group_add_members("idm_high_privilege", &[APPROVER, group])
        .await
        .expect("Failed to make them high privilege");
    let approver = rsclient
        .idm_person_account_get(APPROVER)
        .await
        .expect("Failed to get the person")
        .expect("No such person")
        .attrs["uuid"][0]
        .parse()
        .expect("Invalid uuid");
    rsclient
        .approval_policy_create(&ApprovalPolicyCreateRequest {
            name: "acc_policy".to_string(),
            description: None,
            operation_types: vec![ApprovalOperationType::GroupMembershipJustInTime],
            approvers: vec![approver],
            backup_approvers: vec![],
            pattern: ApprovalPattern::AnyOne,
            timeout_seconds: 3600,
            escalation_timeout_seconds: None,
            target_groups: vec![],
        })
        .await
        .expect("Failed to create the policy");

    // These confirm that it is them, to change something.
    let confirmed = |id: &'static str| async move {
        let session = signed_in(rsclient, id, NOT_ADMIN_TEST_PASSWORD).await;
        session
            .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to reauth");
        session
    };
    confirmed(MANAGER)
        .await
        .idm_group_time_bounded_enable(group, Some(900))
        .await
        .expect("Failed to open the group");
    let person = confirmed(PERSON).await;
    let request = person
        .jit_access_request(&JitAccessRequestCreate {
            group: group.to_string(),
            duration_seconds: 600,
            justification: "incident 42".to_string(),
        })
        .await
        .expect("Failed to request")
        .uuid;

    // It waits, and gives nothing yet.
    let html = page(&person).await;
    for text in [
        "<h2>Waiting for approval</h2>",
        "You ask to join acc_production for a time",
        &format!("href=\"/ui/decisions/request/{request}\""),
    ] {
        assert!(html.contains(text), "{text}");
    }
    for text in ["<b>acc_production</b>", "incident 42", "are over"] {
        assert!(!html.contains(text), "{text}");
    }

    // Who decides on it finds it under "Decisions", and not here.
    let approver = confirmed(APPROVER).await;
    assert!(!page(&approver).await.contains("acc_production"));

    approver
        .approval_request_approve(&request.to_string(), None)
        .await
        .expect("Failed to approve");
    let html = page(&person).await;
    assert!(html.contains("<b>acc_production</b><small>9 minutes left</small>"));
    assert!(html.contains("Your requests that are over are under"));
    for text in ["Waiting for approval", "incident 42", APPROVER] {
        assert!(!html.contains(text), "{text}");
    }
}
