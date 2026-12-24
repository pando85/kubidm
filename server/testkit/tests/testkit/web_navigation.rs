//! Kubidm: the navigation of the web interface: who sees which entry, how many decisions wait, and
//! that every page can still be reached.

use kubidm_client::{KubidmClient, StatusCode};
use kubidm_proto::v1::{
    AccessReviewAction, AccessReviewCreateRequest, AccessReviewMemberDecision,
    ApprovalOperationType, ApprovalPattern, ApprovalPolicyCreateRequest, JitAccessRequestCreate,
};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
    NOT_ADMIN_TEST_PASSWORD,
};
use std::collections::BTreeMap;

const PLAIN: &str = "nav_plain";
const PEOPLE_ADMIN: &str = "nav_people_admin";
const MANAGER: &str = "nav_manager";
const APPROVER: &str = "nav_approver";
const REVIEWER: &str = "nav_reviewer";
const EVERYONE: [&str; 5] = [PLAIN, PEOPLE_ADMIN, MANAGER, APPROVER, REVIEWER];
const GROUP: &str = "nav_group";

async fn session(rsclient: &KubidmClient, id: &str, password: &str) -> KubidmClient {
    let session = rsclient.new_session().expect("Failed to create a session");
    session
        .auth_simple_password(id, password)
        .await
        .expect("Failed to login");
    session
}

/// Ask for a page the way a browser with this session does.
async fn answer(session: &KubidmClient, path: &str) -> (StatusCode, String) {
    let token = session.get_token().await.expect("No session");
    let response = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .expect("Failed to create client.")
        .get(session.get_origin().join(path).expect("Invalid url"))
        .bearer_auth(token)
        .send()
        .await
        .expect("Failed to send the request");
    let status = response.status();
    (status, response.text().await.expect("Failed to read"))
}

async fn page(session: &KubidmClient, path: &str) -> String {
    let (status, html) = answer(session, path).await;
    assert_eq!(status, StatusCode::OK, "{path}");
    html
}

/// The entries of the navigation on the apps page.
async fn entries(session: &KubidmClient) -> Vec<String> {
    let html = page(session, "/ui/apps").await;
    let (_, nav) = html
        .split_once("aria-label=\"Main\">")
        .expect("No navigation");
    let (nav, _) = nav.split_once("</nav>").expect("No end");
    nav.split("</a>")
        .filter_map(|link| {
            let (_, label) = link.split_once("<a ")?.1.split_once('>')?;
            Some(
                label
                    .replace("<span class=\"k-count\">", "")
                    .replace("</span>", "")
                    .trim()
                    .to_string(),
            )
        })
        .collect()
}

async fn setup(rsclient: &KubidmClient) -> BTreeMap<&'static str, KubidmClient> {
    // Built-in accounts have their rights at once, people confirm first.
    let admin = session(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD).await;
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
        .idm_group_add_members("idm_people_admins", &[PEOPLE_ADMIN])
        .await
        .expect("Failed to add the people admin");
    rsclient
        .idm_group_add_members("idm_group_admins", &[PEOPLE_ADMIN])
        .await
        .expect("Failed to let the people admin open groups");
    rsclient
        .idm_group_add_members("idm_ui_enable_experimental_features", &[PEOPLE_ADMIN])
        .await
        .expect("Failed to show the administration");
    rsclient
        .idm_group_create(GROUP, Some(MANAGER))
        .await
        .expect("Failed to create the group");
    admin
        .idm_group_add_members("idm_high_privilege", &[APPROVER, GROUP])
        .await
        .expect("Failed to make them high privilege");

    let mut sessions = BTreeMap::new();
    for id in EVERYONE {
        let session = session(rsclient, id, NOT_ADMIN_TEST_PASSWORD).await;
        session
            .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
            .await
            .expect("Failed to reauth");
        sessions.insert(id, session);
    }
    sessions
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_navigation_by_role(rsclient: &KubidmClient) {
    let sessions = setup(rsclient).await;
    for (id, session) in &sessions {
        let expected: &[&str] = match *id {
            PEOPLE_ADMIN => &["Apps", "My account", "Admin"],
            _ => &["Apps", "My account"],
        };
        assert_eq!(entries(session).await, expected, "{id}");
        assert!(!page(session, "/ui/apps").await.contains("app-search"));
        // Nothing waits for them, and the page says so.
        let html = page(session, "/ui/decisions").await;
        assert!(html.contains("<b>Nothing</b> needs your decision"), "{id}");
    }

    // The entry for idm_admin follows the same rule: the group decides, not the rights.
    assert_eq!(entries(rsclient).await, ["Apps", "My account"]);

    // All addresses still work, each with one navigation, one section menu and one main part.
    let people_admin = &sessions[PEOPLE_ADMIN];
    let person = rsclient
        .idm_person_account_get(PLAIN)
        .await
        .expect("Failed to get the person")
        .expect("No such person")
        .attrs["uuid"][0]
        .clone();
    let group = rsclient
        .idm_group_get("idm_all_persons")
        .await
        .expect("Failed to get the group")
        .expect("No such group")
        .attrs["uuid"][0]
        .clone();
    for (path, title) in [
        ("/ui/profile", "Profile"),
        ("/ui/access", "My access"),
        ("/ui/enrol", "Add a device"),
        ("/ui/radius", "Wi-Fi"),
        ("/ui/admin/persons", "People"),
        ("/ui/admin/groups", "Groups"),
        ("/ui/admin/oauth2", "OAuth2"),
        (&format!("/ui/admin/person/{person}/view"), PLAIN),
        (&format!("/ui/admin/group/{group}/view"), "idm_all_persons"),
    ] {
        let html = page(people_admin, path).await;
        assert!(html.contains(&format!("<title>{title}</title>")), "{path}");
        for once in [
            "<h1",
            "<main",
            "aria-label=\"Main\"",
            "aria-label=\"Section\"",
        ] {
            assert_eq!(html.matches(once).count(), 1, "{path} {once}");
        }
    }
    let (status, _) = answer(people_admin, "/ui/update_credentials").await;
    assert_eq!(status, StatusCode::OK);

    // An entry that is not shown is not a check: the page itself only has what its reader may see.
    let html = page(&sessions[PLAIN], "/ui/admin/persons").await;
    assert!(!html.contains(PEOPLE_ADMIN));
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_navigation_counts_decisions(rsclient: &KubidmClient) {
    let sessions = setup(rsclient).await;
    let waiting = |count: usize| {
        vec![
            "Apps".to_string(),
            format!("Decisions {count}"),
            "My account".to_string(),
        ]
    };

    // An access review for the reviewer.
    rsclient
        .idm_group_create("nav_reviewed", None)
        .await
        .expect("Failed to create the group");
    rsclient
        .idm_group_add_members("nav_reviewed", &[PLAIN])
        .await
        .expect("Failed to add members");
    rsclient
        .access_review_create(&AccessReviewCreateRequest {
            name: "nav_review".to_string(),
            description: None,
            group: "nav_reviewed".to_string(),
            reviewers: vec![REVIEWER.to_string()],
            start: None,
            duration_secs: 3600,
            repeat_secs: None,
            undecided: AccessReviewAction::Keep,
        })
        .await
        .expect("Failed to create the review");

    // An access request for the approver.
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
            name: "nav_policy".to_string(),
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
    sessions[MANAGER]
        .idm_group_time_bounded_enable(GROUP, Some(900))
        .await
        .expect("Failed to open the group");
    let request = sessions[PLAIN]
        .jit_access_request(&JitAccessRequestCreate {
            group: GROUP.to_string(),
            duration_seconds: 600,
            justification: "incident 42".to_string(),
        })
        .await
        .expect("Failed to request")
        .uuid;

    assert_eq!(entries(&sessions[APPROVER]).await, waiting(1));
    assert_eq!(entries(&sessions[REVIEWER]).await, waiting(1));
    for id in [PLAIN, PEOPLE_ADMIN, MANAGER] {
        let entries = entries(&sessions[id]).await;
        assert!(!entries.iter().any(|e| e.contains("Decisions")), "{id}");
    }
    let html = page(&sessions[APPROVER], "/ui/decisions").await;
    assert!(html.contains("nav_plain asks to join nav_group for a time"));
    assert!(html.contains(&format!("href=\"/ui/decisions/request/{request}\"")));
    assert!(!html.contains("nav_reviewed"));
    let html = page(&sessions[REVIEWER], "/ui/decisions").await;
    assert!(html.contains("Review who stays in nav_reviewed"));
    assert!(!html.contains("incident 42") && !html.contains("nav_plain asks"));

    // Once decided, nothing is left.
    sessions[APPROVER]
        .approval_request_approve(&request.to_string(), None)
        .await
        .expect("Failed to approve");
    let run = sessions[REVIEWER]
        .access_review_run_list()
        .await
        .expect("Failed to list")[0]
        .uuid;
    sessions[REVIEWER]
        .access_review_run_decide(
            run,
            vec![AccessReviewMemberDecision {
                member: PLAIN.to_string(),
                action: AccessReviewAction::Keep,
                reason: None,
            }],
        )
        .await
        .expect("Failed to decide");
    for id in [APPROVER, REVIEWER] {
        assert_eq!(entries(&sessions[id]).await, ["Apps", "My account"], "{id}");
    }
}
