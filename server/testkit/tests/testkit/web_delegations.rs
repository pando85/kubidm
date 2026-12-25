//! Kubidm: the pages for delegations: who sees them, and that adding and ending one gives and takes
//! the rights.

use super::web_directory::{group_uuid, login_idm_admin, person_uuid, visitor};
use kubidm_client::{ClientError, KubidmClient, StatusCode};
use kubidm_proto::internal::{Filter, OperationError};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{ADMIN_TEST_PASSWORD, ADMIN_TEST_USER};

const LIST: &str = "/ui/admin/delegations";
const NEW: &str = "/ui/admin/delegation/new";
const CREATE: &str = "/delegation/create";
const HELPERS: &str = "wdg_helpers";
const STAFF: &str = "wdg_staff";

/// Only `admin` can change who administers access.
async fn admin(rsclient: &KubidmClient) -> KubidmClient {
    let session = rsclient.new_session().expect("Failed to create a session");
    session
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as admin");
    session
}

async fn make_group(rsclient: &KubidmClient, name: &str, manager: Option<&str>, members: &[&str]) {
    rsclient
        .idm_group_create(name, manager)
        .await
        .expect("Failed to create the group");
    if !members.is_empty() {
        rsclient
            .idm_group_add_members(name, members)
            .await
            .expect("Failed to add the members");
    }
}

async fn open_link(rsclient: &KubidmClient, token: String) -> Result<(), ClientError> {
    rsclient
        .new_session()
        .expect("Failed to create a session")
        .idm_account_credential_update_exchange(token)
        .await
        .map(|_| ())
}

fn form<'a>(receiver: &'a str, template: &'a str, scope: &'a str) -> [(&'static str, &'a str); 3] {
    [
        ("receiver", receiver),
        ("template", template),
        ("scope", scope),
    ]
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_delegation_add_use_and_end(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    let admin = admin(rsclient).await;
    let helper = visitor(rsclient, "wdg_helper", &[]).await;
    let plain = visitor(rsclient, "wdg_plain", &["idm_group_admins"]).await;
    let boss = visitor(rsclient, "wdg_boss", &["idm_group_admins"]).await;
    rsclient
        .idm_person_account_create("wdg_target", "Target")
        .await
        .expect("Failed to create the person");
    make_group(rsclient, HELPERS, None, &["wdg_helper"]).await;
    make_group(rsclient, STAFF, None, &["wdg_target"]).await;
    admin
        .idm_group_add_members("idm_access_control_admins", &["wdg_boss"])
        .await
        .expect("Failed to add the administrator");
    let target = format!(
        "/ui/admin/person/{}/view",
        person_uuid(rsclient, "wdg_target").await
    );
    let reset = target
        .replace("/ui/admin", "")
        .replace("/view", "/reset_link");

    // Before.
    assert!(boss.page(LIST).await.contains("There are no delegations"));
    for visitor in [&helper, &plain] {
        visitor.unlock().await;
    }
    assert_eq!(helper.open(&target).await.status, StatusCode::NOT_FOUND);

    // Adding needs the right, a confirmation, and a form of our own pages.
    let good = form(HELPERS, "helpdesk", STAFF);
    let locked = boss.page(NEW).await;
    assert!(locked.contains("href=\"/ui/unlock\"") && !locked.contains(CREATE));
    let refused = boss.post(CREATE, &good).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.html.contains("First confirm that it"));
    boss.unlock().await;
    for refused in [
        plain.post(CREATE, &good).await,
        helper.post(CREATE, &good).await,
        boss.forge(CREATE, &good).await,
    ] {
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
    }
    assert!(admin.delegation_list().await.expect("list").is_empty());

    assert!(boss.page(NEW).await.contains(CREATE));
    let added = boss.post(CREATE, &good).await;
    assert_eq!(added.status, StatusCode::OK, "{}", added.html);
    let view = added.redirect.replace("?done=added", "");
    let page = boss.page(&added.redirect).await;
    for words in [
        "The delegation was added.",
        "<b>reset credentials</b>",
        "can sign in as them",
        "Someone ends it",
        "wdg_boss",
        &format!(
            "/ui/admin/group/{}/view",
            group_uuid(rsclient, HELPERS).await
        ),
    ] {
        assert!(page.contains(words), "{words}");
    }
    let end = view.replace("/ui/admin", "").replace("/view", "/end");
    assert!(page.contains(&end));
    let list = boss.page(LIST).await;
    assert!(list.contains(&view) && list.contains(HELPERS) && list.contains(STAFF));
    let again = boss.post(CREATE, &good).await;
    assert!(again.html.contains("already there"), "{}", again.html);

    // It works, and makes no administrator of delegations.
    assert!(helper.page(&target).await.contains("/reset_link"));
    let link = helper.post(&reset, &[]).await;
    assert_eq!(link.status, StatusCode::OK);
    let token = link
        .html
        .split_once("/ui/reset?token=")
        .and_then(|(_, rest)| {
            rest.split(|c: char| !(c.is_alphanumeric() || c == '-'))
                .next()
        })
        .expect("No link")
        .to_string();
    open_link(rsclient, token.clone())
        .await
        .expect("The link does not work");

    // Both groups say so, but only to those who may see delegations.
    for group in [HELPERS, STAFF] {
        let page = format!("/ui/admin/group/{}/view", group_uuid(rsclient, group).await);
        assert!(boss.page(&page).await.contains(&view), "{group}");
        let html = plain.page(&page).await;
        assert!(html.contains(group) && !html.contains("delegation"));
    }
    for visitor in [&helper, &plain] {
        for path in [LIST, NEW, &view] {
            let refused = visitor.open(path).await;
            assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
            assert!(!refused.html.contains(STAFF), "{path}");
        }
        let refused = visitor.post(&end, &[]).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert!(refused.html.contains("the right to add or end"));
    }
    assert_eq!(boss.forge(&end, &[]).await.status, StatusCode::FORBIDDEN);
    // A group that it needs stays, with a reason.
    let staff = group_uuid(rsclient, STAFF).await;
    let kept = plain.post(&format!("/group/{staff}/remove"), &[]).await;
    assert_eq!(kept.status, StatusCode::CONFLICT);
    assert!(kept.html.contains("a delegation still needs this group"));

    // Only a delegation can be ended this way, not another access profile.
    let profile = "00000000-0000-0000-0000-ffffff000001";
    let missing = boss.post(&format!("/delegation/{profile}/end"), &[]).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    assert_eq!(admin.delegation_list().await.expect("list").len(), 1);
    let ended = boss.post(&end, &[]).await;
    assert_eq!(ended.redirect, format!("{LIST}?done=deleted"));
    let list = boss.page(&ended.redirect).await;
    assert!(list.contains("The delegation was ended.") && !list.contains(&view));
    let gone = boss.open(&view).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert!(gone.html.contains("This delegation is <b>not there</b>"));

    // The same session has lost the rights. As the dialog says, a link from before ends too.
    assert_eq!(helper.open(&target).await.status, StatusCode::NOT_FOUND);
    assert_ne!(helper.post(&reset, &[]).await.status, StatusCode::OK);
    match open_link(rsclient, token).await {
        Err(ClientError::Http(StatusCode::FORBIDDEN, error, _)) => {
            assert_eq!(error, Some(OperationError::CU0011IntentTokenRefused))
        }
        other => panic!("{other:?}"),
    }
    let deleted = plain.post(&format!("/group/{staff}/remove"), &[]).await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.html);
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_delegation_refusals_and_words(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    let admin = admin(rsclient).await;
    let boss = visitor(rsclient, "wdg_boss", &[]).await;
    boss.unlock().await;
    admin
        .idm_group_add_members("idm_access_control_admins", &["wdg_boss"])
        .await
        .expect("Failed to add the administrator");
    make_group(rsclient, HELPERS, None, &[]).await;
    make_group(rsclient, STAFF, None, &[HELPERS]).await;
    make_group(rsclient, "wdg_office", None, &[]).await;
    make_group(rsclient, "wdg_managed", Some("wdg_boss"), &[]).await;
    make_group(rsclient, "wdg_run", Some(HELPERS), &[]).await;

    for (receiver, template, scope, words) in [
        ("", "helpdesk", STAFF, "Enter the name of a group."),
        ("wdg_nothing", "helpdesk", STAFF, "No group has this name."),
        ("wdg_boss", "helpdesk", STAFF, "No group has this name."),
        (HELPERS, "", "wdg_office", "Choose what they can do."),
        (HELPERS, "root", "wdg_office", "Choose what they can do."),
        (HELPERS, "helpdesk", STAFF, "or is in it"),
        (HELPERS, "helpdesk", "idm_admins", "has high privilege"),
        (
            HELPERS,
            "helpdesk",
            "idm_all_persons",
            "part of every installation",
        ),
        (
            HELPERS,
            "helpdesk",
            "wdg_run",
            "has a manager without high privilege",
        ),
    ] {
        let answer = boss.post(CREATE, &form(receiver, template, scope)).await;
        assert!(answer.redirect.is_empty(), "{receiver} {template} {scope}");
        assert!(answer.html.contains(words), "{words}: {}", answer.html);
    }
    assert!(admin.delegation_list().await.expect("list").is_empty());

    // A filter from the command line tool is there in words. The groups are only links for someone
    // who can open them, which this right does not include.
    let narrow = Filter::AndNot(Box::new(Filter::Eq(
        "memberof".to_string(),
        STAFF.to_string(),
    )));
    let grant = admin
        .delegation_grant("user_admin", HELPERS, "wdg_office", Some(narrow))
        .await
        .expect("Failed to grant");
    let page = boss
        .page(&format!("/ui/admin/delegation/{}/view", grant.uuid))
        .await;
    for words in [
        "<b>manage people</b>",
        "Only if",
        "Is not in",
        STAFF,
        "Delete these people",
    ] {
        assert!(page.contains(words), "{words}");
    }
    assert!(page.contains(HELPERS) && !page.contains("delegation-drift"));

    let part = "part of wdg_office".to_string();
    assert!(boss.page(LIST).await.contains(&part));

    // The page of a group has those that reach it through another group too.
    make_group(rsclient, "wdg_inner", None, &[]).await;
    let inner = format!(
        "/ui/admin/group/{}/view",
        group_uuid(rsclient, "wdg_inner").await
    );
    assert!(!boss.page(&inner).await.contains("group-delegations"));
    rsclient
        .idm_group_add_members("wdg_office", &["wdg_inner"])
        .await
        .expect("Failed to nest the group");
    let html = boss.page(&inner).await;
    assert!(html.contains("group-delegations") && html.contains(&part));

    // The receivers of one can't be the people that another one is about.
    let answer = boss
        .post(CREATE, &form("wdg_office", "helpdesk", HELPERS))
        .await;
    assert!(answer
        .html
        .contains("has rights through a delegation itself"));
}
