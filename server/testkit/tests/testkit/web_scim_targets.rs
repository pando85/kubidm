//! Kubidm: the pages for SCIM targets: who sees them, that every action needs the right and a
//! confirmation, and that no secret is on a page. What the server then sends is in
//! `scim_provisioning_test`.

use super::web_directory::{group_uuid, login, login_idm_admin, visitor};
use kubidm_client::{KubidmClient, StatusCode};
use kubidm_proto::constants::{
    ATTR_SCIM_TARGET_DEPROVISION_DELETE, ATTR_SCIM_TARGET_DRY_RUN, ATTR_SCIM_TARGET_ENABLED,
    ATTR_SCIM_TARGET_GROUP, ATTR_SCIM_TARGET_RECONCILE_REQUEST, ATTR_SCIM_TARGET_SCOPE_GROUP,
    ATTR_SCIM_TARGET_URL,
};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD};

const LIST: &str = "/ui/admin/scim_targets";
const TARGET: &str = "wst_chat";
const STAFF: &str = "wst_staff";
const ADDRESS: &str = "https://addr-user:url-password@chat.example.com/scim/v2?key=url-key";
const NEW_ADDRESS: &str = "https://addr-user:url-password@talk.example.com/scim/v2?key=url-key";
/// The token, and what the address has besides the host and the path.
const SECRETS: [&str; 4] = ["wst-bearer-token", "addr-user", "url-password", "url-key"];

/// Only `admin` manages targets.
async fn admin(rsclient: &KubidmClient) -> KubidmClient {
    let session = rsclient.new_session().expect("Failed to create a session");
    session
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as admin");
    session
}

/// The value of an attribute that has one value or none.
async fn value(admin: &KubidmClient, attr: &str) -> Option<String> {
    admin
        .idm_scim_target_get_attr(TARGET, attr)
        .await
        .expect("Failed to get the attribute")
        .and_then(|mut values| values.pop())
}

/// Whether the target is switched on, and in a trial.
async fn state(admin: &KubidmClient) -> (bool, bool) {
    let is_true = |value: Option<String>| value.as_deref() == Some("true");
    (
        is_true(value(admin, ATTR_SCIM_TARGET_ENABLED).await),
        is_true(value(admin, ATTR_SCIM_TARGET_DRY_RUN).await),
    )
}

/// What the page sends when somebody switches the target on.
fn settings_of(page: &str) -> String {
    let (_, rest) = page
        .split_once("name=\"settings\" value=\"")
        .expect("The page can't switch it on");
    let (settings, _) = rest.split_once('"').expect("No end");
    assert!(!settings.is_empty());
    settings.to_string()
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_scim_target_actions(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    let admin = admin(rsclient).await;
    let plain = visitor(rsclient, "wst_plain", &["idm_group_admins"]).await;
    let boss = visitor(rsclient, "wst_boss", &[]).await;
    admin
        .idm_group_add_members("idm_scim_provisioning_admins", &["wst_boss"])
        .await
        .expect("Failed to add the administrator");
    rsclient
        .idm_group_create(STAFF, None)
        .await
        .expect("Failed to create the group");

    let list = boss.page(LIST).await;
    assert!(list.contains("no SCIM targets") && list.contains("scim-target create"));

    admin
        .idm_scim_target_create(TARGET, &ADDRESS.parse().expect("url"), Some("The chat"))
        .await
        .expect("Failed to create the target");
    admin
        .idm_scim_target_add_attr(TARGET, ATTR_SCIM_TARGET_SCOPE_GROUP, &[STAFF])
        .await
        .expect("Failed to add the group");
    let uuid = value(&admin, "uuid").await.expect("No uuid");
    let view = format!("/ui/admin/scim_target/{uuid}/view");
    let action = |name: &str| format!("/scim_target/{uuid}/{name}");

    // Without the right, it is not there.
    plain.unlock().await;
    let list = plain.page(LIST).await;
    assert!(list.contains("no SCIM targets"));
    assert!(!list.contains(TARGET) && !list.contains("scim-target create"));
    let hidden = plain.open(&view).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert!(!hidden.html.contains(TARGET));

    // Who may manage targets sees it, and that a token is missing.
    let list = boss.page(LIST).await;
    assert!(list.contains(&view) && list.contains(TARGET));
    let page = boss.page(&view).await;
    for words in [
        "is <b>switched off</b>",
        "The chat",
        "https://chat.example.com/scim/v2",
        "A part is left out",
        STAFF,
        "scim-target set-bearer-token wst_chat",
        "href=\"/ui/unlock\"",
    ] {
        assert!(page.contains(words), "{words}");
    }
    assert!(!page.contains("hx-post"));
    admin
        .idm_scim_target_set_bearer_token(TARGET, SECRETS[0])
        .await
        .expect("Failed to set the token");
    let page = boss.page(&view).await;
    assert!(page.contains("nobody can read it") && !page.contains("set-bearer-token"));

    // A hidden control is not the check.
    for name in ["trial", "enable", "disable", "reconcile"] {
        let locked = boss.post(&action(name), &[]).await;
        assert_eq!(locked.status, StatusCode::FORBIDDEN, "{name}");
        assert!(locked.html.contains("First confirm that it"), "{name}");
        let refused = plain.post(&action(name), &[]).await;
        assert!(
            [StatusCode::FORBIDDEN, StatusCode::NOT_FOUND].contains(&refused.status),
            "{name} {}",
            refused.status
        );
        assert!(!refused.html.contains(TARGET), "{name}");
    }
    boss.unlock().await;
    let forged = boss.forge(&action("enable"), &[]).await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    assert_eq!(state(&admin).await, (false, false));

    // One that is off can't be compared, and nothing is stored for later.
    let refused = boss.post(&action("reconcile"), &[]).await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(
        value(&admin, ATTR_SCIM_TARGET_RECONCILE_REQUEST).await,
        None
    );

    let act = async |name: &str, form: &[(&str, &str)]| {
        let done = boss.post(&action(name), form).await;
        assert_eq!(done.status, StatusCode::OK, "{name} {}", done.html);
        assert!(done.redirect.starts_with(&view), "{name}");
        let page = boss.page(&done.redirect).await;
        for secret in SECRETS {
            assert!(!page.contains(secret), "{name} {secret}");
        }
        page
    };
    let page = act("trial", &[]).await;
    assert!(page.contains("wst_chat gets nothing") && page.contains("is in a <b>trial</b>"));
    assert!(page.contains("No result yet") && page.contains("The trial has no result yet,"));
    assert_eq!(state(&admin).await, (true, true));

    let page = act("reconcile", &[]).await;
    assert!(page.contains("You asked for a full comparison"));
    let first = value(&admin, ATTR_SCIM_TARGET_RECONCILE_REQUEST).await;
    act("reconcile", &[]).await;
    let second = value(&admin, ATTR_SCIM_TARGET_RECONCILE_REQUEST).await;
    assert!(first.is_some() && second.is_some() && first != second);

    // Whoever switches it on has seen what it gets, and what is removed there.
    let nothing: &[(&str, &str)] = &[];
    let mut settings = settings_of(&page);
    for (attr, value, words) in [
        (ATTR_SCIM_TARGET_GROUP, STAFF, "are deactivated there"),
        (
            ATTR_SCIM_TARGET_URL,
            NEW_ADDRESS,
            "https://talk.example.com",
        ),
        (
            ATTR_SCIM_TARGET_DEPROVISION_DELETE,
            "true",
            "are deleted there",
        ),
    ] {
        admin
            .idm_scim_target_set_attr(TARGET, attr, &[value])
            .await
            .expect("Failed to change the target");
        for old in [nothing, &[("settings", settings.as_str())]] {
            let refused = boss.post(&action("enable"), old).await;
            assert_eq!(refused.status, StatusCode::CONFLICT, "{attr}");
            assert!(refused.html.contains("Someone changed this target"));
            assert!(refused.html.contains(&format!("href=\"{view}\"")));
        }
        assert_eq!(state(&admin).await, (true, true), "{attr}");
        let page = boss.page(&view).await;
        assert!(page.contains(words), "{words}");
        let changed = settings_of(&page);
        assert_ne!(settings, changed, "{attr}");
        settings = changed;
    }
    let on = [("settings", settings.as_str())];

    // As if the time since the confirmation had run out while the page was open.
    let expired = login(rsclient, "wst_boss", NOT_ADMIN_TEST_PASSWORD).await;
    for (name, form) in [
        ("trial", nothing),
        ("enable", &on[..]),
        ("disable", &[("sending", "false")]),
        ("reconcile", nothing),
    ] {
        let refused = expired.post(&action(name), form).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{name}");
        assert!(
            refused.html.contains("First confirm that it"),
            "{name} {}",
            refused.html
        );
    }
    assert_eq!(state(&admin).await, (true, true));

    let page = act("enable", &on).await;
    assert!(page.contains("wst_chat is switched on."));
    assert_eq!(state(&admin).await, (true, false));
    // A page that still shows the trial does not stop it.
    for form in [nothing, &[("sending", "false")]] {
        let refused = boss.post(&action("disable"), form).await;
        assert_eq!(refused.status, StatusCode::CONFLICT);
        assert!(refused.html.contains("There is no trial any more."));
        assert_eq!(state(&admin).await, (true, false));
    }
    // A trial would stop it. Only a page from before offers that.
    let refused = boss.post(&action("trial"), &[]).await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(state(&admin).await, (true, false));

    let page = act("disable", &[("sending", "true")]).await;
    assert!(page.contains("What it already has stays there."));
    assert_eq!(state(&admin).await, (false, false));

    act("trial", &[]).await;
    let page = act("disable", &[("sending", "false")]).await;
    assert!(page.contains("The trial has ended"));
    assert_eq!(state(&admin).await, (false, true));

    // The link of the group is only for those who may see the group.
    let group = format!("/ui/admin/group/{}/view", group_uuid(rsclient, STAFF).await);
    assert!(!page.contains(&group));

    admin
        .idm_scim_target_delete(TARGET)
        .await
        .expect("Failed to delete the target");
    assert_eq!(boss.open(&view).await.status, StatusCode::NOT_FOUND);
    for name in ["trial", "enable", "disable", "reconcile"] {
        let gone = boss.post(&action(name), &[]).await;
        assert_eq!(gone.status, StatusCode::NOT_FOUND, "{name}");
    }
}
