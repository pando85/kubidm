//! Kubidm: the pages for access rules: who sees them, and that their conditions only change with the
//! right, after a confirmation, and as the person saw them. What the conditions do is in
//! `stepup_auth_test`.

use super::web_directory::{login, login_idm_admin, visitor};
use kubidm_client::{AccessRule, AccessRuleConditions, KubidmClient, StatusCode};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD};
use time::{Duration, OffsetDateTime};

const LIST: &str = "/ui/admin/access_rules";
const RULE: &str = "idm_acp_group_read";
const PROTECTED: &str = "idm_acp_acp_manage";

/// The current time. Allowed as the server under test runs on the wall clock.
#[allow(clippy::disallowed_methods)]
fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

/// `admin` manages access rules, `idm_admin` does not.
async fn admin(rsclient: &KubidmClient) -> KubidmClient {
    let session = rsclient.new_session().expect("Failed to create a session");
    session
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as admin");
    session
}

async fn get(admin: &KubidmClient, rule: &str) -> AccessRule {
    admin
        .idm_access_rule_get(rule)
        .await
        .expect("Failed to get the rule")
        .expect("No such rule")
}

/// What the form sends to say which conditions the person saw.
fn seen_in(page: &str) -> String {
    let (_, rest) = page
        .split_once("name=\"seen\" value=\"")
        .expect("The page has no form");
    let (seen, _) = rest.split_once('"').expect("No end");
    assert!(!seen.is_empty());
    seen.to_string()
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_access_rule_conditions(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    let admin = admin(rsclient).await;
    let plain = visitor(rsclient, "war_plain", &["idm_group_admins"]).await;
    let boss = visitor(rsclient, "war_boss", &[]).await;
    admin
        .idm_group_add_members("idm_access_control_admins", &["war_boss"])
        .await
        .expect("Failed to add the administrator");
    let original = get(&admin, RULE).await;
    assert!(original.conditions.is_empty());
    let view = format!("/ui/admin/access_rule/{}/view", original.uuid);
    let action = format!("/access_rule/{}/conditions", original.uuid);

    // Without the right, it is not there.
    plain.unlock().await;
    let list = plain.page(LIST).await;
    assert!(list.contains("no access rules") && !list.contains(&view));
    let hidden = plain.open(&view).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert!(!hidden.html.contains(RULE));
    let refused = plain.post(&action, &[("confirm", "session")]).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
    assert!(!refused.html.contains(RULE));

    let protected_uuid = get(&admin, PROTECTED).await.uuid;
    let protected_view = format!("/ui/admin/access_rule/{protected_uuid}/view");
    let list = boss.page(LIST).await;
    assert!(list.contains(&view) && list.contains(&protected_view));
    let list = boss.page(&format!("{LIST}?q=GROUP_READ")).await;
    assert!(list.contains(&view) && !list.contains(&protected_view));
    let page = boss.page(&view).await;
    assert!(page.contains("applies, without conditions"));
    assert!(page.contains("href=\"/ui/unlock\"") && !page.contains("hx-post"));

    // A hidden control is not the check.
    let locked = boss.post(&action, &[("confirm", "session")]).await;
    assert_eq!(locked.status, StatusCode::FORBIDDEN);
    assert!(locked.html.contains("First confirm that it"));
    boss.unlock().await;
    let seen = seen_in(&boss.page(&view).await);
    let forged = boss
        .forge(
            &action,
            &[("seen", &seen), ("confirm", "session"), ("step", "save")],
        )
        .await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    assert_eq!(get(&admin, RULE).await, original);

    // The page says what a change does, and saves nothing yet.
    let until = (now() + Duration::days(30)).date();
    let until_field = format!("{until}T09:00");
    let recent = |step: &'static str, seen: &str| -> Vec<(&'static str, String)> {
        vec![
            ("step", step.to_string()),
            ("seen", seen.to_string()),
            ("confirm", "recent".to_string()),
            ("max_age", "5".to_string()),
            ("max_age_unit", "minutes".to_string()),
            ("from", String::new()),
            ("until", until_field.clone()),
        ]
    };
    let post = async |form: &[(&'static str, String)]| {
        let form: Vec<_> = form
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        boss.post(&action, &form).await
    };
    let check = post(&recent("check", &seen)).await;
    assert_eq!(check.status, StatusCode::OK, "{}", check.html);
    for words in [
        "gives less access than now",
        "API tokens, LDAP and people who signed in through another identity provider never meet this",
        "At most 5 minutes ago",
        "value=\"save\"",
    ] {
        assert!(check.html.contains(words), "{words} {}", check.html);
    }
    assert_eq!(seen_in(&check.html), seen);
    let back = post(&recent("back", &seen)).await;
    assert_eq!(back.status, StatusCode::OK);
    assert!(back.html.contains(&format!("value=\"{until_field}\"")));
    assert!(back.html.contains("value=\"check\""));
    assert_eq!(get(&admin, RULE).await, original);

    // What is wrong is next to the field.
    for (field, value, words) in [
        ("max_age", "0", "Enter 1 or more."),
        ("until", "2020-01-31T09:00", "This time has passed"),
        ("from", "tomorrow", "Enter a date and a time"),
    ] {
        let mut form = recent("save", &seen);
        form.retain(|(name, _)| *name != field);
        form.push((field, value.to_string()));
        let wrong = post(&form).await;
        assert_eq!(wrong.status, StatusCode::OK, "{field}");
        assert!(wrong.html.contains(words), "{field} {}", wrong.html);
    }
    // Without what the person saw, nothing is saved.
    let blind = post(&recent("save", "")).await;
    assert_eq!(blind.status, StatusCode::CONFLICT);
    assert_eq!(get(&admin, RULE).await, original);

    let saved = post(&recent("save", &seen)).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.html);
    assert!(saved.redirect.starts_with(&view));
    let page = boss.page(&saved.redirect).await;
    assert!(page.contains("The conditions were saved."));
    assert!(page.contains("applies, with conditions"));
    let limited = get(&admin, RULE).await;
    assert_eq!(
        limited,
        AccessRule {
            conditions: AccessRuleConditions {
                require_reauth: false,
                reauth_max_age: Some(300),
                from: None,
                until: limited.conditions.until,
            },
            ..original.clone()
        }
    );
    let until_set = limited.conditions.until.expect("No end");
    assert_eq!((until_set.date(), until_set.hour()), (until, 9));

    // The same again is nothing to save. The page from before the change is out of date.
    let seen = seen_in(&page);
    let same = post(&recent("check", &seen)).await;
    assert_eq!(same.status, StatusCode::BAD_REQUEST);
    assert!(same.html.contains("There is nothing to save."));
    let session_only = AccessRuleConditions {
        require_reauth: true,
        ..AccessRuleConditions::default()
    };
    admin
        .idm_access_rule_set_conditions(&limited, &session_only, now())
        .await
        .expect("Failed to change the conditions");
    for step in ["check", "save"] {
        let clear = [("step", step), ("seen", seen.as_str()), ("confirm", "no")];
        let refused = boss.post(&action, &clear).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{step}");
        assert!(refused.html.contains("Someone changed this rule"));
        assert!(refused.html.contains(&format!("href=\"{view}\"")));
    }
    assert_eq!(get(&admin, RULE).await.conditions, session_only);

    // As if the time since the confirmation had run out while the page was open.
    let seen = seen_in(&boss.page(&view).await);
    let clear = [("step", "save"), ("seen", seen.as_str()), ("confirm", "no")];
    let expired = login(rsclient, "war_boss", NOT_ADMIN_TEST_PASSWORD).await;
    let refused = expired.post(&action, &clear).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(refused.html.contains("First confirm that it"));
    assert_eq!(get(&admin, RULE).await.conditions, session_only);

    let cleared = boss.post(&action, &clear).await;
    assert_eq!(cleared.status, StatusCode::OK, "{}", cleared.html);
    assert_eq!(get(&admin, RULE).await, original);

    // The rule that lets them do all this stays as it is.
    let protected = get(&admin, PROTECTED).await;
    let page = boss
        .page(&format!("/ui/admin/access_rule/{}/view", protected.uuid))
        .await;
    assert!(page.contains("have conditions") && !page.contains("hx-post"));
    let action = format!("/access_rule/{}/conditions", protected.uuid);
    let refused = boss.post(&action, &[("confirm", "session")]).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.html.contains("This rule can&#39;t have conditions"));
    assert_eq!(get(&admin, PROTECTED).await, protected);

    let unknown = "11111111-1111-4111-8111-111111111111";
    let answer = boss
        .open(&format!("/ui/admin/access_rule/{unknown}/view"))
        .await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    let action = format!("/access_rule/{unknown}/conditions");
    let answer = boss.post(&action, &[("confirm", "session")]).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}
