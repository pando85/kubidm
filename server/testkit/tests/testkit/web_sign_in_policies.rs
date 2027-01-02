//! Kubidm: the pages for sign-in policies: who sees them, and that they only change with the right,
//! after a confirmation, and as the person saw them. What a policy does is in `sign_in_policy_test`.

use super::{
    sign_in_policy_test::{as_admin, as_user, assert_consent_requested, authorise, setup},
    web_directory::{login, visitor},
    web_sign_in_denied::closed_now,
};
use kubidm_client::{KubidmClient, StatusCode};
use kubidm_proto::constants::ATTR_SIGN_IN_POLICY_TIME_WINDOW;
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{NOT_ADMIN_TEST_PASSWORD, TEST_INTEGRATION_RS_ID};

const LIST: &str = "/ui/admin/sign_in_policies";
const POLICY: &str = "web_policy";

/// What a form sends to say which policy the person saw.
fn seen_in(page: &str) -> String {
    let (_, rest) = page
        .split_once("name=\"seen\" value=\"")
        .expect("The page has no form");
    let (seen, _) = rest.split_once('"').expect("No end");
    assert!(!seen.is_empty());
    seen.to_string()
}

async fn exists(admin: &KubidmClient) -> bool {
    admin
        .idm_sign_in_policy_get(POLICY)
        .await
        .expect("Failed to get the policy")
        .is_some()
}

async fn assert_refused(rsclient: &KubidmClient) {
    let response = authorise(rsclient, None).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// The admin is signed in to `rsclient` only to prepare. Later, it is the person who uses the app.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_sign_in_policy_refuses_a_sign_in(rsclient: &KubidmClient) {
    setup(rsclient, false).await;
    let admin = rsclient.new_session().expect("Failed to create a session");
    as_admin(&admin).await;
    let plain = visitor(&admin, "wsp_plain", &[]).await;
    let boss = visitor(&admin, "wsp_boss", &["idm_oauth2_admins"]).await;
    as_user(rsclient).await;
    assert_consent_requested(rsclient, None).await;

    // A session that is not unlocked has no form, and the server doesn't rely on that.
    let add = format!("/ui/admin/sign_in_policy/for/{TEST_INTEGRATION_RS_ID}");
    let page = boss.page(&add).await;
    assert!(page.contains("href=\"/ui/unlock\"") && !page.contains("hx-post"));
    let closed = closed_now();
    let new = [
        ("name", POLICY),
        ("clients", TEST_INTEGRATION_RS_ID),
        ("minimum", "none"),
        ("max_age", ""),
        ("max_age_unit", "minutes"),
        ("windows", closed.as_str()),
    ];
    let create = "/sign_in_policy/create";
    let locked = boss.post(create, &new).await;
    assert_eq!(locked.status, StatusCode::FORBIDDEN);
    assert!(locked.html.contains("First confirm that it"));
    boss.unlock().await;
    assert_eq!(boss.forge(create, &new).await.status, StatusCode::FORBIDDEN);
    assert!(!exists(&admin).await);

    // Nobody else can, also when they are unlocked.
    plain.unlock().await;
    let page = plain.page(&add).await;
    assert!(page.contains("has no right to do this") && !page.contains("hx-post"));
    assert!(plain.page(LIST).await.contains("no sign-in policies"));
    for clients in [TEST_INTEGRATION_RS_ID, "nobody_has_this"] {
        let mut form = new;
        form[1].1 = clients;
        let refused = plain.post(create, &form).await;
        // Not whether there is such a client.
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{clients}");
    }
    assert!(!exists(&admin).await);

    // What is wrong is next to its field, and what was entered stays.
    let page = boss.page(&add).await;
    assert!(page.contains(&format!("{TEST_INTEGRATION_RS_ID}</textarea>")));
    for (at, value, words) in [
        (1, "nobody_has_this", "No OAuth2 client has this name"),
        (1, "idm_all_accounts", "No OAuth2 client has this name"),
        (3, "0", "Enter 1 or more."),
        (5, "funday 08:00-18:00", "funday"),
    ] {
        let mut form = new;
        form[at].1 = value;
        let wrong = boss.post(create, &form).await;
        assert_eq!(wrong.status, StatusCode::OK, "{value}");
        assert!(wrong.html.contains("is-invalid"), "{}", wrong.html);
        assert!(wrong.html.contains(words), "{}", wrong.html);
        assert!(wrong.html.contains(value), "{}", wrong.html);
    }
    assert!(!exists(&admin).await);

    // A new policy only reports.
    let created = boss.post(create, &new).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.html);
    let (view, _) = created.redirect.split_once('?').expect("No policy");
    let page = boss.page(&created.redirect).await;
    assert!(page.contains("It only reports for now."));
    assert!(page.contains("Look at what it reports before you enforce it"));
    assert!(page.contains("which is outside these times"));
    assert_consent_requested(rsclient, None).await;
    let again = boss.post(create, &new).await;
    assert_eq!(again.status, StatusCode::OK);
    assert!(again.html.contains("Another entry already uses"));

    // It is in the list, and on the page of the client, but not for everyone.
    assert!(boss.page(LIST).await.contains(view));
    let client = admin
        .idm_oauth2_rs_get(TEST_INTEGRATION_RS_ID)
        .await
        .expect("Failed to get the client")
        .expect("No such client")
        .attrs["uuid"][0]
        .clone();
    let client = boss.page(&format!("/ui/admin/oauth2/{client}/view")).await;
    assert!(client.contains(view) && client.contains(&add));
    assert!(!plain.page(LIST).await.contains(view));
    let hidden = plain.open(view).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert!(!hidden.html.contains(POLICY));

    // Enforce it: the person can't sign in to the app any more.
    let action = |name: &str| {
        view.replace("/ui/admin", "")
            .replace("/view", &format!("/{name}"))
    };
    let seen = seen_in(&page);
    let enforce = action("enforce");
    for refused in [
        boss.forge(&enforce, &[("seen", &seen)]).await.status,
        boss.post(&enforce, &[]).await.status,
        plain.post(&enforce, &[("seen", &seen)]).await.status,
    ] {
        assert!(refused.is_client_error(), "{refused}");
    }
    assert_consent_requested(rsclient, None).await;
    let enforced = boss.post(&enforce, &[("seen", &seen)]).await;
    assert_eq!(enforced.status, StatusCode::OK, "{}", enforced.html);
    assert_refused(rsclient).await;

    // The page from before is out of date.
    for name in ["enforce", "report", "delete"] {
        let late = boss.post(&action(name), &[("seen", &seen)]).await;
        assert_eq!(late.status, StatusCode::CONFLICT, "{name}");
        assert!(late.html.contains("Someone changed this policy"));
    }

    // A change says first what it does. It is not saved by that.
    let edit = action("edit");
    let form = boss.page(&view.replace("/view", "/edit")).await;
    let seen = seen_in(&form);
    let open = |step: &'static str| {
        [
            ("step", step),
            ("seen", seen.as_str()),
            ("name", POLICY),
            ("clients", TEST_INTEGRATION_RS_ID),
            ("minimum", "any"),
        ]
    };
    let check = boss.post(&edit, &open("check")).await;
    assert_eq!(check.status, StatusCode::OK, "{}", check.html);
    for words in [
        "stricter in one way, and less strict in another",
        "API tokens never meet this",
        "value=\"save\"",
    ] {
        assert!(check.html.contains(words), "{words} {}", check.html);
    }
    assert_refused(rsclient).await;
    let back = boss.post(&edit, &open("back")).await;
    assert!(back.html.contains("value=\"any\" selected"));

    // Somebody else changes it, and that is not lost.
    admin
        .idm_sign_in_policy_set_attr(
            POLICY,
            ATTR_SIGN_IN_POLICY_TIME_WINDOW,
            &["mon 00:00-00:01", closed.as_str()],
        )
        .await
        .expect("Failed to change the policy");
    for step in ["check", "save"] {
        let late = boss.post(&edit, &open(step)).await;
        assert_eq!(late.status, StatusCode::CONFLICT, "{step}");
    }

    // As if the time since the confirmation had run out while the page was open.
    let seen = seen_in(&boss.page(view).await);
    let expired = login(&admin, "wsp_boss", NOT_ADMIN_TEST_PASSWORD).await;
    for name in ["report", "delete"] {
        let refused = expired.post(&action(name), &[("seen", &seen)]).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{name}");
        assert!(refused.html.contains("First confirm that it"));
    }

    // Now save it: the person can sign in again, because the times are gone.
    let save = [
        ("step", "save"),
        ("seen", seen.as_str()),
        ("name", POLICY),
        ("clients", TEST_INTEGRATION_RS_ID),
        ("minimum", "any"),
    ];
    let saved = boss.post(&edit, &save).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.html);
    let page = boss.page(&saved.redirect).await;
    assert!(page.contains("Any, but not an API token") && page.contains("Any time"));
    assert!(page.contains("The policy refuses sign-ins that don&#39;t meet it."));
    assert_consent_requested(rsclient, None).await;

    // Only report, and delete.
    let reported = boss
        .post(&action("report"), &[("seen", &seen_in(&page))])
        .await;
    assert_eq!(reported.status, StatusCode::OK, "{}", reported.html);
    let page = boss.page(&reported.redirect).await;
    assert!(page.contains("Saved. The policy only reports."));
    let removed = boss
        .post(&action("delete"), &[("seen", &seen_in(&page))])
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{}", removed.html);
    let list = boss.page(&removed.redirect).await;
    assert!(list.contains("The sign-in policy was deleted.") && !list.contains(view));
    assert!(!exists(&admin).await);
    assert_eq!(boss.open(view).await.status, StatusCode::NOT_FOUND);
    assert_consent_requested(rsclient, None).await;
}
