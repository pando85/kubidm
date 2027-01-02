//! Kubidm: the pages for outside identity providers, and the link of a person to one: who sees and
//! changes them, and what a refusal says. Signing in through one is in `oauth2_federation_test`.

use super::web_directory::{login, login_idm_admin, person_uuid, visitor};
use kubidm_client::{KubidmClient, StatusCode};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD};

const LIST: &str = "/ui/admin/providers";
const NEW: &str = "/ui/admin/provider/new";
const CREATE: &str = "/provider/create";
const PROVIDER: &str = "web_partner";
const SECRET: &str = "web-secret-that-nobody-sees";
/// Not only the name: the dialog to unlink is `unlinkModal`.
const LINK_DIALOG: &str = "id=\"linkModal\"";

/// The value of a hidden field.
fn hidden<'a>(page: &'a str, name: &str) -> &'a str {
    let (_, rest) = page
        .split_once(&format!("name=\"{name}\" value=\""))
        .expect("The page has no such field");
    let (value, _) = rest.split_once('"').expect("No end");
    assert!(!value.is_empty());
    value
}

/// What the form of a provider sends, with one field changed.
fn form<'a>(field: &str, value: &'a str) -> Vec<(&'static str, &'a str)> {
    [
        ("seen", ""),
        ("name", PROVIDER),
        ("display_name", "Partner"),
        ("description", ""),
        ("client_id", "kubidm"),
        ("client_secret", SECRET),
        ("issuer", "https://idp.example.com"),
        (
            "authorisation_endpoint",
            "https://idp.example.com/authorise",
        ),
        ("token_endpoint", "https://idp.example.com/token"),
        ("jwks_uri", "https://idp.example.com/keys"),
        ("introspection_endpoint", ""),
        ("scopes", "openid\r\nemail"),
    ]
    .into_iter()
    .map(|(name, set)| (name, if name == field { value } else { set }))
    .collect()
}

async fn as_admin(rsclient: &KubidmClient) -> KubidmClient {
    let admin = rsclient.new_session().expect("Failed to create a session");
    admin
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login as admin");
    admin
}

async fn exists(admin: &KubidmClient) -> bool {
    admin
        .idm_oauth2_federation_get(PROVIDER)
        .await
        .expect("Failed to get the provider")
        .is_some()
}

/// The address of an action, from the address of the page.
fn action(view: &str, name: &str) -> String {
    view.replace("/ui/admin", "")
        .replace("/view", &format!("/{name}"))
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_identity_provider_changes(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    let admin = as_admin(rsclient).await;
    let plain = visitor(rsclient, "wip_plain", &[]).await;
    let boss = visitor(rsclient, "wip_boss", &[]).await;
    admin
        .idm_group_add_members("idm_oauth2_client_admins", &["wip_boss"])
        .await
        .expect("Failed to add to the group");

    // A session that is not unlocked has no form, and the server doesn't rely on that.
    let page = boss.page(NEW).await;
    assert!(page.contains("href=\"/ui/unlock\"") && !page.contains("hx-post"));
    let new = form("", "");
    let locked = boss.post(CREATE, &new).await;
    assert_eq!(locked.status, StatusCode::FORBIDDEN);
    assert!(locked.html.contains("First confirm that it"));
    boss.unlock().await;
    assert_eq!(boss.forge(CREATE, &new).await.status, StatusCode::FORBIDDEN);

    // Nobody else can, also when they are unlocked.
    plain.unlock().await;
    let page = plain.page(NEW).await;
    assert!(page.contains("has no right to do this") && !page.contains("hx-post"));
    let refused = plain.post(CREATE, &new).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.html);
    assert!(!exists(&admin).await);

    // What is wrong is next to its field, and what was entered stays. The secret never comes back.
    let page = boss.page(NEW).await;
    assert!(page.contains("/ui/login/oauth2_landing"));
    for (field, value, words) in [
        ("name", "", "Enter a name."),
        ("name", "idm_admins", "Another entry already uses"),
        ("client_secret", "", "Enter a client secret."),
        (
            "token_endpoint",
            "http://idp.example.com/token",
            "has to start with https://",
        ),
        ("jwks_uri", "", "Enter this address or the introspection"),
        ("scopes", "not a scope", "A scope has letters"),
    ] {
        let wrong = boss.post(CREATE, &form(field, value)).await;
        assert_eq!(wrong.status, StatusCode::OK, "{field} {}", wrong.html);
        assert!(wrong.redirect.is_empty(), "{field}");
        for expected in ["is-invalid", words, value] {
            assert!(wrong.html.contains(expected), "{expected} {}", wrong.html);
        }
        assert!(!wrong.html.contains(SECRET), "{field}");
    }
    assert!(!exists(&admin).await);

    let created = boss.post(CREATE, &new).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.html);
    let (view, _) = created.redirect.split_once('?').expect("No provider");
    let page = boss.page(&created.redirect).await;
    for words in [
        "The identity provider was added.",
        "Nobody signs in through",
        "Sign in with Partner",
        "https://idp.example.com/authorise",
    ] {
        assert!(page.contains(words), "{words}");
    }
    let edit_page = view.replace("/view", "/edit");
    for html in [&page, &boss.page(&edit_page).await] {
        assert!(!html.contains(SECRET));
    }

    // It is in the list, but not for everyone.
    let list = boss.page(LIST).await;
    assert!(list.contains(view) && list.contains("Sign in with Partner"));
    let list = plain.page(LIST).await;
    assert!(list.contains("no identity providers") && !list.contains(PROVIDER));
    for path in [view, &edit_page] {
        let hidden = plain.open(path).await;
        assert_eq!(hidden.status, StatusCode::NOT_FOUND, "{path}");
        assert!(!hidden.html.contains(PROVIDER), "{path}");
    }

    // Change it. Without what the page said, or with what an older page said, nothing happens.
    let edit = action(view, "edit");
    let seen = hidden(&page, "seen").to_string();
    let send = async |seen: &str| {
        let mut change = form("display_name", "");
        change[0].1 = seen;
        boss.post(&edit, &change).await
    };
    assert_eq!(send("").await.status, StatusCode::CONFLICT);
    admin
        .idm_oauth2_federation_set_attr(PROVIDER, "description", &["Somebody else wrote this"])
        .await
        .expect("Failed to change the provider");
    let late = send(&seen).await;
    assert_eq!(late.status, StatusCode::CONFLICT);
    assert!(late.html.contains("Someone changed this identity provider"));
    let form_page = boss.page(&edit_page).await;
    assert!(form_page.contains("Somebody else wrote this"));
    let saved = send(hidden(&form_page, "seen")).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.html);
    let page = boss.page(&saved.redirect).await;
    assert!(page.contains("Saved.") && page.contains("No button"));
    assert!(!page.contains("Somebody else wrote this"));

    // Replace the secret. The page from before is then out of date, although it looks the same.
    let secret = action(view, "secret");
    let seen = hidden(&page, "seen").to_string();
    let new_secret = [("seen", seen.as_str()), ("client_secret", "another-secret")];
    let empty = boss.post(&secret, &[("seen", &seen)]).await;
    assert_eq!(empty.status, StatusCode::BAD_REQUEST);
    assert!(empty.html.contains("Enter the new client secret."));
    for refused in [
        boss.forge(&secret, &new_secret).await.status,
        plain.post(&secret, &new_secret).await.status,
    ] {
        assert!(refused.is_client_error(), "{refused}");
    }
    let replaced = boss.post(&secret, &new_secret).await;
    assert_eq!(replaced.status, StatusCode::OK, "{}", replaced.html);
    assert!(!boss
        .page(&replaced.redirect)
        .await
        .contains("another-secret"));
    for late in [
        boss.post(&secret, &new_secret).await,
        boss.post(&action(view, "delete"), &[("seen", &seen)]).await,
    ] {
        assert_eq!(late.status, StatusCode::CONFLICT, "{}", late.html);
    }

    // As if the time since the confirmation had run out while the page was open.
    let seen = hidden(&boss.page(view).await, "seen").to_string();
    let expired = login(rsclient, "wip_boss", NOT_ADMIN_TEST_PASSWORD).await;
    for (name, value) in [("secret", "a-late-secret"), ("delete", "")] {
        let refused = expired
            .post(
                &action(view, name),
                &[("seen", &seen), ("client_secret", value)],
            )
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{name}");
        assert!(refused.html.contains("First confirm that it"), "{name}");
    }

    let delete = action(view, "delete");
    assert!(plain
        .post(&delete, &[("seen", &seen)])
        .await
        .status
        .is_client_error());
    assert!(exists(&admin).await);
    let deleted = boss.post(&delete, &[("seen", &seen)]).await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.html);
    let list = boss.page(&deleted.redirect).await;
    assert!(list.contains("The identity provider was deleted.") && !list.contains(view));
    assert!(!exists(&admin).await);
    assert_eq!(boss.open(view).await.status, StatusCode::NOT_FOUND);
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_identity_provider_link(rsclient: &KubidmClient) {
    login_idm_admin(rsclient).await;
    let admin = as_admin(rsclient).await;
    let boss = visitor(rsclient, "wip_boss", &[]).await;
    admin
        .idm_group_add_members("idm_oauth2_client_admins", &["wip_boss"])
        .await
        .expect("Failed to add to the group");
    boss.unlock().await;
    let created = boss.post(CREATE, &form("", "")).await;
    let (view, _) = created.redirect.split_once('?').expect("No provider");
    let provider = view
        .trim_start_matches("/ui/admin/provider/")
        .trim_end_matches("/view");

    // They link people, and can't see a provider.
    let roles = ["idm_people_admins", "idm_oauth2_account_admins"];
    let linker = visitor(rsclient, "wip_linker", &roles).await;
    // They change people, and can't link them.
    let people_admin = visitor(rsclient, "wip_people_admin", &["idm_people_admins"]).await;
    people_admin.unlock().await;
    let mut pages = Vec::new();
    for name in ["wip_ana", "wip_ben"] {
        rsclient
            .idm_person_account_create(name, name)
            .await
            .expect("Failed to create the person");
        let uuid = person_uuid(rsclient, name).await;
        pages.push((
            format!("/ui/admin/person/{uuid}/view"),
            format!("/person/{uuid}/link"),
            format!("/person/{uuid}/unlink"),
        ));
    }
    let [(ana, link_ana, unlink_ana), (ben, link_ben, _)] = pages.as_slice() else {
        panic!("There are two people");
    };
    let to = [
        ("provider", provider),
        ("login_name", "ana@example.com"),
        ("subject", "sub-of-ana"),
    ];

    // First confirm that it is them.
    let page = linker.page(ana).await;
    assert!(page.contains("Signs in through") && !page.contains(LINK_DIALOG));
    let locked = linker.post(link_ana, &to).await;
    assert_eq!(locked.status, StatusCode::FORBIDDEN);
    assert!(locked.html.contains("First confirm that it"));
    linker.unlock().await;
    assert_eq!(
        linker.forge(link_ana, &to).await.status,
        StatusCode::FORBIDDEN
    );
    let page = linker.page(ana).await;
    assert!(page.contains(&format!("<option value=\"{provider}\">{PROVIDER}</option>")));
    assert!(!people_admin.page(ana).await.contains(LINK_DIALOG));
    let refused = people_admin.post(link_ana, &to).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.html);

    let person = person_uuid(rsclient, "wip_ana").await;
    for (at, value, status, words) in [
        (0, "", StatusCode::BAD_REQUEST, "Choose an identity"),
        (
            0,
            person.as_str(),
            StatusCode::NOT_FOUND,
            "not there any more",
        ),
        (1, " ", StatusCode::BAD_REQUEST, "Enter the username"),
        (2, " ", StatusCode::BAD_REQUEST, "Enter the ID"),
    ] {
        let mut wrong = to;
        wrong[at].1 = value;
        let refused = linker.post(link_ana, &wrong).await;
        assert_eq!(refused.status, status, "{words} {}", refused.html);
        assert!(refused.html.contains(words), "{words} {}", refused.html);
    }

    let linked = linker.post(link_ana, &to).await;
    assert_eq!(linked.status, StatusCode::OK, "{}", linked.html);
    let page = linker.page(&linked.redirect).await;
    for words in ["Saved.", PROVIDER, "ana@example.com", "sub-of-ana"] {
        assert!(page.contains(words), "{words}");
    }
    // They can't open the provider, so there is no link to it.
    assert!(!page.contains(view) && !page.contains(LINK_DIALOG));
    assert_eq!(linker.open(view).await.status, StatusCode::NOT_FOUND);

    // A link is never replaced, and an account of the provider is only one person here.
    let mut other = to;
    other[2].1 = "another-sub";
    let again = linker.post(link_ana, &other).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.html);
    let taken = linker.post(link_ben, &to).await;
    assert_eq!(taken.status, StatusCode::CONFLICT, "{}", taken.html);
    assert!(taken.html.contains("Somebody else is already linked"));
    assert!(linker.page(ana).await.contains("sub-of-ana"));
    assert!(linker.page(ben).await.contains("No identity provider."));

    // The account of an administrator has high privilege, so it can't depend on another server.
    let high = person_uuid(rsclient, "wip_people_admin").await;
    let refused = linker.post(&format!("/person/{high}/link"), &other).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.html);
    let page = linker.page(&format!("/ui/admin/person/{high}/view")).await;
    assert!(!page.contains(LINK_DIALOG));

    // The provider says how many people are linked, and can't be deleted before they are not.
    let page = boss.page(view).await;
    assert!(page.contains("1 person signs in through it."));
    assert!(page.contains("can't be deleted yet") && !page.contains("wip_ana"));
    let delete = action(view, "delete");
    let seen = hidden(&page, "seen").to_string();
    let kept = boss.post(&delete, &[("seen", &seen)]).await;
    assert_eq!(kept.status, StatusCode::CONFLICT, "{}", kept.html);
    assert!(kept.html.contains("It was not deleted."));
    assert!(exists(&admin).await);

    // Unlink the one that the page showed.
    let page = linker.page(ana).await;
    let link = hidden(&page, "link").to_string();
    let refused = people_admin.post(unlink_ana, &[("link", &link)]).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.html);
    let other = linker.post(unlink_ana, &[("link", provider)]).await;
    assert_eq!(other.status, StatusCode::CONFLICT, "{}", other.html);
    let unlinked = linker.post(unlink_ana, &[("link", &link)]).await;
    assert_eq!(unlinked.status, StatusCode::OK, "{}", unlinked.html);
    assert!(linker.page(ana).await.contains("No identity provider."));
    let late = linker.post(unlink_ana, &[("link", &link)]).await;
    assert_eq!(late.status, StatusCode::CONFLICT, "{}", late.html);

    let deleted = boss.post(&delete, &[("seen", &seen)]).await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.html);
    assert!(!exists(&admin).await);
}
