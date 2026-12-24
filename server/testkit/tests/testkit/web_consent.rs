//! Kubidm: the page that asks whether an application may know who the user is, used like a browser
//! without scripts does.

use super::web_signin::{Browser, Page};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use kubidm_client::{KubidmClient, StatusCode};
use kubidmd_core::config::ServerRole;
use kubidmd_lib::idm::oauth2::PkceS256Secret;
use kubidmd_testkit::{IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER};
use reqwest::header::CONTENT_SECURITY_POLICY;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use url::Url;

const USER: &str = "ines.varga";
const OTHER_USER: &str = "jonas.okafor";
const NAME: &str = "Ines <b>Varga</b>";
const NAME_ESCAPED: &str = "Ines &#60;b&#62;Varga&#60;/b&#62;";
const MAIL: &str = "ines.varga@example.com";
const PASSWORD: &str = "eicieY7ahchaoCh0ahhohs7zeeg8eeTh";
const SSH_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAeGW1P6Pc2rPq0XqbRaDKBcXZUPRklo0L1EyR30CwoP ines@thinkpad";
const GROUP: &str = "wiki_editors";
const WIKI: &str = "https://wiki.example.com/cb";
const CANCEL: &str = "/ui/oauth2/cancel";
const ALLOW: &str = "/ui/oauth2/consent";
const ERROR_PAGE: &str = "Something went wrong on our side</h1>";

async fn setup(rsclient: &KubidmClient) {
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to log in");
    rsclient
        .group_account_policy_credential_type_minimum_set("idm_all_persons", "any")
        .await
        .expect("Failed to allow passwords");
    rsclient
        .idm_group_create(GROUP, None)
        .await
        .expect("Failed to create the group");
    for (user, name) in [(USER, NAME), (OTHER_USER, "Jonas Okafor")] {
        rsclient
            .idm_person_account_create(user, name)
            .await
            .expect("Failed to create the person");
        rsclient
            .idm_group_add_members(GROUP, &[user])
            .await
            .expect("Failed to add the person to the group");
        let intent = rsclient
            .idm_person_account_credential_update_intent(user, None)
            .await
            .expect("Failed to create an intent token");
        let client = rsclient.new_session().expect("Failed to create a client");
        let (session, _) = client
            .idm_account_credential_update_exchange(intent.token)
            .await
            .expect("Failed to exchange the token");
        client
            .idm_account_credential_update_set_password(&session, PASSWORD)
            .await
            .expect("Failed to set the password");
        client
            .idm_account_credential_update_commit(&session)
            .await
            .expect("Failed to save");
    }
}

/// A client that members of the group can use, with these scopes.
async fn create_client(rsclient: &KubidmClient, id: &str, public: bool, scopes: Vec<&str>) {
    let origin = "https://wiki.example.com/";
    if public {
        rsclient
            .idm_oauth2_rs_public_create(id, "Team <i>Wiki</i>", origin)
            .await
    } else {
        rsclient
            .idm_oauth2_rs_basic_create(id, "Team <i>Wiki</i>", origin)
            .await
    }
    .expect("Failed to create the application");
    rsclient
        .idm_oauth2_rs_update_scope_map(id, GROUP, scopes)
        .await
        .expect("Failed to set the scopes");
    add_redirect(rsclient, id, WIKI).await;
}

async fn add_redirect(rsclient: &KubidmClient, id: &str, uri: &str) {
    rsclient
        .idm_oauth2_client_add_origin(id, &Url::parse(uri).expect("Invalid url"))
        .await
        .expect("Failed to add the redirect uri");
}

async fn sign_in(rsclient: &KubidmClient, user: &str) -> Browser {
    let browser = Browser::new(rsclient);
    browser.post("/ui/login/begin", &[("username", user)]).await;
    let page = browser
        .post("/ui/login/pw", &[("password", PASSWORD)])
        .await;
    assert_eq!(page.location(), Some("/ui/apps"), "{}", page.html);
    browser
}

struct Request<'a> {
    client: &'a str,
    redirect_uri: &'a str,
    scope: &'a str,
    more: &'a [(&'a str, &'a str)],
}

impl Default for Request<'_> {
    fn default() -> Self {
        Request {
            client: "wiki",
            redirect_uri: WIKI,
            scope: "openid",
            more: &[("state", "st&te 1")],
        }
    }
}

impl Request<'_> {
    async fn open(&self, browser: &Browser, pkce: &PkceS256Secret) -> Page {
        let mut url = browser.origin.join("/ui/oauth2").expect("Invalid url");
        url.query_pairs_mut()
            .extend_pairs([
                ("response_type", "code"),
                ("client_id", self.client),
                ("redirect_uri", self.redirect_uri),
                ("scope", self.scope),
                ("code_challenge_method", "S256"),
                (
                    "code_challenge",
                    &URL_SAFE_NO_PAD.encode(pkce.to_challenge()),
                ),
            ])
            .extend_pairs(self.more);
        browser.get(url.as_str()).await
    }
}

fn consent_token(page: &Page) -> &str {
    let (_, token) = page
        .html
        .split_once(r#"name="consent_token" value=""#)
        .unwrap_or_else(|| panic!("Not a consent page: {}", page.html));
    token.split_once('"').expect("Broken page").0
}

fn payload(token: &str) -> Map<String, Value> {
    let payload = token.split('.').nth(1).expect("Not a token");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("Not base64"))
        .expect("Not an object")
}

/// Allow, as an application sees it: the ID token if there is one, and the userinfo.
async fn allow(
    browser: &Browser,
    client: &str,
    page: &Page,
    pkce: PkceS256Secret,
) -> (Option<Map<String, Value>>, Map<String, Value>) {
    let page = browser
        .post(ALLOW, &[("consent_token", consent_token(page))])
        .await;
    let location = Url::parse(page.location().expect("No redirect")).expect("Invalid url");
    let (_, code) = location
        .query_pairs()
        .find(|(key, _)| key == "code")
        .expect("No code");
    let url = |path: &str| browser.origin.join(path).expect("Invalid url");
    let response = reqwest::Client::new()
        .post(url("/oauth2/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client),
            ("code", &code),
            ("redirect_uri", WIKI),
            ("code_verifier", &pkce.to_verifier()),
        ])
        .send()
        .await
        .expect("Failed to send the code");
    assert_eq!(response.status(), StatusCode::OK);
    let tokens: Map<String, Value> = response.json().await.expect("Not an object");
    let access_token = tokens["access_token"].as_str().expect("No access token");
    // The page says that the application can refresh what it knows.
    assert!(tokens["refresh_token"].is_string());

    let response = reqwest::Client::new()
        .get(url(&format!("/oauth2/openid/{client}/userinfo")))
        .bearer_auth(access_token)
        .send()
        .await
        .expect("Failed to ask for the userinfo");
    assert_eq!(response.status(), StatusCode::OK);
    let userinfo = response.json().await.expect("Not an object");
    let id_token = tokens.get("id_token").and_then(Value::as_str);
    (id_token.map(payload), userinfo)
}

/// Only an application that gets an ID token learns how the person signed in.
const SIGN_IN_METHOD: &str = "and when and how you signed in";

/// Every claim is on the page. A claim that this test does not know fails it.
fn assert_page_covers(page: &Page, claims: &Map<String, Value>) {
    let strings = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .expect("Not a list")
            .iter()
            .map(|value| value.as_str().expect("Not a text").to_string())
            .collect()
    };
    for (name, value) in claims {
        let text = value.as_str().unwrap_or_default();
        match name.as_str() {
            // About the token, not about the person.
            "iss" | "aud" | "iat" | "nbf" | "exp" | "nonce" | "azp" | "jti" => {}
            "sub" => assert!(page.has("Your account ID") && page.has(text)),
            "auth_time" => assert!(page.has("and when you signed in") || page.has(SIGN_IN_METHOD)),
            "acr" | "amr" => assert!(page.has(SIGN_IN_METHOD)),
            "updated_at" => assert!(page.has("and when your account last changed")),
            "name" => {
                assert_eq!(text, NAME);
                assert!(page.has(NAME_ESCAPED));
            }
            "preferred_username" => {
                assert!(page.has(&format!("{NAME_ESCAPED}, {text}</small>")));
            }
            "email" => assert!(page.has(&format!("<b>Your email address</b><small>{text}<"))),
            "email_verified" => assert!(page.has("Your email address")),
            "groups" => {
                let with_ids = page.has("The groups you belong to, with their IDs</b>");
                assert!(with_ids || page.has("The groups you belong to</b>"));
                for group in strings(value) {
                    if uuid::Uuid::parse_str(&group).is_ok() {
                        assert!(with_ids);
                    } else {
                        let group = group.split('@').next().unwrap_or_default();
                        assert!(page.has(group), "{group}: {}", page.html);
                    }
                }
            }
            "ssh_publickeys" => {
                assert_eq!(strings(value), [SSH_KEY]);
                assert!(page.has("Your public SSH keys</b>") && page.has("<small>laptop</small>"));
            }
            "role" => {
                assert!(page.has("Other data: role</b>"));
                for role in strings(value) {
                    assert!(page.has(&role), "{role}");
                }
            }
            "scopes" => {
                for scope in strings(value) {
                    let explained = [
                        "openid",
                        "profile",
                        "email",
                        "groups",
                        "groups_name",
                        "ssh_publickeys",
                    ]
                    .contains(&scope.as_str());
                    let named = page.has("Other permissions</b>") && page.has(&scope);
                    assert!(explained || named, "{scope}");
                }
            }
            name => panic!("The consent page may not show the claim {name}: {value}"),
        }
    }
}

/// What the page lists is what the application then receives.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_consent_lists_what_is_released(rsclient: &KubidmClient) {
    setup(rsclient).await;
    rsclient
        .idm_person_account_update(USER, None, None, None, Some(&[MAIL.to_string()]))
        .await
        .expect("Failed to set the address");
    rsclient
        .idm_person_account_post_ssh_pubkey(USER, "laptop", SSH_KEY)
        .await
        .expect("Failed to add the key");

    let all = "openid profile email groups ssh_publickeys read_pages";
    create_client(rsclient, "wiki", true, all.split(' ').collect()).await;
    // The application does not ask for this one and receives it anyway.
    rsclient
        .idm_oauth2_rs_update_sup_scope_map("wiki", GROUP, vec!["comment_pages"])
        .await
        .expect("Failed to set the scopes");
    rsclient
        .idm_oauth2_rs_update_claim_map(
            "wiki",
            "role",
            GROUP,
            &["editor".to_string(), "reviewer".to_string()],
        )
        .await
        .expect("Failed to set the claim");

    let browser = sign_in(rsclient, USER).await;
    let pkce = PkceS256Secret::default();
    let page = Request {
        scope: all,
        ..Default::default()
    }
    .open(&browser, &pkce)
    .await;
    assert!(page.has("Team &#60;i&#62;Wiki&#60;/i&#62;</span> wants to know who you are</h1>"));
    assert!(page.has("You are asked once, the first time you open it."));
    assert!(page.has("You are signed in as ines.varga and will go to"));
    assert!(page.has("wiki.example.com."));
    assert!(page.has("comment_pages, read_pages</small>"));
    assert!(page.has(SIGN_IN_METHOD));
    assert!(!page.has("<i>") && !page.has("<b>Varga"));
    let (id_token, userinfo) = allow(&browser, "wiki", &page, pkce).await;
    let id_token = id_token.expect("No ID token");
    for claim in [
        "sub",
        "name",
        "preferred_username",
        "email",
        "updated_at",
        "groups",
        "ssh_publickeys",
        "role",
        "scopes",
    ] {
        assert!(id_token.contains_key(claim), "{claim}");
    }
    assert_page_covers(&page, &id_token);
    assert_page_covers(&page, &userinfo);

    // Consent is remembered for the same scopes, and asked for again when they change. Without
    // openid there is no ID token, but the userinfo still has the name.
    let page = Request {
        scope: all,
        ..Default::default()
    }
    .open(&browser, &PkceS256Secret::default())
    .await;
    assert!(page.location().is_some_and(|uri| uri.contains("code=")));
    let pkce = PkceS256Secret::default();
    let page = Request {
        scope: "read_pages",
        ..Default::default()
    }
    .open(&browser, &pkce)
    .await;
    assert!(page.has("You allowed it before."));
    assert!(!page.has(MAIL) && !page.has("The groups you belong to"));
    assert!(!page.has(SIGN_IN_METHOD));
    let (id_token, userinfo) = allow(&browser, "wiki", &page, pkce).await;
    assert!(id_token.is_none());
    assert!(userinfo.contains_key("name"));
    assert_page_covers(&page, &userinfo);
}

/// Cancel goes back to the application with an error. The consent is not stored, so the next visit
/// asks again.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_consent_cancel(rsclient: &KubidmClient) {
    setup(rsclient).await;
    create_client(rsclient, "wiki", false, vec!["openid"]).await;
    create_client(rsclient, "app", true, vec!["openid"]).await;
    add_redirect(rsclient, "app", "com.example.app:/cb").await;
    rsclient
        .idm_oauth2_rs_enable_public_localhost_redirect("app")
        .await
        .expect("Failed to allow localhost");
    let browser = sign_in(rsclient, USER).await;

    const STATE: &[(&str, &str)] = &[("state", "st&te 1")];
    for (client, redirect_uri, more, place, expected) in [
        (
            "wiki",
            WIKI,
            STATE,
            "wiki.example.com.",
            "https://wiki.example.com/cb?error=access_denied&state=st%26te+1",
        ),
        (
            "wiki",
            WIKI,
            &[],
            "wiki.example.com.",
            "https://wiki.example.com/cb?error=access_denied",
        ),
        (
            "app",
            WIKI,
            &[("state", "s1"), ("response_mode", "fragment")],
            "wiki.example.com.",
            "https://wiki.example.com/cb#error=access_denied&state=s1",
        ),
        (
            "app",
            "com.example.app:/cb",
            STATE,
            "the app on this device that opens com.example.app: links.",
            "com.example.app:/cb?error=access_denied&state=st%26te+1",
        ),
        (
            "app",
            "http://localhost:8080/cb",
            STATE,
            "a program on this device, at localhost:8080.",
            "http://localhost:8080/cb?error=access_denied&state=st%26te+1",
        ),
    ] {
        // The second visit asks again.
        for _ in 0..2 {
            let page = Request {
                client,
                redirect_uri,
                more,
                ..Default::default()
            }
            .open(&browser, &PkceS256Secret::default())
            .await;
            assert!(page.has(place), "{}", page.html);
            assert_eq!(
                page.has("You are asked each time"),
                redirect_uri.contains("localhost")
            );
            // Browsers apply form-action to the redirect that follows, so it can't be there. The
            // rest of the policy is the usual one.
            let csp = page.headers[CONTENT_SECURITY_POLICY]
                .to_str()
                .expect("Not a text");
            assert!(!csp.contains("form-action"));
            assert!(csp.contains("frame-ancestors 'none'"));

            // Whatever else the request says about where to go is ignored.
            let token = consent_token(&page);
            let page = browser
                .post(
                    &format!("{CANCEL}?redirect_uri=https%3A%2F%2Fevil.example&redirect=https%3A%2F%2Fevil.example&state=evil"),
                    &[
                        ("consent_token", token),
                        ("redirect", "https://evil.example"),
                        ("redirect_uri", "https://evil.example"),
                        ("client_id", "evil"),
                        ("state", "evil"),
                        ("response_mode", "fragment"),
                    ],
                )
                .await;
            assert_eq!(page.location(), Some(expected));
            assert!(!page.html.contains("evil"));
        }
    }
}

/// Only the session that was asked can cancel, and only with what this server made.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_consent_refuses_forged_answers(rsclient: &KubidmClient) {
    setup(rsclient).await;
    create_client(rsclient, "wiki", true, vec!["openid"]).await;
    let browser = sign_in(rsclient, USER).await;
    let page = Request::default()
        .open(&browser, &PkceS256Secret::default())
        .await;
    let token = consent_token(&page);
    let mut changed = token.to_string();
    let middle = changed.len() / 2;
    let letter = if changed.as_bytes()[middle] == b'A' {
        "B"
    } else {
        "A"
    };
    changed.replace_range(middle..=middle, letter);

    let other_user = sign_in(rsclient, OTHER_USER).await;
    let other_session = sign_in(rsclient, USER).await;
    // As a browser sends it from another site: without the cookies.
    let no_session = Browser::new(rsclient);
    for path in [CANCEL, ALLOW] {
        for (browser, token) in [
            (&browser, "not a token"),
            (&browser, ""),
            (&browser, changed.as_str()),
            (&other_user, token),
            (&other_session, token),
            (&no_session, token),
        ] {
            let page = browser.post(path, &[("consent_token", token)]).await;
            assert_eq!(page.location(), None, "{path}");
            assert!(page.has(ERROR_PAGE), "{path}: {}", page.html);
            assert!(!page.has("wiki.example.com"));
        }

        // A link can't answer.
        let mut url = browser.origin.join(path).expect("Invalid url");
        url.query_pairs_mut().append_pair("consent_token", token);
        let response = browser
            .client
            .get(url)
            .send()
            .await
            .expect("Failed to send the request");
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    // The real answer still works.
    let page = browser.post(CANCEL, &[("consent_token", token)]).await;
    assert!(page.location().is_some_and(|uri| uri.starts_with(WIKI)));
}

/// The names of the applications' own claims can't take the place of what the page explains.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_consent_shows_claims_with_known_names(rsclient: &KubidmClient) {
    setup(rsclient).await;
    create_client(rsclient, "wiki", true, vec!["openid"]).await;
    let values = BTreeSet::from(["first", "second"]);
    for claim in ["groups", "email"] {
        rsclient
            .idm_oauth2_rs_update_claim_map(
                "wiki",
                claim,
                GROUP,
                &values.iter().map(ToString::to_string).collect::<Vec<_>>(),
            )
            .await
            .expect("Failed to set the claim");
    }
    let page = Request::default()
        .open(&sign_in(rsclient, USER).await, &PkceS256Secret::default())
        .await;
    assert_eq!(page.html.matches("<small>first, second</small>").count(), 2);
    assert!(page.has("Other data: groups</b>") && page.has("Other data: email</b>"));
    assert!(!page.has("Your email address") && !page.has("The groups you belong to"));
}
