//! Kubidm: the sign-in steps of the web interface, driven with plain forms like a browser without
//! scripts.

use super::backup_common::{config_with_db, run};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use kubidm_client::{KubidmClient, StatusCode};
use kubidm_proto::{
    internal::{CURegState, COOKIE_AUTH_SESSION_ID, COOKIE_BEARER_TOKEN, COOKIE_USERNAME},
    webauthn::{PublicKeyCredential, RequestChallengeResponse},
};
use kubidmd_core::config::{Configuration, ServerRole};
use kubidmd_lib::credential::totp::Totp;
use kubidmd_testkit::{
    setup_async_test, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD,
    IDM_ADMIN_TEST_USER,
};
use reqwest::header::{HeaderMap, LOCATION, REFERER, SET_COOKIE};
use serde_json::{json, Value};
use std::{path::Path, time::SystemTime};
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

const USER: &str = "signin_user";
const PASSWORD: &str = "eicieY7ahchaoCh0ahhohs7zeeg8eeTh";
const USE_ANOTHER_METHOD: &str = "Use another method</button>";

pub(super) struct Browser {
    pub(super) client: reqwest::Client,
    pub(super) origin: url::Url,
}

pub(super) struct Page {
    pub(super) headers: HeaderMap,
    pub(super) html: String,
}

impl Browser {
    pub(super) fn new(rsclient: &KubidmClient) -> Self {
        Browser {
            client: reqwest::Client::builder()
                .cookie_store(true)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
                .expect("Failed to create client."),
            origin: rsclient.get_origin().clone(),
        }
    }

    async fn page(&self, request: reqwest::RequestBuilder) -> Page {
        let response = request.send().await.expect("Failed to send the request");
        assert!(
            response.status() == StatusCode::OK || response.status().is_redirection(),
            "{}",
            response.status()
        );
        Page {
            headers: response.headers().clone(),
            html: response.text().await.expect("Failed to read the page"),
        }
    }

    pub(super) async fn get(&self, path: &str) -> Page {
        let url = self.origin.join(path).expect("Invalid url");
        self.page(self.client.get(url)).await
    }

    pub(super) async fn post(&self, path: &str, form: &[(&str, &str)]) -> Page {
        let url = self.origin.join(path).expect("Invalid url");
        self.page(self.client.post(url).form(form)).await
    }

    async fn begin(&self, username: &str) -> Page {
        self.post("/ui/login/begin", &[("username", username)])
            .await
    }

    async fn choose(&self, mech: &str) -> Page {
        self.post("/ui/login/mech_choose", &[("mech", mech)]).await
    }
}

impl Page {
    pub(super) fn has(&self, text: &str) -> bool {
        self.html.contains(text)
    }

    pub(super) fn location(&self) -> Option<&str> {
        self.headers.get(LOCATION).and_then(|hv| hv.to_str().ok())
    }

    fn sets_cookie(&self, name: &str) -> bool {
        self.headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|hv| hv.to_str().ok())
            .any(|cookie| cookie.starts_with(&format!("{name}=")) && !cookie.contains("Max-Age=0"))
    }

    /// What the form of a passkey or security key page asks the browser to sign.
    pub(super) fn challenge(&self) -> RequestChallengeResponse {
        let (_, challenge) = self
            .html
            .split_once("data-challenge=\"")
            .expect("No challenge");
        let (challenge, _) = challenge.split_once('"').expect("Broken page");
        let challenge = challenge
            .replace("&#61;", "=")
            .replace("&#43;", "+")
            .replace("&#47;", "/");
        serde_json::from_slice(&STANDARD.decode(challenge).expect("Not base64"))
            .expect("Invalid challenge")
    }

    /// The text without what differs from one request to the next.
    fn text_for(&self, username: &str) -> String {
        let html = self.html.replace(username, "USERNAME");
        match html.split_once(r#"<span class="k-mono">"#) {
            Some((before, after)) => {
                let (_id, after) = after.split_once("</span>").expect("Broken page");
                format!("{before}{after}")
            }
            None => html,
        }
    }
}

fn code(totp: &Totp) -> String {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("Invalid time");
    let code = totp
        .do_totp_duration_from_epoch(&now)
        .expect("Failed to make a code");
    format!("{code:06}")
}

/// The value of the `cred` field, as `pkhtml.js` writes it.
pub(super) fn as_posted(assertion: &PublicKeyCredential) -> String {
    let encode = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
    let response = &assertion.response;
    json!({
        "id": assertion.id,
        "rawId": encode(&assertion.raw_id),
        "type": assertion.type_,
        "response": {
            "authenticatorData": encode(&response.authenticator_data),
            "clientDataJSON": encode(&response.client_data_json),
            "signature": encode(&response.signature),
            // An empty text when the key gives none, which is usual for security keys.
            "userHandle": encode(response.user_handle.as_deref().unwrap_or_default()),
        },
    })
    .to_string()
}

/// A person with a password, an authenticator app, a backup code and a passkey.
async fn create_user(rsclient: &KubidmClient) -> (Totp, String, SoftPasskey) {
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to log in");
    rsclient
        .idm_person_account_create(USER, USER)
        .await
        .expect("Failed to create the person");
    let intent = rsclient
        .idm_person_account_credential_update_intent(USER, None)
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

    let status = client
        .idm_account_credential_update_init_totp(&session)
        .await
        .expect("Failed to start the authenticator");
    let CURegState::TotpCheck(secret) = status.mfaregstate else {
        panic!("Expected a secret");
    };
    let totp: Totp = secret.try_into().expect("Invalid secret");
    let chal = code(&totp).parse().expect("Not a number");
    client
        .idm_account_credential_update_check_totp(&session, chal, "app")
        .await
        .expect("Failed to add the authenticator");

    let status = client
        .idm_account_credential_update_backup_codes_generate(&session)
        .await
        .expect("Failed to make backup codes");
    let CURegState::BackupCodes(codes) = status.mfaregstate else {
        panic!("Expected backup codes");
    };

    let status = client
        .idm_account_credential_update_passkey_init(&session)
        .await
        .expect("Failed to start the passkey");
    let CURegState::Passkey(challenge) = status.mfaregstate else {
        panic!("Expected a challenge");
    };
    let mut passkey = SoftPasskey::new(true);
    let registration = passkey
        .do_registration(client.get_origin().clone(), challenge)
        .expect("Failed to make the passkey");
    client
        .idm_account_credential_update_passkey_finish(&session, "key".to_string(), registration)
        .await
        .expect("Failed to add the passkey");
    client
        .idm_account_credential_update_commit(&session)
        .await
        .expect("Failed to save");
    (totp, codes.first().expect("No codes").clone(), passkey)
}

/// Each way to sign in, from the list of methods to the apps.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_signin_methods(rsclient: &KubidmClient) {
    let (totp, backup_code, mut passkey) = create_user(rsclient).await;

    // The list, with the strongest method first and only that one recommended.
    let browser = Browser::new(rsclient);
    let page = browser.begin(USER).await;
    assert!(page.has("Choose how to sign in as "));
    assert!(page.sets_cookie(COOKIE_AUTH_SESSION_ID));
    assert_eq!(page.html.matches("Recommended").count(), 1);
    let positions: Vec<Option<usize>> = [
        r#"value="passkey""#,
        "Recommended",
        r#"value="passwordmfa""#,
        r#"value="passwordbackupcode""#,
    ]
    .iter()
    .map(|text| page.html.find(text))
    .collect();
    assert!(positions.iter().all(Option::is_some) && positions.is_sorted());

    // Authenticator code, with a typing mistake first. That does not end the sign-in.
    let page = browser.choose("passwordmfa").await;
    assert!(page.has("Enter the code from your authenticator app</h1>"));
    assert!(page.has(USE_ANOTHER_METHOD));
    let page = browser
        .post("/ui/login/totp", &[("totp", " 48l207 "), ("chosen", "1")])
        .await;
    assert!(page.has("You typed the letter l."));
    assert!(page.has(USE_ANOTHER_METHOD));
    let page = browser
        .post("/ui/login/totp", &[("totp", &code(&totp)), ("chosen", "1")])
        .await;
    assert!(page.has("Now the password for "), "{}", page.html);
    assert!(page.has(USE_ANOTHER_METHOD));
    let page = browser
        .post("/ui/login/pw", &[("password", PASSWORD)])
        .await;
    assert_eq!(page.location(), Some("/ui/apps"));
    assert!(page.sets_cookie(COOKIE_BEARER_TOKEN));
    assert!(!page.sets_cookie(COOKIE_USERNAME));

    // Backup code, after a look at another method, with the username remembered.
    let browser = Browser::new(rsclient);
    let remember = [("username", USER), ("remember_me", "1")];
    browser.post("/ui/login/begin", &remember).await;
    let page = browser.choose("passkey").await;
    assert!(page.has(USE_ANOTHER_METHOD));
    assert!(page.has(r#"<input type="hidden" name="remember_me" value="1" />"#));
    let page = browser.post("/ui/login/begin", &remember).await;
    assert!(page.has("Choose how to sign in as "));
    let page = browser.choose("passwordbackupcode").await;
    assert!(page.has("Enter one of your backup codes</h1>"));
    let page = browser
        .post("/ui/login/backup_code", &[("backupcode", &backup_code)])
        .await;
    assert!(page.has("Now the password for "));
    assert!(!page.has(USE_ANOTHER_METHOD));
    let page = browser
        .post("/ui/login/pw", &[("password", PASSWORD)])
        .await;
    assert_eq!(page.location(), Some("/ui/apps"));
    assert!(page.sets_cookie(COOKIE_USERNAME));

    // Passkey.
    let browser = Browser::new(rsclient);
    browser.begin(USER).await;
    let page = browser.choose("passkey").await;
    assert!(page.has("Confirm with your passkey that you are "));
    let assertion = passkey
        .do_authentication(browser.origin.clone(), page.challenge())
        .expect("Failed to use the passkey");
    let assertion = as_posted(&assertion);
    let page = browser
        .post("/ui/login/passkey", &[("cred", &assertion)])
        .await;
    assert_eq!(page.location(), Some("/ui/apps"));

    // Someone who is signed in and confirms it is named, and can't change the account here.
    let page = browser.get("/ui/unlock").await;
    assert!(page.has("Confirm that you are still "));
    assert!(page.has(&format!("{USER}</span></h1>")));
    assert!(page.has("You can make changes for a while. After that we ask again."));
    assert!(!page.has("Change account"));
}

/// Unlocking is a new authentication, and leads back to a page of this server and nowhere else.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_signin_unlock(rsclient: &KubidmClient) {
    const LOCKED: &str = "Unlock to edit";
    let (_, _, mut passkey) = create_user(rsclient).await;
    let browser = Browser::new(rsclient);
    browser.begin(USER).await;
    let page = browser.choose("passkey").await;
    let mut confirm = async |page: &Page| {
        let assertion = passkey
            .do_authentication(browser.origin.clone(), page.challenge())
            .expect("Failed to use the passkey");
        browser
            .post("/ui/login/passkey", &[("cred", &as_posted(&assertion))])
            .await
    };
    assert_eq!(confirm(&page).await.location(), Some("/ui/apps"));
    // Until the session is recorded, it can't be unlocked.
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    assert!(browser.get("/ui/profile").await.has(LOCKED));

    let unlock = async |referer: &str| {
        let url = browser.origin.join("/ui/unlock").expect("Invalid url");
        let request = browser.client.get(url).header(REFERER, referer);
        let page = browser.page(request).await;
        assert!(page.has("Confirm that you are still "), "{}", page.html);
        assert_eq!(page.location(), None);
        page
    };
    let own = |path: &str| browser.origin.join(path).expect("Invalid url").to_string();

    // The link alone unlocks nothing.
    let page = unlock(&own("/ui/admin/persons?done=deleted&q=ivo")).await;
    assert!(browser.get("/ui/profile").await.has(LOCKED));
    let page = confirm(&page).await;
    assert_eq!(page.location(), Some("/ui/admin/persons?q=ivo"));
    assert!(page.sets_cookie(COOKIE_BEARER_TOKEN));
    assert!(!browser.get("/ui/profile").await.has(LOCKED));

    for referer in [
        "https://evil.example.com//evil.example.com/ui/",
        "https://evil.example.com/",
        "//evil.example.com/ui/",
        "https://evil.example.com/ui/logout",
    ] {
        let page = unlock(referer).await;
        assert_eq!(
            confirm(&page).await.location(),
            Some("/ui/apps"),
            "{referer}"
        );
    }
}

/// Turn the passkey of the test user into a security key of the password. Security keys can't be
/// enrolled any more, but accounts from older versions have them. Both are stored the same way,
/// but a security key does not verify the user.
fn passkey_to_security_key(db_path: &Path) {
    let conn = rusqlite::Connection::open(db_path).expect("Failed to open the database");
    let entries: Vec<(i64, Vec<u8>)> = conn
        .prepare("SELECT id, data FROM id2entry")
        .and_then(|mut stmt| {
            stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect()
        })
        .expect("Failed to read the entries");
    let mut changed = 0;
    for (id, data) in entries {
        let mut entry: Value = serde_json::from_slice(&data).expect("An entry is JSON");
        let Some(attrs) = entry
            .pointer_mut("/ent/V3/attrs")
            .and_then(Value::as_object_mut)
        else {
            continue;
        };
        let Some(passkeys) = attrs.remove("passkeys") else {
            continue;
        };
        let mut key = passkeys.pointer("/PK/0/V4/k").expect("No passkey").clone();
        key["cred"]["user_verified"] = json!(false);
        key["cred"]["registration_policy"] = json!("preferred");
        *attrs
            .get_mut("primary_credential")
            .and_then(|cred| cred.pointer_mut("/CR/0/d/webauthn"))
            .expect("No password with a second factor") = json!([["key", key]]);
        conn.execute(
            "UPDATE id2entry SET data = ?2 WHERE id = ?1",
            rusqlite::params![id, serde_json::to_vec(&entry).expect("Failed to encode")],
        )
        .expect("Failed to store the entry");
        changed += 1;
    }
    assert_eq!(changed, 1);
}

/// Password and security key. The session lives on after another sign-in with the key.
#[test]
fn test_web_signin_security_key() {
    run(async {
        let workdir = tempfile::tempdir().expect("Failed to create workdir");
        let db_path = workdir.path().join("signin.db");
        let config = || Configuration {
            role: ServerRole::WriteReplica,
            ..config_with_db(&db_path)
        };
        let mut env = setup_async_test(config()).await;
        let (_, _, mut key) = create_user(&env.rsclient).await;
        env.core_handle.shutdown().await;
        passkey_to_security_key(&db_path);
        let mut env = setup_async_test(config()).await;

        let mut browsers = Vec::new();
        for _ in 0..2 {
            let browser = Browser::new(&env.rsclient);
            let page = browser.begin(USER).await;
            assert!(page.has(r#"value="passwordsecuritykey""#), "{}", page.html);
            let page = browser.choose("passwordsecuritykey").await;
            assert!(page.has(r#"action="/ui/login/seckey""#));
            assert!(page.has(r#"name="cred""#));
            let assertion = key
                .do_authentication(browser.origin.clone(), page.challenge())
                .expect("Failed to use the security key");
            let page = browser
                .post("/ui/login/seckey", &[("cred", &as_posted(&assertion))])
                .await;
            assert!(page.has("Now the password for "), "{}", page.html);
            let page = browser
                .post("/ui/login/pw", &[("password", PASSWORD)])
                .await;
            assert_eq!(page.location(), Some("/ui/apps"));
            assert!(page.sets_cookie(COOKIE_BEARER_TOKEN));
            browsers.push(browser);
        }

        // Something that is not an answer of a key is refused, without a sign-in.
        let browser = Browser::new(&env.rsclient);
        browser.begin(USER).await;
        browser.choose("passwordsecuritykey").await;
        let url = browser
            .origin
            .join("/ui/login/seckey")
            .expect("Invalid url");
        let response = browser
            .client
            .post(url)
            .form(&[("cred", "{}")])
            .send()
            .await
            .expect("Failed to send the request");
        assert_ne!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(!response.headers().contains_key(LOCATION));

        // Both sessions are recorded, and still valid.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        for browser in &browsers {
            let page = browser.get("/ui/apps").await;
            assert_eq!(page.location(), None);
        }
        env.core_handle.shutdown().await;
    });
}

/// What someone who is not signed in learns about an account: the same as ever.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_signin_tells_no_more_about_accounts(rsclient: &KubidmClient) {
    let _credentials = create_user(rsclient).await;

    // An unknown username has always been said to be unknown, and nothing else is.
    let mut unknown = Vec::new();
    for username in ["nobody", "somebody_else"] {
        let page = Browser::new(rsclient).begin(username).await;
        assert!(page.has("No account has this username."));
        assert!(!page.sets_cookie(COOKIE_AUTH_SESSION_ID));
        unknown.push(page.text_for(username));
    }
    assert_eq!(unknown[0], unknown[1]);

    // Accounts with one method: no list, and no hint that there is only one.
    let mut known = Vec::new();
    let mut wrong_password = Vec::new();
    for username in [ADMIN_TEST_USER, IDM_ADMIN_TEST_USER] {
        let browser = Browser::new(rsclient);
        let page = browser.begin(username).await;
        assert!(page.has("Now the password for "));
        assert!(!page.has("another method"));
        // The initials come from the username.
        known.push(
            page.text_for(username)
                .replace("<span>IA</span>", "<span>A</span>"),
        );
        let page = browser.post("/ui/login/pw", &[("password", "wrong")]).await;
        wrong_password.push(page.text_for(username));
    }
    assert_eq!(known[0], known[1]);
    assert_eq!(wrong_password[0], wrong_password[1]);

    // A wrong code looks like a wrong password. A visitor can't tell which of the two it was.
    let browser = Browser::new(rsclient);
    browser.begin(USER).await;
    browser.choose("passwordmfa").await;
    let page = browser.post("/ui/login/totp", &[("totp", "000000")]).await;
    assert_eq!(page.text_for(USER), wrong_password[0]);
}

/// The names that a page repeats are only ever text, and a sign-in for an application keeps going
/// there when another person takes over.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_signin_for_an_app(rsclient: &KubidmClient) {
    const EVIL: &str = "<img src=x>";
    let page = Browser::new(rsclient).begin(EVIL).await;
    assert!(page.has(r#"value="&#60;img src=x&#62;""#));
    assert!(!page.has(EVIL));

    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to log in");
    rsclient
        .idm_oauth2_rs_public_create("wiki", "<b>Team</b> Wiki", "https://wiki.example.com")
        .await
        .expect("Failed to create the application");

    let browser = Browser::new(rsclient);
    let page = browser
        .get("/ui/oauth2?client_id=wiki&response_type=code&redirect_uri=https%3A%2F%2Fwiki.example.com%2F&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
        .await;
    assert!(page.has("Sign in to continue to "), "{}", page.html);
    assert!(page.has("&#60;b&#62;Team&#60;/b&#62; Wiki</span></h1>"));
    assert!(!page.has("<b>Team"));

    let page = browser.begin(ADMIN_TEST_USER).await;
    assert!(page.has(r#"<a href="/ui/oauth2/resume">Not you? Change account</a>"#));
    let page = browser.get("/ui/oauth2/resume").await;
    assert!(page.has("Sign in to continue to "));

    browser.begin(ADMIN_TEST_USER).await;
    let page = browser
        .post("/ui/login/pw", &[("password", ADMIN_TEST_PASSWORD)])
        .await;
    assert_eq!(page.location(), Some("/ui/oauth2/resume"));
}
