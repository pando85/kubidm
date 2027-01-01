//! Kubidm: the pages of "My account" and the reset link, driven like a browser with htmx: every
//! request posts what the forms of the page post.

use kubidm_client::{ClientError, KubidmClient, StatusCode};
use kubidm_proto::internal::{
    CredentialDetailType, OperationError, PasswordFeedback, COOKIE_CU_SESSION_TOKEN,
};
use kubidmd_core::config::{PasswordMinimumStrength, ServerRole};
use kubidmd_lib::credential::totp::{Totp, TotpAlgo, TotpDigits};
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
};
use reqwest::header::{HeaderMap, HeaderName, LOCATION, SET_COOKIE};
use std::time::SystemTime;

const PASSWORD: &str = "eicieY7ahchaoCh0ahhohs7zeeg8eeTh";
const OTHER_PASSWORD: &str = "Quu0ohsh8aeJ5ievohTh4phu3eef6aeg";
const SSH_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAeGW1P6Pc2rPq0XqbRaDKBcXZUPRklo0L1EyR30CwoP laptop";
/// Quotes and brackets: it has to survive as a form value, and to be text on the page.
const NAME: &str = r#"a"b'<i>{}"#;
const NAME_ESCAPED: &str = "a&#34;b&#39;&#60;i&#62;{}";

const HX_LOCATION: HeaderName = HeaderName::from_static("hx-location");
const HX_PUSH_URL: HeaderName = HeaderName::from_static("hx-push-url");
const HX_RETARGET: HeaderName = HeaderName::from_static("hx-retarget");

struct Browser {
    client: reqwest::Client,
    origin: url::Url,
    bearer: Option<String>,
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    html: String,
}

impl Answer {
    fn header(&self, name: HeaderName) -> &str {
        let value = self.headers.get(name).and_then(|v| v.to_str().ok());
        value.unwrap_or_default()
    }

    fn ends_session(&self) -> bool {
        self.headers.get_all(SET_COOKIE).iter().any(|cookie| {
            let cookie = cookie.to_str().unwrap_or_default();
            cookie.starts_with(&format!("{COOKIE_CU_SESSION_TOKEN}="))
                && cookie.contains("Max-Age=0")
        })
    }

    /// The changes are gone, and the page says so in place of the credentials.
    fn assert_gone(&self) {
        assert_eq!(self.status, StatusCode::OK, "{}", self.html);
        assert_eq!(self.header(HX_RETARGET), "#credentialUpdateDynamicSection");
        assert!(self
            .html
            .contains("Changes that you did not save are gone."));
        assert!(!self.html.contains("<html"));
    }

    fn assert_has(&self, what: &str) {
        assert!(self.html.contains(what), "{what}: {}", self.html);
    }

    fn assert_has_not(&self, what: &str) {
        assert!(!self.html.contains(what), "{what}: {}", self.html);
    }
}

impl Browser {
    fn new(rsclient: &KubidmClient) -> Self {
        Browser {
            client: reqwest::Client::builder()
                .cookie_store(true)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
                .expect("Failed to create client."),
            origin: rsclient.get_origin().clone(),
            bearer: None,
        }
    }

    /// Signed in, and allowed to change things if `unlocked`.
    async fn signed_in(rsclient: &KubidmClient, id: &str, password: &str, unlocked: bool) -> Self {
        let session = rsclient.new_session().expect("Failed to create a session");
        session
            .auth_simple_password(id, password)
            .await
            .expect("Failed to login");
        if unlocked {
            session
                .reauth_simple_password(password)
                .await
                .expect("Failed to confirm");
        }
        Browser {
            bearer: session.get_token().await,
            ..Self::new(rsclient)
        }
    }

    async fn send(&self, mut request: reqwest::RequestBuilder) -> Answer {
        if let Some(bearer) = &self.bearer {
            request = request.bearer_auth(bearer);
        }
        let response = request.send().await.expect("Failed to send the request");
        assert!(
            response
                .headers()
                .get_all("cache-control")
                .iter()
                .any(|value| value.to_str().is_ok_and(|value| value.contains("no-store"))),
            "{} may be stored",
            response.url()
        );
        Answer {
            status: response.status(),
            headers: response.headers().clone(),
            html: response.text().await.expect("Failed to read the page"),
        }
    }

    fn url(&self, path: &str) -> url::Url {
        self.origin.join(path).expect("Invalid url")
    }

    /// Open a page.
    async fn get(&self, path: &str) -> Answer {
        self.send(self.client.get(self.url(path))).await
    }

    /// Send a form of a page, by htmx.
    async fn post(&self, path: &str, form: &[(&str, &str)]) -> Answer {
        let request = self
            .client
            .post(self.url(path))
            .header("HX-Request", "true");
        self.send(request.form(form)).await
    }

    /// Send a form without scripts.
    async fn post_plain(&self, path: &str, form: &[(&str, &str)]) -> Answer {
        self.send(self.client.post(self.url(path)).form(form)).await
    }
}

async fn as_idm_admin(rsclient: &KubidmClient) {
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login");
}

async fn create_person(rsclient: &KubidmClient, id: &str, password: Option<&str>) {
    as_idm_admin(rsclient).await;
    rsclient
        .idm_person_account_create(id, id)
        .await
        .expect("Failed to create the person");
    rsclient
        .idm_person_account_unix_extend(id, None, None)
        .await
        .expect("Failed to make the person posix");
    if let Some(password) = password {
        rsclient
            .idm_person_account_primary_credential_set_password(id, password)
            .await
            .expect("Failed to set the password");
    }
}

async fn reset_code(rsclient: &KubidmClient, id: &str) -> String {
    as_idm_admin(rsclient).await;
    rsclient
        .idm_person_account_credential_update_intent(id, Some(300))
        .await
        .expect("Failed to create a reset link")
        .token
}

async fn primary(rsclient: &KubidmClient, id: &str) -> Option<CredentialDetailType> {
    as_idm_admin(rsclient).await;
    let status = rsclient
        .idm_person_account_get_credential_status(id)
        .await
        .expect("Failed to get the credentials");
    status.creds.into_iter().next().map(|cred| cred.type_)
}

/// The text of the element with this id.
fn text_of<'a>(html: &'a str, id: &str) -> &'a str {
    let (_, rest) = html.split_once(&format!(r#"id="{id}">"#)).expect(id);
    rest.split_once('<').expect(id).0
}

fn code(secret: &str, algo: TotpAlgo) -> String {
    // Base 32, without padding.
    let mut bits: Vec<u8> = Vec::new();
    for letter in secret.bytes() {
        let value = match letter {
            b'A'..=b'Z' => letter - b'A',
            b'2'..=b'7' => letter - b'2' + 26,
            _ => panic!("Not a secret: {secret}"),
        };
        bits.extend((0..5).rev().map(|bit| (value >> bit) & 1));
    }
    let secret = bits
        .as_chunks::<8>()
        .0
        .iter()
        .map(|byte| byte.iter().fold(0, |sum, bit| (sum << 1) | bit))
        .collect();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("Invalid time");
    let code = Totp::new(secret, 30, algo, TotpDigits::Six)
        .do_totp_duration_from_epoch(&now)
        .expect("Failed to make a code");
    format!("{code:06}")
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_account_changes_every_credential(rsclient: &KubidmClient) {
    create_person(rsclient, "account_user", Some(PASSWORD)).await;
    let browser = Browser::signed_in(rsclient, "account_user", PASSWORD, true).await;

    let page = browser.get("/ui/update_credentials").await;
    assert_eq!(page.status, StatusCode::OK);
    page.assert_has("<title>Credentials</title>");
    page.assert_has("You can sign in with a <b>password</b>");
    page.assert_has("No passkeys yet");
    page.assert_has_not("k-savebar");
    page.assert_has_not("not your credentials");
    // The only way to sign in.
    page.assert_has("This is the only way to sign in to this account.");

    // Password: the step, two mistakes, and the change.
    let step = browser.post("/ui/reset/change_password", &[]).await;
    step.assert_has(r#"hx-post="/ui/reset/add_password""#);
    let weak = browser
        .post(
            "/ui/api/check_password_strength",
            &[("new_password", "password"), ("new_password_check", "")],
        )
        .await;
    assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);
    weak.assert_has(r#"<p class="k-err"><svg"#);
    // Loading the page again shows the credentials, not an error.
    assert_eq!(weak.header(HX_PUSH_URL), "/ui/reset");
    let unequal = browser
        .post(
            "/ui/reset/add_password",
            &[
                ("new_password", OTHER_PASSWORD),
                ("new_password_check", PASSWORD),
            ],
        )
        .await;
    assert_eq!(unequal.status, StatusCode::UNPROCESSABLE_ENTITY);
    unequal.assert_has("Does not match the first one.");
    unequal.assert_has_not(OTHER_PASSWORD);
    let changed = browser
        .post(
            "/ui/reset/add_password",
            &[
                ("new_password", OTHER_PASSWORD),
                ("new_password_check", OTHER_PASSWORD),
            ],
        )
        .await;
    changed.assert_has("<b>Not saved yet:</b> password and authenticator app.");
    changed.assert_has("Saving signs you out wherever you signed in with your password.");
    changed.assert_has(r#"hx-swap-oob="innerHTML:.k-say""#);

    // Authenticator app: an empty name, a wrong code, an app that only does SHA1, a taken name.
    let step = browser.post("/ui/reset/add_totp", &[]).await;
    assert_eq!(step.header(HX_PUSH_URL), "/ui/reset");
    let secret = text_of(&step.html, "totp-secret").to_string();
    let add = |name: &'static str, code: String, use_sha1: bool| {
        let browser = &browser;
        async move {
            let form = [
                ("name", name),
                ("checkTOTPCode", code.as_str()),
                ("ignoreBrokenApp", if use_sha1 { "true" } else { "false" }),
            ];
            browser.post("/ui/api/add_totp", &form).await
        }
    };
    let good = || code(&secret, TotpAlgo::Sha256);
    add(" ", good(), false).await.assert_has("Enter a name.");
    let wrong = add(NAME, "no code".to_string(), false).await;
    wrong.assert_has("This code is wrong or no longer valid.");
    wrong.assert_has_not(&secret);
    let sha1 = add(NAME, code(&secret, TotpAlgo::Sha1), false).await;
    sha1.assert_has("Use SHA1 anyway");
    let added = add(NAME, String::new(), true).await;
    added.assert_has(&format!(
        "<b>{NAME_ESCAPED}</b><small>Authenticator app</small>"
    ));
    added.assert_has_not("<i>");
    let step = browser.post("/ui/reset/add_totp", &[]).await;
    let secret = text_of(&step.html, "totp-secret").to_string();
    let good = code(&secret, TotpAlgo::Sha256);
    let taken = add(NAME, good.clone(), false).await;
    taken.assert_has(&format!("{NAME_ESCAPED} is taken or can't be used."));
    add("second", good, false).await.assert_has("<b>second</b>");
    let removed = browser.post("/ui/api/remove_totp", &[("name", NAME)]).await;
    removed.assert_has_not(NAME_ESCAPED);
    removed.assert_has("<b>second</b>");

    // SSH key: not a key, the key, and the same name again.
    browser
        .post("/ui/reset/add_ssh_publickey", &[])
        .await
        .assert_has(r#"name="title""#);
    let form = [("title", NAME), ("key", "no key")];
    let wrong = browser.post("/ui/reset/add_ssh_publickey", &form).await;
    wrong.assert_has(r#"id="key-validation-feedback" class="k-err" role="alert""#);
    wrong.assert_has(&format!(r#"value="{NAME_ESCAPED}""#));
    let form = [("title", "laptop"), ("key", SSH_KEY)];
    let added = browser.post("/ui/reset/add_ssh_publickey", &form).await;
    added.assert_has("<b>laptop</b>");
    let again = browser.post("/ui/reset/add_ssh_publickey", &form).await;
    assert_eq!(again.status, StatusCode::UNPROCESSABLE_ENTITY);
    again.assert_has(r#"id="title-validation-feedback" class="k-err" role="alert""#);
    let removed = browser
        .post("/ui/api/remove_ssh_publickey", &[("name", "laptop")])
        .await;
    removed.assert_has_not("<b>laptop</b>");
    let added = browser.post("/ui/reset/add_ssh_publickey", &form).await;
    added.assert_has("password and authenticator app, SSH keys.");

    // UNIX password.
    browser
        .post("/ui/reset/set_unixcred", &[])
        .await
        .assert_has(r#"hx-post="/ui/reset/set_unixcred""#);
    let form = [("new_password", PASSWORD), ("new_password_check", PASSWORD)];
    let set = browser.post("/ui/reset/set_unixcred", &form).await;
    set.assert_has("<b>UNIX password</b>");
    set.assert_has("UNIX password, SSH keys.");
    let removed = browser.post("/ui/api/delete_unixcred", &[]).await;
    removed.assert_has("Set UNIX password");
    browser.post("/ui/reset/set_unixcred", &form).await;

    // Going back from a step, or loading the page again, keeps the changes.
    browser
        .post("/ui/reset/add_passkey", &[("class", "Any")])
        .await;
    let back = browser.post("/ui/api/cancel_mfareg", &[]).await;
    back.assert_has("<b>Not saved yet:</b>");
    let page = browser.get("/ui/reset").await;
    page.assert_has("Your changes are <b>not saved</b> yet");
    page.assert_has("<b>second</b>");

    // Nothing of it is saved until now.
    assert!(matches!(
        primary(rsclient, "account_user").await,
        Some(CredentialDetailType::Password)
    ));
    let saved = browser.post("/ui/api/cu_commit", &[]).await;
    // This session began with the old password, so it ended.
    assert_eq!(saved.header(HX_LOCATION), "/ui/login");
    assert!(saved.ends_session());
    assert!(matches!(
        primary(rsclient, "account_user").await,
        Some(CredentialDetailType::PasswordMfa(names, _, _)) if names == ["second"]
    ));
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_account_discard_and_last_credential(rsclient: &KubidmClient) {
    create_person(rsclient, "discard_user", Some(PASSWORD)).await;
    let browser = Browser::signed_in(rsclient, "discard_user", PASSWORD, true).await;
    browser.get("/ui/update_credentials").await;

    // Saving something else keeps the session, and leads back here.
    let form = [("title", "laptop"), ("key", SSH_KEY)];
    browser.post("/ui/reset/add_ssh_publickey", &form).await;
    let saved = browser.post("/ui/api/cu_commit", &[]).await;
    assert_eq!(saved.header(HX_LOCATION), "/ui/update_credentials?saved");
    assert!(saved.ends_session());
    let page = browser.get("/ui/update_credentials?saved").await;
    page.assert_has("Your changes are saved.");
    page.assert_has("<b>laptop</b>");
    page.assert_has_not("k-savebar");

    // Without any way to sign in, nothing can be saved.
    let removed = browser.post("/ui/api/delete_alt_creds", &[]).await;
    removed.assert_has("<b>You cannot save yet.</b> Add a passkey, or a password.");
    removed.assert_has(r#"aria-describedby="unsaved-text" disabled>Save changes"#);
    let refused = browser.post("/ui/api/cu_commit", &[]).await;
    assert!(refused.status.is_server_error() || refused.status.is_client_error());
    assert!(refused.headers.contains_key("X-KUBIDM-OPID"));
    assert!(!refused.ends_session());

    let discarded = browser.post("/ui/api/cu_cancel", &[]).await;
    assert_eq!(discarded.header(HX_LOCATION), "/ui/update_credentials");
    assert!(discarded.ends_session());
    assert!(primary(rsclient, "discard_user").await.is_some());

    // The session is over: whatever is sent next, the page says that the changes are gone.
    for (path, form) in [
        ("/ui/api/cu_commit", &[][..]),
        ("/ui/api/cu_cancel", &[]),
        ("/ui/api/cancel_mfareg", &[]),
        ("/ui/reset/add_passkey", &[("class", "Any")]),
        ("/ui/reset/add_totp", &[]),
        ("/ui/api/remove_totp", &[("name", "x")]),
        (
            "/ui/reset/add_password",
            &[
                ("new_password", OTHER_PASSWORD),
                ("new_password_check", OTHER_PASSWORD),
            ],
        ),
    ] {
        let gone = browser.post(path, form).await;
        gone.assert_gone();
        gone.assert_has(r#"href="/ui/update_credentials""#);
    }
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_account_policy_and_locked_sessions(rsclient: &KubidmClient) {
    create_person(rsclient, "policy_user", Some(PASSWORD)).await;
    let locked = Browser::signed_in(rsclient, "policy_user", PASSWORD, false).await;
    let browser = Browser::signed_in(rsclient, "policy_user", PASSWORD, true).await;

    // Without confirming, no credentials and no secrets.
    for path in ["/ui/update_credentials", "/ui/enrol", "/ui/radius"] {
        let page = locked.get(path).await;
        page.assert_has_not("credentialUpdateDynamicSection");
        page.assert_has_not("data-copy");
        assert!(!page.ends_session());
    }

    // A password alone is not enough any more.
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login");
    rsclient
        .group_account_policy_credential_type_minimum_set("idm_all_persons", "mfa")
        .await
        .expect("Failed to set the policy");
    let page = browser.get("/ui/update_credentials").await;
    page.assert_has("Add an <b>authenticator app</b> before you save");
    page.assert_has("Your organisation does not allow a password alone.");
    page.assert_has("Add an authenticator app, or delete the password and add a passkey.");

    // The page says the length that counts.
    let nine = &[("new_password", "vq7Rk-2mX"), ("new_password_check", "")];
    let check = browser.post("/ui/api/check_password_strength", nine);
    let short = check.await;
    assert_eq!(short.status, StatusCode::UNPROCESSABLE_ENTITY);
    short.assert_has("needs to be at least 10 characters long");
    // A length that can't be used is refused where it is set.
    let refused = rsclient
        .group_account_policy_password_minimum_length_set("idm_all_persons", 7)
        .await;
    assert!(
        matches!(
            &refused,
            Err(ClientError::Http(StatusCode::BAD_REQUEST, Some(OperationError::InvalidAttribute(why)), _))
                if why.contains("between 8 and 128")
        ),
        "{refused:?}"
    );
    rsclient
        .group_account_policy_password_minimum_length_set("idm_all_persons", 12)
        .await
        .expect("Failed to set the policy");
    browser.get("/ui/update_credentials").await;
    let check = browser.post("/ui/api/check_password_strength", nine);
    let short = check.await;
    short.assert_has("needs to be at least 12 characters long");
    let nine = &[
        ("new_password", "vq7Rk-2mX"),
        ("new_password_check", "vq7Rk-2mX"),
    ];
    let set = browser.post("/ui/reset/set_unixcred", nine);
    let short = set.await;
    assert_eq!(short.status, StatusCode::UNPROCESSABLE_ENTITY);
    short.assert_has("needs to be at least 12 characters long");

    // Only passkeys: a password can't be set, on the page or past it.
    rsclient
        .group_account_policy_credential_type_minimum_set("idm_all_persons", "passkey")
        .await
        .expect("Failed to set the policy");
    let page = browser.get("/ui/update_credentials").await;
    page.assert_has("Your organisation does not allow these for this account.");
    page.assert_has_not("/ui/reset/add_password");
    let form = [
        ("new_password", OTHER_PASSWORD),
        ("new_password_check", OTHER_PASSWORD),
    ];
    let refused = browser.post("/ui/reset/add_password", &form).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    refused.assert_has("toast");
}

/// The configured strength reaches the page, and `kubidm person posix set-password`.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica, password_minimum_strength = PasswordMinimumStrength::Three)]
async fn test_web_account_password_minimum_strength(rsclient: &KubidmClient) {
    // With a score of 2 and 3.
    const TOO_WEAK: &str = "vq7Rk-2m";
    const ENOUGH: &str = "vq7Rk-2mX";
    // The name of the person is in it.
    const WITH_NAME: &str = "testperson-7k!qz";

    create_person(rsclient, "testperson", Some(PASSWORD)).await;
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login");
    rsclient
        .group_account_policy_password_minimum_length_set("idm_all_persons", 8)
        .await
        .expect("Failed to set the policy");

    let browser = Browser::signed_in(rsclient, "testperson", PASSWORD, true).await;
    browser.get("/ui/update_credentials").await;
    // The page checks while the person types. An accepted password shows no advice.
    for (password, advice) in [
        (TOO_WEAK, Some("Add another word or two.")),
        (WITH_NAME, Some("Names and surnames by themselves")),
        (ENOUGH, None),
    ] {
        let form = [("new_password", password), ("new_password_check", "")];
        let check = browser.post("/ui/api/check_password_strength", &form).await;
        if let Some(advice) = advice {
            assert_eq!(check.status, StatusCode::UNPROCESSABLE_ENTITY, "{password}");
            check.assert_has(advice);
        } else {
            assert_eq!(check.status, StatusCode::OK, "{password}");
            check.assert_has_not(r#"<p class="k-err"><svg"#);
            check.assert_has_not(r#"aria-invalid="true""#);
        }
    }
    for path in ["/ui/reset/add_password", "/ui/reset/set_unixcred"] {
        let form = |password| [("new_password", password), ("new_password_check", password)];
        let refused = browser.post(path, &form(TOO_WEAK)).await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY, "{path}");
        refused.assert_has("Add another word or two.");
        let set = browser.post(path, &form(ENOUGH)).await;
        assert_eq!(set.status, StatusCode::OK, "{path}");
        set.assert_has("<b>Not saved yet:</b>");
    }

    as_idm_admin(rsclient).await;
    for (password, advice) in [
        (TOO_WEAK, vec![PasswordFeedback::AddAnotherWordOrTwo]),
        (
            WITH_NAME,
            vec![
                PasswordFeedback::NamesAndSurnamesByThemselvesAreEasyToGuess,
                PasswordFeedback::AvoidDatesAndYearsThatAreAssociatedWithYou,
            ],
        ),
    ] {
        let refused = rsclient
            .idm_person_account_unix_cred_put("testperson", password)
            .await;
        assert!(
            matches!(
                &refused,
                Err(ClientError::Http(_, Some(OperationError::PasswordQuality(feedback)), _))
                    if *feedback == advice
            ),
            "{password}: {refused:?}"
        );
    }
    rsclient
        .idm_person_account_unix_cred_put("testperson", ENOUGH)
        .await
        .expect("Failed to set the UNIX password");
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_reset_links(rsclient: &KubidmClient) {
    create_person(rsclient, "link_user", None).await;
    create_person(rsclient, "other_user", Some(PASSWORD)).await;
    let link = reset_code(rsclient, "link_user").await;

    // Typed in or as a link, without scripts. The page has one name, and no navigation.
    let browser = Browser::new(rsclient);
    let form = browser.get("/ui/reset").await;
    form.assert_has(r#"<form action="/ui/reset" method="get">"#);
    form.assert_has_not("k-err");
    let page = browser.get(&format!("/ui/reset?token={link}")).await;
    page.assert_has("link_user (link_user)");
    page.assert_has("Add <b>a way to sign in</b>");
    page.assert_has_not("aria-label=\"Main\"");
    page.assert_has_not(&link);
    assert_eq!(page.html.matches("k-brand-name").count(), 1);

    let form = [("new_password", PASSWORD), ("new_password_check", PASSWORD)];
    let saved = browser.post("/ui/reset/add_password", &form).await;
    assert_eq!(saved.header(HX_LOCATION), "/ui/login");
    assert!(saved.ends_session());

    // Used and wrong: the same answer, except for the ID in the headers.
    let used = Browser::new(rsclient)
        .get(&format!("/ui/reset?token={link}"))
        .await;
    let wrong = Browser::new(rsclient)
        .get("/ui/reset?token=11111-22222-33333-44444")
        .await;
    used.assert_has("It may be wrong, already used or expired.");
    assert_eq!(used.status, wrong.status);
    assert_eq!(used.html, wrong.html);

    // After the session ended, someone who is not signed in needs the link again.
    let gone = browser.post("/ui/api/cu_commit", &[]).await;
    gone.assert_gone();
    gone.assert_has("open your reset link again");

    // A link for someone else, opened while signed in.
    let link = reset_code(rsclient, "link_user").await;
    let other = Browser::signed_in(rsclient, "other_user", PASSWORD, true).await;
    let page = other.get(&format!("/ui/reset?token={link}")).await;
    page.assert_has("<b>These are not your credentials.</b>");
    page.assert_has("link_user (link_user)");
    page.assert_has_not("You can sign in");

    // Revoked, by a plain form. The link stops working.
    let link = reset_code(rsclient, "link_user").await;
    let browser = Browser::new(rsclient);
    let page = browser.get(&format!("/ui/revoke?token={link}")).await;
    page.assert_has(&format!(r#"name="token" value="{link}""#));
    let revoked = browser.post_plain("/ui/revoke", &[("token", &link)]).await;
    assert_eq!(revoked.status, StatusCode::OK);
    revoked.assert_has("The reset link <b>no longer works</b></h1>");
    let page = browser.get(&format!("/ui/reset?token={link}")).await;
    page.assert_has("It may be wrong, already used or expired.");

    // Without a link there is nothing to revoke. It used to be an empty page.
    let nothing = browser.get("/ui/revoke").await;
    assert_eq!(nothing.header(LOCATION), "/ui/login");
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_profile(rsclient: &KubidmClient) {
    create_person(rsclient, "profile_user", Some(PASSWORD)).await;
    rsclient
        .idm_person_account_add_attr("profile_user", "mail", &["one@example.com"])
        .await
        .expect("Failed to add the mail");
    rsclient
        .idm_group_add_members("idm_people_self_name_write", &["profile_user"])
        .await
        .expect("Failed to allow it");
    rsclient
        .idm_group_add_members("idm_people_self_mail_write", &["profile_user"])
        .await
        .expect("Failed to allow it");

    let locked = Browser::signed_in(rsclient, "profile_user", PASSWORD, false).await;
    let page = locked.get("/ui/profile").await;
    page.assert_has("Colleagues and apps see you as <b>profile_user</b>");
    page.assert_has("Unlock to edit");
    // Without it the browser doesn't say which page to come back to.
    page.assert_has(r#"href="/ui/unlock" referrerpolicy="same-origin""#);
    // How long is up to the administrator.
    page.assert_has("After a while it locks again.");
    page.assert_has(r#"one@example.com <span class="k-muted">(primary)</span>"#);
    page.assert_has_not("/ui/api/user_settings/edit_profile");

    let browser = Browser::signed_in(rsclient, "profile_user", PASSWORD, true).await;
    let page = browser.get("/ui/profile").await;
    page.assert_has(
        r#"name="displayname" type="text" autocomplete="name" value="profile_user" required"#,
    );
    page.assert_has(r#"<input type="hidden" name="emails[]" value="one@example.com" />"#);
    let add_email = |query: &'static str| {
        let path = format!("/ui/api/user_settings/add_email{query}");
        let request = browser.client.get(browser.url(&path));
        browser.send(request.header("HX-Request", "true"))
    };
    // The first address has no address before it to count from.
    let row = add_email("").await;
    row.assert_has(r#"name="email_index" value="0""#);
    let row = add_email("?email_index=0").await;
    row.assert_has(r#"name="email_index" value="1""#);
    row.assert_has(r#"<label class="form-label" for="email-1">New address</label>"#);

    // Nothing changed, then a name with markup and a second address that becomes the primary one.
    let same = [
        ("displayname", "profile_user"),
        ("name", "profile_user"),
        ("email_index", "0"),
        ("primary_email_index", "0"),
        ("emails[]", "one@example.com"),
    ];
    let check = browser
        .post("/ui/api/user_settings/edit_profile", &same)
        .await;
    check.assert_has("You did not change anything.");
    let form = [
        ("displayname", NAME),
        ("name", "profile_user"),
        ("email_index", "0"),
        ("emails[]", "one@example.com"),
        ("email_index", "1"),
        ("emails[]", "two@example.com"),
        ("primary_email_index", "1"),
    ];
    let check = browser
        .post("/ui/api/user_settings/edit_profile", &form)
        .await;
    check.assert_has(&format!(
        "<b>{NAME_ESCAPED}</b><br><span class=\"k-muted\">Before: profile_user</span>"
    ));
    check.assert_has("<b>two@example.com</b>");
    check.assert_has(r#"<input type="hidden" name="new_primary_mail" value="two@example.com"/>"#);
    check.assert_has(r#"<input type="hidden" name="emails[]" value="one@example.com"/>"#);
    check.assert_has_not(r#"name="account_name""#);
    check.assert_has_not("<i>");

    // Only shown so far.
    let page = browser.get("/ui/profile").await;
    page.assert_has_not("two@example.com");
    let form = [
        ("display_name", NAME),
        ("emails[]", "one@example.com"),
        ("new_primary_mail", "two@example.com"),
    ];
    let saved = browser
        .post("/ui/api/user_settings/confirm_profile", &form)
        .await;
    assert_eq!(saved.header(LOCATION), "/ui/profile?saved");
    let page = browser.get("/ui/profile?saved").await;
    page.assert_has("Your changes are saved.");
    page.assert_has(&format!("see you as <b>{NAME_ESCAPED}</b>"));
    page.assert_has("two@example.com<small>Primary");
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_device_and_wifi(rsclient: &KubidmClient) {
    create_person(rsclient, "device_user", Some(PASSWORD)).await;
    let browser = Browser::signed_in(rsclient, "device_user", PASSWORD, true).await;

    let page = browser.get("/ui/enrol").await;
    let code = text_of(&page.html, "enrol-code").to_string();
    page.assert_has(&format!("/ui/reset?token={code}</span>"));
    page.assert_has("Do not share it.");
    page.assert_has("for 15 minutes, or until somebody saves a change with it.");
    // It works on the other device.
    Browser::new(rsclient)
        .get(&format!("/ui/reset?token={code}"))
        .await
        .assert_has("device_user (device_user)");

    let page = browser.get("/ui/radius").await;
    page.assert_has("No Wi-Fi password yet");
    let made = browser.post("/ui/radius/generate", &[]).await;
    let password = text_of(&made.html, "wifi-password").to_string();
    assert!(password.len() > 8);
    made.assert_has("It replaces the old one.");
    made.assert_has_not("at once");
    let page = browser.get("/ui/radius").await;
    assert_eq!(text_of(&page.html, "wifi-password"), password);
    let made = browser.post("/ui/radius/generate", &[]).await;
    assert_ne!(text_of(&made.html, "wifi-password"), password);
    for secret in [password.as_str(), code.as_str()] {
        assert!(made
            .headers
            .values()
            .all(|value| !value.to_str().unwrap_or_default().contains(secret)));
    }
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_recovery_and_sign_up(rsclient: &KubidmClient) {
    let browser = Browser::new(rsclient);
    browser
        .get("/ui/recover")
        .await
        .assert_has("Account recovery is <b>turned off</b>");
    browser
        .get("/ui/signup")
        .await
        .assert_has("Your administrator turned this off.");

    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to login");
    rsclient
        .idm_set_domain_allow_account_recovery(true)
        .await
        .expect("Failed to allow recovery");
    rsclient
        .idm_feature_enable("account_signup_feature")
        .await
        .expect("Failed to allow sign-up");

    for (path, fields) in [
        ("/ui/recover", &["email"][..]),
        ("/ui/signup", &["username", "display_name", "email"]),
    ] {
        let page = browser.get(path).await;
        page.assert_has(r#"id="protected_form""#);
        page.assert_has(r#"data-related-input-id="email""#);
        page.assert_has("/pkg/csrf.js");
        page.assert_has("<noscript>");
        for field in fields.iter().chain(&["solution_hex", "timestamp_hex"]) {
            page.assert_has(&format!(r#"name="{field}""#));
        }
        assert_eq!(page.html.matches("k-brand-name").count(), 1);

        // Whatever is sent, the answer is the same.
        let form: Vec<_> = fields
            .iter()
            .map(|field| (*field, "nobody@example.com"))
            .chain([
                ("solution_hex", "00000000"),
                ("timestamp_hex", "0000000000000000"),
            ])
            .collect();
        let sent = browser.post_plain(path, &form).await;
        assert_eq!(sent.status, StatusCode::OK);
        sent.assert_has("Check your <b>inbox</b></h1>");
        sent.assert_has_not("nobody@example.com");
    }
}

/// A form on another site can send the cookies, but not the header that htmx sets. The handler must
/// not run at all: refusing afterwards would be too late.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_account_changes_only_from_own_pages(rsclient: &KubidmClient) {
    create_person(rsclient, "guard_user", Some(PASSWORD)).await;
    rsclient
        .idm_group_add_members("idm_people_self_name_write", &["guard_user"])
        .await
        .expect("Failed to allow it");
    let browser = Browser::signed_in(rsclient, "guard_user", PASSWORD, true).await;
    let refused = |path: &'static str, form: &'static [(&'static str, &'static str)]| {
        let browser = &browser;
        async move {
            let answer = browser.post_plain(path, form).await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{path}");
            assert!(!answer.ends_session(), "{path}");
        }
    };

    // Changes within the credential update session.
    browser.get("/ui/update_credentials").await;
    let passwords = &[
        ("new_password", OTHER_PASSWORD),
        ("new_password_check", OTHER_PASSWORD),
    ];
    let key = &[("title", "laptop"), ("key", SSH_KEY)];
    refused("/ui/reset/add_password", passwords).await;
    refused("/ui/reset/change_password", passwords).await;
    refused("/ui/reset/set_unixcred", passwords).await;
    refused("/ui/reset/add_ssh_publickey", key).await;
    refused("/ui/reset/add_totp", &[]).await;
    refused("/ui/reset/add_passkey", &[("class", "Any")]).await;
    refused("/ui/api/delete_alt_creds", &[]).await;
    let page = browser.get("/ui/reset").await;
    page.assert_has("You can sign in with a <b>password</b>");
    page.assert_has_not("k-savebar");

    // Removing, saving and discarding, with a change that waits.
    browser.post("/ui/reset/add_ssh_publickey", key).await;
    refused("/ui/api/remove_ssh_publickey", &[("name", "laptop")]).await;
    refused("/ui/api/cu_commit", &[]).await;
    refused("/ui/api/cu_cancel", &[]).await;
    let page = browser.get("/ui/reset").await;
    page.assert_has("<b>Not saved yet:</b> SSH keys.");
    page.assert_has("<b>laptop</b>");
    let another = browser.get("/ui/update_credentials").await;
    another.assert_has_not("<b>laptop</b>");

    // The Wi-Fi password and the profile are changed at once.
    refused("/ui/radius/generate", &[]).await;
    browser
        .get("/ui/radius")
        .await
        .assert_has("No Wi-Fi password yet");
    let form = &[("display_name", "Someone else")];
    refused("/ui/api/user_settings/confirm_profile", form).await;
    let page = browser.get("/ui/profile").await;
    page.assert_has("see you as <b>guard_user</b>");

    // The same request from the page does change it.
    browser
        .post("/ui/api/user_settings/confirm_profile", form)
        .await;
    let page = browser.get("/ui/profile").await;
    page.assert_has("see you as <b>Someone else</b>");
}

/// Does the answer set this cookie, with the limits that it needs?
fn remembers(answer: &Answer, name: &str) -> bool {
    answer.headers.get_all(SET_COOKIE).iter().any(|cookie| {
        let cookie = cookie.to_str().unwrap_or_default();
        let is_set = cookie.starts_with(&format!("{name}=")) && !cookie.contains("Max-Age=0");
        if is_set {
            for limit in ["HttpOnly", "SameSite=Lax", "Path=/ui", "Max-Age="] {
                assert!(cookie.contains(limit), "{limit}: {cookie}");
            }
        }
        is_set
    })
}

/// The switch in the profile.
fn tips_are_on(profile: &Answer) -> bool {
    let (_, switch) = profile
        .html
        .split_once(r#"id="tips-on""#)
        .expect("No switch in the profile");
    let (switch, _) = switch.split_once('>').expect("No end of the switch");
    switch.contains(" checked")
}

/// The title of a message of the guide. The note after turning it off has none.
const TIP: &str = r#"id="guide-tip-title""#;

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_guide_choice_belongs_to_the_person(rsclient: &KubidmClient) {
    for id in ["guide_user", "guide_other"] {
        create_person(rsclient, id, Some(PASSWORD)).await;
    }
    // An ordinary session is enough.
    let browser = Browser::signed_in(rsclient, "guide_user", PASSWORD, false).await;
    let page = browser.get("/ui/profile").await;
    page.assert_has(TIP);
    assert!(tips_are_on(&page));

    // Not from another site.
    let off = [("tips", "off"), ("moment", "profile-locked")];
    let refused = browser.post_plain("/ui/api/guide", &off).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert!(tips_are_on(&browser.get("/ui/profile").await));

    // The server writes the new session a moment after signing in. Until then only a cookie can
    // remember the choice.
    let mut attempts = 0;
    let answer = loop {
        let answer = browser.post("/ui/api/guide", &off).await;
        if !remembers(&answer, "kubidm-guide") {
            break answer;
        }
        attempts += 1;
        assert!(attempts < 50, "The choice is not stored on the account");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    assert_eq!(answer.status, StatusCode::OK);
    answer.assert_has("You can turn them back on in your profile.");
    answer.assert_has_not(TIP);
    assert!(!tips_are_on(&answer));

    // Everywhere, for this person.
    let elsewhere = Browser::signed_in(rsclient, "guide_user", PASSWORD, false).await;
    for browser in [&browser, &elsewhere] {
        let page = browser.get("/ui/profile").await;
        page.assert_has_not(TIP);
        assert!(!tips_are_on(&page));
    }
    // Not for somebody else in the same browser.
    let other = Browser {
        client: browser.client.clone(),
        ..Browser::signed_in(rsclient, "guide_other", PASSWORD, false).await
    };
    let page = other.get("/ui/profile").await;
    page.assert_has(TIP);
    assert!(tips_are_on(&page));

    // On again, with the switch.
    let on = [
        ("switch", "true"),
        ("tips", "on"),
        ("moment", "profile-locked"),
    ];
    let answer = browser.post("/ui/api/guide", &on).await;
    answer.assert_has(TIP);
    assert!(tips_are_on(&answer));
    elsewhere.get("/ui/profile").await.assert_has(TIP);

    // Nobody is signed in, and it is not a reset link.
    let answer = Browser::new(rsclient).post("/ui/api/guide", &off).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

/// The admin has no place for the choice on the account.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_guide_choice_stays_in_the_browser(rsclient: &KubidmClient) {
    let browser = Browser::signed_in(rsclient, ADMIN_TEST_USER, ADMIN_TEST_PASSWORD, false).await;
    for tips in ["off", "on"] {
        let form = [("tips", tips), ("moment", "add-app")];
        let answer = browser.post("/ui/api/guide", &form).await;
        assert_eq!(answer.status, StatusCode::OK);
        assert!(remembers(&answer, "kubidm-guide"));
        assert_eq!(answer.html.contains(TIP), tips == "on");
    }
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_guide_choice_behind_a_reset_link(rsclient: &KubidmClient) {
    create_person(rsclient, "guide_link", Some(PASSWORD)).await;
    create_person(rsclient, "guide_helper", Some(PASSWORD)).await;
    let link = reset_code(rsclient, "guide_link").await;

    // Opened while somebody else is signed in, for example at a help desk.
    let browser = Browser::signed_in(rsclient, "guide_helper", PASSWORD, false).await;
    let page = browser.get(&format!("/ui/reset?token={link}")).await;
    page.assert_has(TIP);
    page.assert_has(r#"<input type="hidden" name="link" value="true" />"#);

    let off = [("link", "true"), ("tips", "off"), ("moment", "nothing-yet")];
    let answer = browser.post("/ui/api/guide", &off).await;
    answer.assert_has("Tips are off for reset links in this browser.");
    assert!(remembers(&answer, "kubidm-guide-link"));
    assert!(!remembers(&answer, "kubidm-guide"));
    browser.get("/ui/reset").await.assert_has_not(TIP);
    browser
        .post("/ui/reset/change_password", &[])
        .await
        .assert_has_not(TIP);

    // The one who is signed in did not choose anything, and nor did the owner of the link.
    assert!(tips_are_on(&browser.get("/ui/profile").await));
    let owner = Browser::signed_in(rsclient, "guide_link", PASSWORD, false).await;
    assert!(tips_are_on(&owner.get("/ui/profile").await));

    // Back again.
    let on = [("link", "true"), ("tips", "on"), ("moment", "nothing-yet")];
    let answer = browser.post("/ui/api/guide", &on).await;
    answer.assert_has(TIP);
    browser.get("/ui/reset").await.assert_has(TIP);
}
