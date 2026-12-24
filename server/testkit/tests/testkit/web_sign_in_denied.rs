//! Kubidm: what the web interface tells someone whom a sign-in policy stops, used like a browser
//! without scripts does.

use super::web_signin::{as_posted, Browser, Page};
use kubidm_client::KubidmClient;
use kubidm_proto::{
    constants::{
        ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM, ATTR_SIGN_IN_POLICY_MAX_AUTH_AGE,
        ATTR_SIGN_IN_POLICY_REPORT_ONLY, ATTR_SIGN_IN_POLICY_SOURCE_CIDR,
        ATTR_SIGN_IN_POLICY_TIME_WINDOW,
    },
    internal::CURegState,
};
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER};
use std::time::{Duration, SystemTime};
use url::Url;
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

const USER: &str = "ines.varga";
const PASSWORD: &str = "eicieY7ahchaoCh0ahhohs7zeeg8eeTh";
const PERSONS: &str = "idm_all_persons";
const POLICY: &str = "vault_rules";
const OTHER_POLICY: &str = "vault_strength";
const APP: &str = "/ui/oauth2?client_id=vault&response_type=code&redirect_uri=https%3A%2F%2Fvault.example.com%2Fcb&scope=openid&state=st%26te&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
const RESUME: &str = "/ui/oauth2/resume";

const CONSENT: &str = " wants to know who you are</h1>";
const NOT_FROM_HERE: &str = "You can&#39;t open this app from this network</h1>";
const NOT_NOW: &str = "You can&#39;t open this app at this time</h1>";
const NEEDS_PASSKEY: &str = "This app needs a passkey</h1>";
const ASKS_FOR_PASSKEY: &str = "You are signed in, but this app needs a passkey.";
const PASSKEY_BUTTON: &str = r#"name="mech" value="passkey""#;

/// A time window that is three days away.
pub(super) fn closed_now() -> String {
    const DAYS: [&str; 7] = ["thu", "fri", "sat", "sun", "mon", "tue", "wed"];
    let days = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("Invalid time")
        .as_secs()
        / 86_400;
    // 1970-01-01 was a Thursday.
    let day = DAYS
        .iter()
        .cycle()
        .nth(usize::try_from(days % 7).expect("A small number") + 3)
        .expect("It has no end");
    format!("{day} 03:17-04:23")
}

/// An application, and a person with a password and a passkey who may use it.
async fn setup(rsclient: &KubidmClient) -> SoftPasskey {
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to log in");
    rsclient
        .group_account_policy_credential_type_minimum_set(PERSONS, "any")
        .await
        .expect("Failed to allow passwords");
    rsclient
        .idm_person_account_create(USER, "Ines Varga")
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

    rsclient
        .idm_oauth2_rs_public_create("vault", "Vault", "https://vault.example.com")
        .await
        .expect("Failed to create the application");
    rsclient
        .idm_oauth2_client_add_origin(
            "vault",
            &Url::parse("https://vault.example.com/cb").expect("Invalid url"),
        )
        .await
        .expect("Failed to add the redirect uri");
    allow_scopes(rsclient).await;
    create_policy(rsclient, POLICY).await;
    passkey
}

async fn allow_scopes(rsclient: &KubidmClient) {
    rsclient
        .idm_oauth2_rs_update_scope_map("vault", PERSONS, vec!["openid"])
        .await
        .expect("Failed to set the scopes");
}

async fn create_policy(rsclient: &KubidmClient, name: &str) {
    rsclient
        .idm_sign_in_policy_create(name, None, &["vault"])
        .await
        .expect("Failed to create the policy");
}

async fn set(rsclient: &KubidmClient, policy: &str, attr: &str, values: &[&str]) {
    rsclient
        .idm_sign_in_policy_set_attr(policy, attr, values)
        .await
        .expect("Failed to change the policy");
}

/// Sign in with the password, and go where the page leads.
async fn use_password(browser: &Browser) -> Page {
    browser.post("/ui/login/begin", &[("username", USER)]).await;
    browser
        .post("/ui/login/mech_choose", &[("mech", "password")])
        .await;
    browser
        .post("/ui/login/pw", &[("password", PASSWORD)])
        .await
}

async fn signed_in(rsclient: &KubidmClient) -> Browser {
    let browser = Browser::new(rsclient);
    let page = use_password(&browser).await;
    assert_eq!(page.location(), Some("/ui/apps"), "{}", page.html);
    browser
}

/// Where the button leads that asks for the application again.
fn again(page: &Page) -> String {
    let (_, link) = page
        .html
        .split_once(r#"<a class="btn btn-primary" href=""#)
        .unwrap_or_else(|| panic!("No button: {}", page.html));
    let (link, _) = link.split_once('"').expect("Broken page");
    link.replace("&#38;", "&")
}

/// Open the application. The server records a session a moment after the sign-in, and until then
/// the page asks to try again.
async fn open(browser: &Browser, path: &str) -> Page {
    let mut page = browser.get(path).await;
    for _ in 0..50 {
        if !page.has("We are still finishing your sign-in</h1>") {
            break;
        }
        assert!(page.has("Try again</a>"));
        assert!(!page.has("give support this ID"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        page = browser.get(&again(&page)).await;
    }
    page
}

/// The page is for the person alone: it goes nowhere else and has no details of a policy.
fn assert_keeps_details(page: &Page) {
    assert_eq!(page.location(), None);
    let headers = page
        .headers
        .iter()
        .map(|(name, value)| format!("{name}: {}\n", String::from_utf8_lossy(value.as_bytes())))
        .collect::<String>();
    for detail in [
        POLICY,
        OTHER_POLICY,
        "192.0.2",
        "03:17",
        "source_cidr",
        "time_window",
        "credential_type_minimum",
    ] {
        assert!(!page.has(detail), "{detail}: {}", page.html);
        assert!(!headers.contains(detail), "{detail}: {headers}");
    }
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_sign_in_denied_says_why(rsclient: &KubidmClient) {
    setup(rsclient).await;
    let browser = signed_in(rsclient).await;

    let page = open(&browser, APP).await;
    assert!(page.has(CONSENT), "{}", page.html);

    set(
        rsclient,
        POLICY,
        ATTR_SIGN_IN_POLICY_SOURCE_CIDR,
        &["192.0.2.0/24"],
    )
    .await;
    let page = open(&browser, APP).await;
    assert!(page.has(NOT_FROM_HERE), "{}", page.html);
    assert!(page.has("give support this ID"));
    assert_keeps_details(&page);
    // The button asks for the same again.
    let page = open(&browser, &again(&page)).await;
    assert!(page.has(NOT_FROM_HERE), "{}", page.html);

    // More than one policy, and more than one reason: always the same one is told.
    create_policy(rsclient, OTHER_POLICY).await;
    set(
        rsclient,
        OTHER_POLICY,
        ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM,
        &["passkey"],
    )
    .await;
    let page = open(&browser, APP).await;
    assert!(page.has(NOT_FROM_HERE), "{}", page.html);
    set(
        rsclient,
        POLICY,
        ATTR_SIGN_IN_POLICY_TIME_WINDOW,
        &[&closed_now()],
    )
    .await;
    let page = open(&browser, APP).await;
    assert!(page.has(NOT_NOW), "{}", page.html);
    assert_keeps_details(&page);

    // A policy that only reports has no part in the page.
    set(rsclient, POLICY, ATTR_SIGN_IN_POLICY_REPORT_ONLY, &["true"]).await;
    let page = open(&browser, APP).await;
    assert!(page.has(ASKS_FOR_PASSKEY), "{}", page.html);
    assert_keeps_details(&page);
    set(
        rsclient,
        OTHER_POLICY,
        ATTR_SIGN_IN_POLICY_REPORT_ONLY,
        &["true"],
    )
    .await;
    let page = open(&browser, APP).await;
    assert!(page.has(CONSENT), "{}", page.html);

    // Without the scopes it is not about the policies, whatever they say.
    set(rsclient, POLICY, ATTR_SIGN_IN_POLICY_REPORT_ONLY, &[]).await;
    rsclient
        .idm_oauth2_rs_delete_scope_map("vault", PERSONS)
        .await
        .expect("Failed to delete the scopes");
    let page = open(&browser, APP).await;
    assert!(page.has("You can&#39;t open this app</h1>"));
    assert!(page.has("Your account may not use this app."));
    allow_scopes(rsclient).await;
    let page = open(&browser, APP).await;
    assert!(page.has(NOT_NOW), "{}", page.html);

    // Someone who is not signed in learns nothing.
    let page = open(&Browser::new(rsclient), APP).await;
    assert!(page.has("Sign in to continue to "), "{}", page.html);
    assert!(!page.has("You are signed in"));
    assert!(!page.has(PASSKEY_BUTTON));
    assert_keeps_details(&page);
}

#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_web_sign_in_with_a_passkey_for_a_policy(rsclient: &KubidmClient) {
    let mut passkey = setup(rsclient).await;
    set(
        rsclient,
        POLICY,
        ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM,
        &["passkey"],
    )
    .await;

    // The page says why, knows who it is and leads straight to the passkey.
    let browser = signed_in(rsclient).await;
    let page = open(&browser, APP).await;
    assert!(page.has("Sign in to continue to "), "{}", page.html);
    assert!(page.has(ASKS_FOR_PASSKEY), "{}", page.html);
    assert!(page.has(&format!(r#"value="{USER}""#)));
    assert!(page.has(PASSKEY_BUTTON));
    assert!(page.has("No passkey yet?"));
    let page = browser
        .post(
            "/ui/login/begin",
            &[("username", USER), ("mech", "passkey")],
        )
        .await;
    assert!(
        page.has("Confirm with your passkey that you are "),
        "{}",
        page.html
    );
    let assertion = passkey
        .do_authentication(browser.origin.clone(), page.challenge())
        .expect("Failed to use the passkey");
    let page = browser
        .post("/ui/login/passkey", &[("cred", &as_posted(&assertion))])
        .await;
    assert_eq!(page.location(), Some(RESUME), "{}", page.html);
    let page = open(&browser, RESUME).await;
    assert!(page.has(CONSENT), "{}", page.html);

    // The password again: it says what is missing, how to get it, and lets them try again.
    let browser = signed_in(rsclient).await;
    let page = open(&browser, APP).await;
    assert!(page.has(ASKS_FOR_PASSKEY), "{}", page.html);
    let page = use_password(&browser).await;
    assert_eq!(page.location(), Some(RESUME), "{}", page.html);
    // The strength of the new session is known once it is recorded.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let page = browser.get(RESUME).await;
    assert!(page.has(NEEDS_PASSKEY), "{}", page.html);
    assert!(page.has("Add a passkey</a>"));
    assert_keeps_details(&page);
    let page = open(&browser, &again(&page)).await;
    assert!(page.has(ASKS_FOR_PASSKEY), "{}", page.html);

    // An account without a passkey goes on with what it has.
    let page = Browser::new(rsclient)
        .post(
            "/ui/login/begin",
            &[("username", IDM_ADMIN_TEST_USER), ("mech", "passkey")],
        )
        .await;
    assert!(page.has("Now the password for "), "{}", page.html);

    // Too long ago.
    set(
        rsclient,
        POLICY,
        ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM,
        &[],
    )
    .await;
    set(rsclient, POLICY, ATTR_SIGN_IN_POLICY_MAX_AUTH_AGE, &["1"]).await;
    let browser = signed_in(rsclient).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let page = open(&browser, APP).await;
    assert!(page.has("Confirm that you are still "), "{}", page.html);
    assert!(page.has("This app needs a recent sign-in."));
}
