//! Kubidm: the credential status endpoint, and the auto-save of the web UI credential
//! reset (`/ui/reset`), driven with plain HTTP requests like a browser running htmx.

use base64::{engine::general_purpose, Engine as _};
use kubidm_client::{KubidmClient, StatusCode};
use kubidm_proto::internal::{CURegState, CredentialStatus, COOKIE_CU_SESSION_TOKEN};
use kubidm_proto::webauthn::CreationChallengeResponse;
use kubidmd_core::config::ServerRole;
use kubidmd_testkit::{
    setup_account_passkey, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD,
    IDM_ADMIN_TEST_USER,
};
use webauthn_authenticator_rs::{
    softpasskey::SoftPasskey,
    softtoken::{self, SoftToken},
    WebauthnAuthenticator,
};
use webauthn_rs::prelude::AttestationCaListBuilder;

const FIRST_PASSWORD: &str = "eicieY7ahchaoCh0ahhohs7zeeg8eeTh";
const SECOND_PASSWORD: &str = "Quu0ohsh8aeJ5ievohTh4phu3eef6aeg";
const SSH_PUBLIC_KEY: &str = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBENubZikrb8hu+HeVRdZ0pp/VAk2qv4JDbuJhvD0yNdWDL2e3cBbERiDeNPkWx58Q4rVnxkbV1fa8E2waRtT91wAAAAEc3NoOg== testuser@fidokey";

async fn login_idm_admin(rsclient: &KubidmClient) {
    let res = rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());
}

async fn create_person(rsclient: &KubidmClient, name: &str) {
    login_idm_admin(rsclient).await;
    rsclient
        .idm_person_account_create(name, name)
        .await
        .expect("Failed to create the person");
}

async fn credential_status(rsclient: &KubidmClient, name: &str) -> CredentialStatus {
    login_idm_admin(rsclient).await;
    rsclient
        .idm_person_account_get_credential_status(name)
        .await
        .expect("Failed to get the credential status")
}

/// Kubidm: `GET /v1/person/{id}/_credential/_status` lists passkeys and attested passkeys,
/// not only the primary credential.
#[kubidmd_testkit::test]
async fn test_credential_status_lists_passkeys(rsclient: &KubidmClient) {
    // A person with only a passkey.
    create_person(rsclient, "status_passkey").await;
    let status = credential_status(rsclient, "status_passkey").await;
    assert!(!status.has_credentials(), "{status:?}");

    let _passkey = setup_account_passkey(rsclient, "status_passkey").await;
    let status = credential_status(rsclient, "status_passkey").await;
    assert!(status.creds.is_empty(), "{status:?}");
    assert_eq!(status.passkeys.len(), 1, "{status:?}");
    assert_eq!(status.passkeys[0].tag, "Soft Passkey");
    assert!(status.attested_passkeys.is_empty(), "{status:?}");
    assert!(status.has_credentials());
    assert!(status.to_string().contains("passkey: Soft Passkey"));

    // A person with only an attested passkey: an account policy requires attestation by
    // the soft token's CA.
    let (soft_token, ca_root) = SoftToken::new(true).expect("Failed to create a soft token");
    let mut soft_token = soft_token;
    let mut att_ca_builder = AttestationCaListBuilder::new();
    att_ca_builder
        .insert_device_x509(
            ca_root,
            softtoken::AAGUID,
            "softtoken".to_string(),
            Default::default(),
        )
        .expect("Failed to build the attestation CA list");
    let att_ca_list =
        serde_json::to_string(&att_ca_builder.build()).expect("Failed to encode the CA list");

    create_person(rsclient, "status_attested").await;
    rsclient
        .idm_group_create("status_attested_policy", None)
        .await
        .expect("Failed to create the policy group");
    rsclient
        .idm_group_add_members("status_attested_policy", &["status_attested"])
        .await
        .expect("Failed to add the person to the policy group");
    let res = rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await;
    assert!(res.is_ok());
    rsclient
        .group_account_policy_enable("status_attested_policy")
        .await
        .expect("Failed to enable the account policy");
    rsclient
        .group_account_policy_webauthn_attestation_set("status_attested_policy", &att_ca_list)
        .await
        .expect("Failed to set the attestation CA list");

    login_idm_admin(rsclient).await;
    let intent_token = rsclient
        .idm_person_account_credential_update_intent("status_attested", Some(300))
        .await
        .expect("Failed to create an intent token");
    let cu_client = rsclient
        .new_session()
        .expect("Failed to create a client session");
    let (session_token, _status) = cu_client
        .idm_account_credential_update_exchange(intent_token.token)
        .await
        .expect("Failed to exchange the intent token");
    let status = cu_client
        .idm_account_credential_update_attested_passkey_init(&session_token)
        .await
        .expect("Failed to begin the attested passkey registration");
    let CURegState::AttestedPasskey(challenge) = status.mfaregstate else {
        panic!("expected an attested passkey challenge");
    };
    let registration = soft_token
        .do_registration(cu_client.get_origin().clone(), challenge)
        .expect("Failed to register the soft token");
    let status = cu_client
        .idm_account_credential_update_attested_passkey_finish(
            &session_token,
            "Soft Token".to_string(),
            registration,
        )
        .await
        .expect("Failed to finish the attested passkey registration");
    assert!(status.can_commit, "{status:?}");
    cu_client
        .idm_account_credential_update_commit(&session_token)
        .await
        .expect("Failed to commit the credential update");

    let status = credential_status(rsclient, "status_attested").await;
    assert!(status.creds.is_empty(), "{status:?}");
    assert!(status.passkeys.is_empty(), "{status:?}");
    assert_eq!(status.attested_passkeys.len(), 1, "{status:?}");
    assert_eq!(status.attested_passkeys[0].tag, "Soft Token");
    assert!(status.has_credentials());
    assert!(status.to_string().contains("attested passkey: Soft Token"));
}

/// A browser like client in a credential reset session of the web UI.
struct ResetBrowser {
    client: reqwest::Client,
    origin: url::Url,
}

impl ResetBrowser {
    /// Open `/ui/reset` with a new intent token for `name`, which starts the session.
    async fn start(rsclient: &KubidmClient, name: &str) -> Self {
        login_idm_admin(rsclient).await;
        let intent_token = rsclient
            .idm_person_account_credential_update_intent(name, Some(300))
            .await
            .expect("Failed to create an intent token");

        let client = reqwest::Client::builder()
            .cookie_store(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .expect("Failed to create client.");
        let browser = ResetBrowser {
            client,
            origin: rsclient.get_origin().clone(),
        };

        let response = browser
            .client
            .get(rsclient.make_url("/ui/reset"))
            .query(&[("token", intent_token.token.as_str())])
            .send()
            .await
            .expect("Failed to open the reset page");
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            set_cookie(&response, COOKIE_CU_SESSION_TOKEN).is_some(),
            "the reset page must start a session"
        );
        browser
    }

    async fn post(&self, path: &str, form: &[(&str, &str)]) -> reqwest::Response {
        let url = self.origin.join(path).expect("Invalid url");
        self.client
            .post(url)
            .header("HX-Request", "true")
            .form(form)
            .send()
            .await
            .expect("Failed to send the request")
    }

    async fn add_password(&self, password: &str) -> reqwest::Response {
        self.post(
            "/ui/reset/add_password",
            &[("new_password", password), ("new_password_check", password)],
        )
        .await
    }

    async fn add_ssh_key(&self) -> reqwest::Response {
        self.post(
            "/ui/reset/add_ssh_publickey",
            &[("title", "laptop"), ("key", SSH_PUBLIC_KEY)],
        )
        .await
    }

    /// Enrol a new soft passkey through the reset UI. Returns the response of the finish
    /// step.
    async fn add_passkey(&self, label: &str) -> reqwest::Response {
        let response = self
            .post("/ui/reset/add_passkey", &[("class", "Any")])
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.text().await.expect("Failed to read the partial");
        let challenge = attribute_value(&body, "data-challenge")
            .expect("the add passkey partial has no challenge");
        let challenge = general_purpose::STANDARD
            .decode(challenge)
            .expect("Invalid challenge encoding");
        let challenge: CreationChallengeResponse =
            serde_json::from_slice(&challenge).expect("Invalid challenge");

        let mut passkey = SoftPasskey::new(true);
        let registration = passkey
            .do_registration(self.origin.clone(), challenge)
            .expect("Failed to register the soft passkey");
        let creation_data =
            serde_json::to_string(&registration).expect("Failed to encode the registration");

        self.post(
            "/ui/api/finish_passkey",
            &[
                ("name", label),
                ("class", "Any"),
                ("creationData", creation_data.as_str()),
            ],
        )
        .await
    }
}

/// The `Set-Cookie` header of `response` for the cookie `name`.
fn set_cookie(response: &reqwest::Response, name: &str) -> Option<String> {
    response
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|hv| hv.to_str().ok())
        .find(|cookie| cookie.starts_with(&format!("{name}=")))
        .map(str::to_string)
}

/// The value of the html attribute `name` in `body`, unescaped.
fn attribute_value(body: &str, name: &str) -> Option<String> {
    let start = body.find(&format!("{name}=\""))? + name.len() + 2;
    let end = body[start..].find('"')? + start;
    Some(
        body[start..end]
            .replace("&#x2f;", "/")
            .replace("&#x2F;", "/")
            .replace("&#47;", "/")
            .replace("&#43;", "+")
            .replace("&#x2b;", "+")
            .replace("&#61;", "=")
            .replace("&#x3d;", "=")
            .replace("&amp;", "&"),
    )
}

/// The response ended the reset session after saving: htmx is sent elsewhere and the
/// session cookie is removed.
fn assert_session_ended(response: &reqwest::Response) {
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers().contains_key("HX-Location"),
        "expected the session to end, got {:?}",
        response.headers()
    );
    let cookie =
        set_cookie(response, COOKIE_CU_SESSION_TOKEN).expect("the session cookie must be removed");
    assert!(
        cookie.contains("Max-Age=0") || cookie.contains("Expires=Thu, 01 Jan 1970"),
        "the session cookie must be removed, got {cookie}"
    );
}

/// The response kept the reset session open, with the change pending.
fn assert_session_pending(response: &reqwest::Response) {
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        !response.headers().contains_key("HX-Location"),
        "expected the change to stay pending, got {:?}",
        response.headers()
    );
    assert!(set_cookie(response, COOKIE_CU_SESSION_TOKEN).is_none());
}

async fn assert_password_login(rsclient: &KubidmClient, name: &str, password: &str, ok: bool) {
    let client = rsclient
        .new_session()
        .expect("Failed to create a client session");
    assert_eq!(
        client.auth_simple_password(name, password).await.is_ok(),
        ok,
        "login of {name} with password {password}"
    );
}

/// Kubidm: the first password set in the reset UI is saved at once and ends the session.
/// A second password, on an account that has one, stays pending until saved.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_reset_ui_first_password_auto_saves(rsclient: &KubidmClient) {
    create_person(rsclient, "reset_pw_user").await;

    let browser = ResetBrowser::start(rsclient, "reset_pw_user").await;
    let response = browser.add_password(FIRST_PASSWORD).await;
    assert_session_ended(&response);

    let status = credential_status(rsclient, "reset_pw_user").await;
    assert_eq!(status.creds.len(), 1, "{status:?}");
    assert_password_login(rsclient, "reset_pw_user", FIRST_PASSWORD, true).await;

    // A second credential: the change stays pending.
    let browser = ResetBrowser::start(rsclient, "reset_pw_user").await;
    let response = browser.add_password(SECOND_PASSWORD).await;
    assert_session_pending(&response);
    assert_password_login(rsclient, "reset_pw_user", FIRST_PASSWORD, true).await;
    assert_password_login(rsclient, "reset_pw_user", SECOND_PASSWORD, false).await;

    // Saving it commits it.
    let response = browser.post("/ui/api/cu_commit", &[]).await;
    assert!(response.headers().contains_key("HX-Location"));
    assert_password_login(rsclient, "reset_pw_user", SECOND_PASSWORD, true).await;
}

/// Kubidm: the first passkey enrolled in the reset UI is saved at once and ends the
/// session. A passkey added on its own to an account that has credentials is saved too.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_reset_ui_passkey_auto_saves(rsclient: &KubidmClient) {
    create_person(rsclient, "reset_pk_user").await;

    let browser = ResetBrowser::start(rsclient, "reset_pk_user").await;
    let response = browser.add_passkey("first").await;
    assert_session_ended(&response);

    let status = credential_status(rsclient, "reset_pk_user").await;
    assert_eq!(status.passkeys.len(), 1, "{status:?}");

    let browser = ResetBrowser::start(rsclient, "reset_pk_user").await;
    let response = browser.add_passkey("second").await;
    assert_session_ended(&response);

    let status = credential_status(rsclient, "reset_pk_user").await;
    assert_eq!(status.passkeys.len(), 2, "{status:?}");
}

/// Kubidm: an unrelated pending edit (an ssh key) is never saved silently: adding the
/// first password or a passkey then keeps everything pending.
#[kubidmd_testkit::test(role = ServerRole::WriteReplica)]
async fn test_reset_ui_pending_edits_block_auto_save(rsclient: &KubidmClient) {
    create_person(rsclient, "reset_ssh_user").await;
    // The reset session may edit ssh keys of posix accounts.
    rsclient
        .idm_person_account_unix_extend("reset_ssh_user", None, None)
        .await
        .expect("Failed to make the person posix");

    let browser = ResetBrowser::start(rsclient, "reset_ssh_user").await;
    let response = browser.add_ssh_key().await;
    assert_session_pending(&response);

    let response = browser.add_password(FIRST_PASSWORD).await;
    assert_session_pending(&response);

    let response = browser.add_passkey("blocked").await;
    assert_session_pending(&response);

    // Nothing was saved.
    let status = credential_status(rsclient, "reset_ssh_user").await;
    assert!(!status.has_credentials(), "{status:?}");
    assert_password_login(rsclient, "reset_ssh_user", FIRST_PASSWORD, false).await;

    // Saving commits all of it.
    let response = browser.post("/ui/api/cu_commit", &[]).await;
    assert!(response.headers().contains_key("HX-Location"));
    let status = credential_status(rsclient, "reset_ssh_user").await;
    assert_eq!(status.creds.len(), 1, "{status:?}");
    assert_eq!(status.passkeys.len(), 1, "{status:?}");
    assert_password_login(rsclient, "reset_ssh_user", FIRST_PASSWORD, true).await;
}
