//! Cross-distribution credential continuity probe. Run only on an isolated CI fixture.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{self, BufRead, Write};

use base64::{engine::general_purpose, Engine as _};
use kubidm_client::{KubidmClient, KubidmClientBuilder, StatusCode};
use kubidm_proto::{
    constants::uri::{
        OAUTH2_AUTHORISE, OAUTH2_AUTHORISE_PERMIT, OAUTH2_TOKEN_ENDPOINT,
        OAUTH2_TOKEN_INTROSPECT_ENDPOINT,
    },
    internal::CURegState,
    oauth2::{
        AccessTokenIntrospectRequest, AccessTokenIntrospectResponse, AccessTokenRequest,
        AccessTokenResponse, AuthorisationResponse, ClientPostAuth, GrantTypeReq,
    },
};
use kubidmd_lib::idm::oauth2::PkceS256Secret;
use url::Url;
use webauthn_authenticator_rs::{softpasskey::SoftPasskey, WebauthnAuthenticator};

const USER: &str = "compat-passkey";
const CLIENT: &str = "compat-oauth";
const REDIRECT: &str = "https://localhost:10443/callback";
const ORIGIN: &str = "https://localhost:8443";

fn client(ca: &str) -> KubidmClient {
    KubidmClientBuilder::new()
        .address(ORIGIN.to_string())
        .add_root_certificate_filepath(ca)
        .expect("read test CA")
        .request_timeout(30)
        .build()
        .expect("build client")
}

async fn passkey_login(client: &KubidmClient, authenticator: &mut SoftPasskey) {
    let challenge = client
        .auth_passkey_begin(USER)
        .await
        .expect("begin passkey login");
    let response = authenticator
        .do_authentication(client.get_origin().clone(), challenge)
        .expect("sign passkey challenge");
    client
        .auth_passkey_complete(Box::new(response))
        .await
        .expect("authenticate existing passkey");
    client.auth_valid().await.expect("passkey session valid");
}

async fn issue(
    http: &reqwest::Client,
    client: &KubidmClient,
    user_token: &str,
    secret: &str,
) -> AccessTokenResponse {
    let pkce = PkceS256Secret::default();
    let challenge = general_purpose::URL_SAFE_NO_PAD.encode(pkce.to_challenge());
    let response = http
        .get(client.make_url(OAUTH2_AUTHORISE))
        .bearer_auth(user_token)
        .query(&[
            ("response_type", "code"),
            ("client_id", CLIENT),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("redirect_uri", REDIRECT),
            ("scope", "openid"),
        ])
        .send()
        .await
        .expect("authorize");
    assert_eq!(response.status(), StatusCode::OK);
    let AuthorisationResponse::ConsentRequested { consent_token, .. } =
        response.json().await.expect("decode consent")
    else {
        panic!("expected first-time consent");
    };
    let response = http
        .get(client.make_url(OAUTH2_AUTHORISE_PERMIT))
        .bearer_auth(user_token)
        .query(&[("token", consent_token)])
        .send()
        .await
        .expect("permit consent");
    assert_eq!(response.status(), StatusCode::FOUND);
    let redirect = Url::parse(
        response
            .headers()
            .get("Location")
            .expect("redirect")
            .to_str()
            .expect("location"),
    )
    .expect("parse redirect");
    let code = redirect
        .query_pairs()
        .find(|(key, _)| key == "code")
        .expect("authorization code")
        .1
        .into_owned();
    let request: AccessTokenRequest = GrantTypeReq::AuthorizationCode {
        code,
        redirect_uri: Url::parse(REDIRECT).expect("redirect"),
        code_verifier: Some(pkce.to_verifier()),
    }
    .into();
    http.post(client.make_url(OAUTH2_TOKEN_ENDPOINT))
        .basic_auth(CLIENT, Some(secret))
        .form(&request)
        .send()
        .await
        .expect("exchange code")
        .error_for_status()
        .expect("token response")
        .json()
        .await
        .expect("decode tokens")
}

async fn introspect(http: &reqwest::Client, client: &KubidmClient, secret: &str, access: &str) {
    let request = AccessTokenIntrospectRequest {
        token: access.to_string(),
        token_type_hint: None,
        client_post_auth: ClientPostAuth::default(),
    };
    let result: AccessTokenIntrospectResponse = http
        .post(client.make_url(OAUTH2_TOKEN_INTROSPECT_ENDPOINT))
        .basic_auth(CLIENT, Some(secret))
        .form(&request)
        .send()
        .await
        .expect("introspect")
        .error_for_status()
        .expect("introspection response")
        .json()
        .await
        .expect("decode introspection");
    assert!(result.active, "existing access token is not active");
    assert_eq!(result.client_id.as_deref(), Some(CLIENT));
    assert!(result.scope.contains("openid"));
}

async fn refresh(
    http: &reqwest::Client,
    client: &KubidmClient,
    secret: &str,
    refresh_token: &str,
) -> AccessTokenResponse {
    let request: AccessTokenRequest = GrantTypeReq::RefreshToken {
        refresh_token: refresh_token.to_string(),
        scope: None,
    }
    .into();
    http.post(client.make_url(OAUTH2_TOKEN_ENDPOINT))
        .basic_auth(CLIENT, Some(secret))
        .form(&request)
        .send()
        .await
        .expect("refresh")
        .error_for_status()
        .expect("original refresh token accepted")
        .json()
        .await
        .expect("decode refreshed tokens")
}

fn ready() {
    println!("ok");
    io::stdout().flush().expect("flush status");
}

// Retain the authenticator and bearer tokens in this process only. The server
// is stopped and replaced by the shell harness between commands.
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let ca = std::env::var("COMPAT_CA").expect("CA path");
    let admin_password = std::env::var("COMPAT_PASSWORD").expect("test password");
    let admin = client(&ca);
    admin
        .auth_simple_password("idm_admin", &admin_password)
        .await
        .expect("authenticate on source");
    admin
        .idm_person_account_create(USER, "Compatibility Passkey")
        .await
        .expect("create passkey account");
    admin
        .idm_group_add_members("compat-group", &[USER])
        .await
        .expect("grant OAuth scopes");
    admin
        .idm_oauth2_client_add_origin(CLIENT, &Url::parse(REDIRECT).expect("redirect"))
        .await
        .expect("register redirect");
    let secret = admin
        .idm_oauth2_rs_get_basic_secret(CLIENT)
        .await
        .expect("get secret")
        .expect("configured secret");
    let intent = admin
        .idm_person_account_credential_update_intent(USER, Some(0))
        .await
        .expect("credential update intent");
    let source = client(&ca);
    let (session, _) = source
        .idm_account_credential_update_exchange(intent.token)
        .await
        .expect("exchange intent");
    let status = source
        .idm_account_credential_update_passkey_init(&session)
        .await
        .expect("passkey init");
    let CURegState::Passkey(challenge) = status.mfaregstate else {
        panic!("expected registration challenge");
    };
    let mut authenticator = SoftPasskey::new(true);
    let response = authenticator
        .do_registration(source.get_origin().clone(), challenge)
        .expect("register passkey");
    source
        .idm_account_credential_update_passkey_finish(&session, "compat".to_string(), response)
        .await
        .expect("finish registration");
    source
        .idm_account_credential_update_commit(&session)
        .await
        .expect("commit credential");
    passkey_login(&source, &mut authenticator).await;
    let original_uat = source.get_token().await.expect("source session token");
    let http = reqwest::Client::builder()
        .add_root_certificate(
            reqwest::Certificate::from_pem(&std::fs::read(&ca).expect("read CA"))
                .expect("parse CA"),
        )
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .expect("HTTP client");
    let original = issue(&http, &source, &original_uat, &secret).await;
    introspect(&http, &source, &secret, &original.access_token).await;
    assert!(original.refresh_token.is_some());
    let mut current: Option<AccessTokenResponse> = None;
    ready();

    for command in io::stdin().lock().lines() {
        let command = command.expect("read command");
        if command == "exit" {
            return;
        }
        let target = client(&ca);
        target.set_token(original_uat.clone()).await;
        target
            .auth_valid()
            .await
            .expect("upstream login session survives migration");
        passkey_login(&target, &mut authenticator).await;
        let prior = match command.as_str() {
            "copied" | "restored" | "untainted" => &original,
            "restarted" | "roundtrip" | "rejected" => current.as_ref().expect("prior tokens"),
            _ => panic!("unknown compatibility test command"),
        };
        introspect(&http, &target, &secret, &prior.access_token).await;
        let next = refresh(
            &http,
            &target,
            &secret,
            prior.refresh_token.as_deref().expect("refresh token"),
        )
        .await;
        introspect(&http, &target, &secret, &next.access_token).await;
        current = Some(next);
        ready();
    }
}
