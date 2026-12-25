//! Cross-distribution credential continuity probe. Run only on an isolated CI fixture.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// The probe signs in with the real time, as a client does.
#![allow(clippy::disallowed_methods)]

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

mod directory;

use directory::{Directory, Passwords};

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

/// An OAuth2 client as the application sees it.
struct OAuthClient {
    id: String,
    /// None for a public client.
    secret: Option<String>,
    redirect: String,
    scope: String,
    pkce: bool,
}

async fn passkey_login(client: &KubidmClient, id: &str, authenticator: &mut SoftPasskey) {
    let challenge = client
        .auth_passkey_begin(id)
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

/// Ask for the right to write in a session, as the web UI does.
async fn passkey_reauth(client: &KubidmClient, authenticator: &mut SoftPasskey) {
    // The server stores a new session shortly after it answers the sign-in.
    let mut attempts = 0;
    let challenge = loop {
        match client.reauth_passkey_begin().await {
            Ok(challenge) => break challenge,
            Err(error) if attempts == 20 => panic!("begin passkey reauthentication: {error:?}"),
            Err(_) => attempts += 1,
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    let response = authenticator
        .do_authentication(client.get_origin().clone(), challenge)
        .expect("sign passkey challenge");
    client
        .reauth_passkey_complete(Box::new(response))
        .await
        .expect("reauthenticate with passkey");
}

async fn register_passkey(
    admin: &KubidmClient,
    user: &KubidmClient,
    id: &str,
    authenticator: &mut SoftPasskey,
) {
    let intent = admin
        .idm_person_account_credential_update_intent(id, Some(0))
        .await
        .expect("credential update intent");
    let (session, _) = user
        .idm_account_credential_update_exchange(intent.token)
        .await
        .expect("exchange intent");
    let status = user
        .idm_account_credential_update_passkey_init(&session)
        .await
        .expect("passkey init");
    let CURegState::Passkey(challenge) = status.mfaregstate else {
        panic!("expected registration challenge");
    };
    let response = authenticator
        .do_registration(user.get_origin().clone(), challenge)
        .expect("register passkey");
    user.idm_account_credential_update_passkey_finish(&session, "compat".to_string(), response)
        .await
        .expect("finish registration");
    user.idm_account_credential_update_commit(&session)
        .await
        .expect("commit credential");
}

/// Sign in to an OAuth2 client. Returns whether the server asked for consent, and the
/// tokens, or the status if the server refuses the person.
async fn code_flow(
    http: &reqwest::Client,
    client: &KubidmClient,
    user_token: &str,
    oauth: &OAuthClient,
) -> Result<(bool, AccessTokenResponse), StatusCode> {
    let pkce = oauth.pkce.then(PkceS256Secret::default);
    let mut query = vec![
        ("response_type", "code".to_string()),
        ("client_id", oauth.id.clone()),
        ("redirect_uri", oauth.redirect.clone()),
        ("scope", oauth.scope.clone()),
    ];
    if let Some(pkce) = &pkce {
        let challenge = general_purpose::URL_SAFE_NO_PAD.encode(pkce.to_challenge());
        query.push(("code_challenge", challenge));
        query.push(("code_challenge_method", "S256".to_string()));
    }
    let mut response = http
        .get(client.make_url(OAUTH2_AUTHORISE))
        .bearer_auth(user_token)
        .query(&query)
        .send()
        .await
        .expect("authorize");
    let asked = response.status() == StatusCode::OK;
    if asked {
        let AuthorisationResponse::ConsentRequested { consent_token, .. } =
            response.json().await.expect("decode consent")
        else {
            panic!("expected a consent request");
        };
        response = http
            .get(client.make_url(OAUTH2_AUTHORISE_PERMIT))
            .bearer_auth(user_token)
            .query(&[("token", consent_token)])
            .send()
            .await
            .expect("permit consent");
    }
    if response.status() != StatusCode::FOUND {
        return Err(response.status());
    }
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
    let mut request: AccessTokenRequest = GrantTypeReq::AuthorizationCode {
        code,
        redirect_uri: Url::parse(&oauth.redirect).expect("redirect"),
        code_verifier: pkce.map(|pkce| pkce.to_verifier()),
    }
    .into();
    let mut exchange = http.post(client.make_url(OAUTH2_TOKEN_ENDPOINT));
    if let Some(secret) = &oauth.secret {
        exchange = exchange.basic_auth(&oauth.id, Some(secret));
    } else {
        request.client_post_auth.client_id = Some(oauth.id.clone());
    }
    let tokens = exchange
        .form(&request)
        .send()
        .await
        .expect("exchange code")
        .error_for_status()
        .expect("token response")
        .json()
        .await
        .expect("decode tokens");
    Ok((asked, tokens))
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
    let source = client(&ca);
    let mut authenticator = SoftPasskey::new(true);
    register_passkey(&admin, &source, USER, &mut authenticator).await;
    passkey_login(&source, USER, &mut authenticator).await;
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
    let oauth = OAuthClient {
        id: CLIENT.to_string(),
        secret: Some(secret.clone()),
        redirect: REDIRECT.to_string(),
        scope: "openid".to_string(),
        pkce: true,
    };
    let (asked, original) = code_flow(&http, &source, &original_uat, &oauth)
        .await
        .expect("sign in to the client");
    assert!(asked, "expected first-time consent");
    introspect(&http, &source, &secret, &original.access_token).await;
    assert!(original.refresh_token.is_some());
    let passwords = Passwords {
        idm_admin: admin_password,
        admin: std::env::var("COMPAT_ADMIN_PASSWORD").expect("test password of admin"),
    };
    let mut directory = Directory::create(&ca, &http, passwords).await;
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
        passkey_login(&target, USER, &mut authenticator).await;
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
        match command.as_str() {
            // A rejected restore must leave the database alone. The checks above see that.
            "rejected" => {}
            "roundtrip" => directory.check(false).await,
            _ => directory.check(true).await,
        }
        ready();
    }
}
