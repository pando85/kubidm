#![deny(warnings)]
//! Kubidm: per-OAuth2-client sign-in policies, through the real `/oauth2/authorise` flow and
//! the token endpoint.

use base64::{engine::general_purpose, Engine as _};
use kubidm_client::{KubidmClient, StatusCode};
use kubidm_proto::constants::{
    uri::{OAUTH2_AUTHORISE, OAUTH2_AUTHORISE_PERMIT, OAUTH2_TOKEN_ENDPOINT},
    ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM, ATTR_SIGN_IN_POLICY_REPORT_ONLY,
    ATTR_SIGN_IN_POLICY_SOURCE_CIDR, ATTR_SIGN_IN_POLICY_TIME_WINDOW, OAUTH2_SCOPE_OPENID,
};
use kubidm_proto::oauth2::{
    AccessTokenRequest, AccessTokenResponse, AuthorisationResponse, ClientPostAuth, GrantTypeReq,
};
use kubidmd_lib::{constants::NAME_IDM_ALL_ACCOUNTS, idm::oauth2::PkceS256Secret};
use kubidmd_testkit::{
    IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME,
    TEST_INTEGRATION_RS_DISPLAY, TEST_INTEGRATION_RS_ID, TEST_INTEGRATION_RS_REDIRECT_URL,
    TEST_INTEGRATION_RS_URL,
};
use std::collections::BTreeMap;
use url::Url;

use super::{oauth2_test::get_reqwest_client, web_sign_in_denied::closed_now};

const POLICY: &str = "test_sign_in_policy";
const PKCE_VERIFIER: &str = "a-code-verifier-that-only-these-tests-use";

/// Request authorisation of the test client for the signed in user, optionally asking
/// for `acr_values`.
pub(super) async fn authorise(
    rsclient: &KubidmClient,
    acr_values: Option<&str>,
) -> reqwest::Response {
    let token = rsclient
        .get_token()
        .await
        .expect("No user auth token found");
    authorise_with(rsclient, Some(&token), acr_values).await
}

/// The same with this token, or without any.
async fn authorise_with(
    rsclient: &KubidmClient,
    token: Option<&str>,
    acr_values: Option<&str>,
) -> reqwest::Response {
    let pkce_secret = PkceS256Secret::from(PKCE_VERIFIER.to_string());
    let challenge = general_purpose::URL_SAFE_NO_PAD.encode(pkce_secret.to_challenge());
    let mut query = vec![
        ("response_type", "code"),
        ("client_id", TEST_INTEGRATION_RS_ID),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
        ("redirect_uri", TEST_INTEGRATION_RS_REDIRECT_URL),
        ("scope", OAUTH2_SCOPE_OPENID),
    ];
    if let Some(acr_values) = acr_values {
        query.push(("acr_values", acr_values));
    }
    let mut request = get_reqwest_client()
        .get(rsclient.make_url(OAUTH2_AUTHORISE))
        .query(&query);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    request.send().await.expect("Failed to send request.")
}

pub(super) async fn assert_consent_requested(rsclient: &KubidmClient, acr_values: Option<&str>) {
    let response = authorise(rsclient, acr_values).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: AuthorisationResponse = response.json().await.expect("Invalid response body");
    assert!(matches!(
        body,
        AuthorisationResponse::ConsentRequested { .. }
    ));
}

pub(super) async fn as_admin(rsclient: &KubidmClient) {
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate as idm_admin");
}

pub(super) async fn as_user(rsclient: &KubidmClient) {
    rsclient
        .auth_simple_password(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate as the test user");
}

async fn set(rsclient: &KubidmClient, attr: &str, values: &[&str]) {
    rsclient
        .idm_sign_in_policy_set_attr(POLICY, attr, values)
        .await
        .expect("Failed to update the sign-in policy");
}

/// Create the test client, confidential or public, and the test user.
pub(super) async fn setup(rsclient: &KubidmClient, public: bool) {
    as_admin(rsclient).await;
    let created = if public {
        rsclient
            .idm_oauth2_rs_public_create(
                TEST_INTEGRATION_RS_ID,
                TEST_INTEGRATION_RS_DISPLAY,
                TEST_INTEGRATION_RS_URL,
            )
            .await
    } else {
        rsclient
            .idm_oauth2_rs_basic_create(
                TEST_INTEGRATION_RS_ID,
                TEST_INTEGRATION_RS_DISPLAY,
                TEST_INTEGRATION_RS_URL,
            )
            .await
    };
    created.expect("Failed to create the oauth2 client");
    rsclient
        .idm_oauth2_client_add_origin(
            TEST_INTEGRATION_RS_ID,
            &Url::parse(TEST_INTEGRATION_RS_REDIRECT_URL).expect("Invalid URL"),
        )
        .await
        .expect("Failed to add the redirect url");
    rsclient
        .idm_oauth2_rs_update_scope_map(
            TEST_INTEGRATION_RS_ID,
            NAME_IDM_ALL_ACCOUNTS,
            vec![OAUTH2_SCOPE_OPENID],
        )
        .await
        .expect("Failed to update the scope map");
    rsclient
        .idm_person_account_create(NOT_ADMIN_TEST_USERNAME, NOT_ADMIN_TEST_USERNAME)
        .await
        .expect("Failed to create the test user");
    rsclient
        .idm_person_account_primary_credential_set_password(
            NOT_ADMIN_TEST_USERNAME,
            NOT_ADMIN_TEST_PASSWORD,
        )
        .await
        .expect("Failed to set the test user's password");
}

/// Sign in to the test client as the test user, for an authorisation code.
async fn authorise_code(rsclient: &KubidmClient) -> String {
    let mut response = authorise(rsclient, None).await;
    if response.status() == StatusCode::OK {
        let AuthorisationResponse::ConsentRequested { consent_token, .. } =
            response.json().await.expect("Invalid response body")
        else {
            panic!("No consent requested");
        };
        let token = rsclient
            .get_token()
            .await
            .expect("No user auth token found");
        response = get_reqwest_client()
            .get(rsclient.make_url(OAUTH2_AUTHORISE_PERMIT))
            .bearer_auth(token)
            .query(&[("token", consent_token.as_str())])
            .send()
            .await
            .expect("Failed to send request.");
    }
    assert_eq!(response.status(), StatusCode::FOUND);
    let location = response
        .headers()
        .get("Location")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Url::parse(value).ok())
        .expect("Invalid redirect url");
    location
        .query_pairs()
        .find(|(name, _)| name == "code")
        .map(|(_, code)| code.to_string())
        .expect("No code")
}

/// Send `grant_type` to the token endpoint, as the test client does.
async fn token_request(
    rsclient: &KubidmClient,
    client_secret: Option<&str>,
    grant_type: GrantTypeReq,
) -> reqwest::Response {
    let request = AccessTokenRequest {
        grant_type,
        client_post_auth: ClientPostAuth {
            client_id: Some(TEST_INTEGRATION_RS_ID.to_string()),
            client_secret: client_secret.map(str::to_string),
        },
    };
    get_reqwest_client()
        .post(rsclient.make_url(OAUTH2_TOKEN_ENDPOINT))
        .form(&request)
        .send()
        .await
        .expect("Failed to send request.")
}

fn code_grant(code: &str) -> GrantTypeReq {
    GrantTypeReq::AuthorizationCode {
        code: code.to_string(),
        redirect_uri: Url::parse(TEST_INTEGRATION_RS_REDIRECT_URL).expect("Invalid URL"),
        code_verifier: Some(PKCE_VERIFIER.to_string()),
    }
}

fn refresh_grant(tokens: &AccessTokenResponse) -> GrantTypeReq {
    GrantTypeReq::RefreshToken {
        refresh_token: tokens.refresh_token.clone().expect("No refresh token"),
        scope: None,
    }
}

async fn assert_tokens(response: reqwest::Response) -> AccessTokenResponse {
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.expect("Invalid response body")
}

/// The client learns that the grant is refused, and nothing about the policy.
async fn assert_invalid_grant(response: reqwest::Response) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = response.json().await.expect("Invalid response body");
    assert_eq!(body, serde_json::json!({ "error": "invalid_grant" }));
}

#[kubidmd_testkit::test]
async fn test_oauth2_sign_in_policy(rsclient: &KubidmClient) {
    setup(rsclient, false).await;

    // No policy: the usual consent prompt.
    as_user(rsclient).await;
    assert_consent_requested(rsclient, None).await;

    // RFC 9470 acr_values: a password session must sign in with a stronger credential.
    let response = authorise(rsclient, Some("urn:kubidm:acr:mfa")).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A policy requiring mfa: sign in again.
    as_admin(rsclient).await;
    rsclient
        .idm_sign_in_policy_create(
            POLICY,
            Some("mfa for the test client"),
            &[TEST_INTEGRATION_RS_ID],
        )
        .await
        .expect("Failed to create the sign-in policy");
    set(
        rsclient,
        ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM,
        &["mfa"],
    )
    .await;
    let policy = rsclient
        .idm_sign_in_policy_get(POLICY)
        .await
        .expect("Failed to read the sign-in policy")
        .expect("The sign-in policy is missing");
    assert_eq!(
        policy
            .attrs
            .get(ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM)
            .map(Vec::as_slice),
        Some(["mfa".to_string()].as_slice())
    );
    as_user(rsclient).await;
    let response = authorise(rsclient, None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // Report-only: logged, not enforced.
    as_admin(rsclient).await;
    set(rsclient, ATTR_SIGN_IN_POLICY_REPORT_ONLY, &["true"]).await;
    as_user(rsclient).await;
    assert_consent_requested(rsclient, None).await;

    // Enforced again, from a network the request doesn't come from: denied.
    as_admin(rsclient).await;
    set(rsclient, ATTR_SIGN_IN_POLICY_REPORT_ONLY, &[]).await;
    set(rsclient, ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM, &[]).await;
    set(rsclient, ATTR_SIGN_IN_POLICY_SOURCE_CIDR, &["192.0.2.0/24"]).await;
    // Invalid values are refused.
    assert!(rsclient
        .idm_sign_in_policy_set_attr(POLICY, ATTR_SIGN_IN_POLICY_SOURCE_CIDR, &["nowhere"])
        .await
        .is_err());
    as_user(rsclient).await;
    let response = authorise(rsclient, None).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    // A user can't change or remove the policy.
    assert!(rsclient.idm_sign_in_policy_delete(POLICY).await.is_err());
    assert!(rsclient
        .idm_sign_in_policy_list()
        .await
        .map(|entries| entries.is_empty())
        .unwrap_or(true));

    // Without the policy, the flow is back to normal.
    as_admin(rsclient).await;
    assert_eq!(
        rsclient
            .idm_sign_in_policy_list()
            .await
            .expect("Failed to list the sign-in policies")
            .len(),
        1
    );
    rsclient
        .idm_sign_in_policy_delete(POLICY)
        .await
        .expect("Failed to delete the sign-in policy");
    as_user(rsclient).await;
    assert_consent_requested(rsclient, None).await;
}

/// A confidential client: the strength of the session is checked again when it uses a refresh
/// token, the address of the client's server never is.
#[kubidmd_testkit::test]
async fn test_oauth2_sign_in_policy_refresh_confidential(rsclient: &KubidmClient) {
    setup(rsclient, false).await;
    let secret = rsclient
        .idm_oauth2_rs_get_basic_secret(TEST_INTEGRATION_RS_ID)
        .await
        .ok()
        .flatten()
        .expect("Failed to retrieve the client secret");
    let secret = Some(secret.as_str());

    // No policy.
    as_user(rsclient).await;
    let code = authorise_code(rsclient).await;
    let tokens = assert_tokens(token_request(rsclient, secret, code_grant(&code)).await).await;
    let tokens = assert_tokens(token_request(rsclient, secret, refresh_grant(&tokens)).await).await;

    // The request comes from the client's server: its address is not checked.
    as_admin(rsclient).await;
    rsclient
        .idm_sign_in_policy_create(POLICY, None, &[TEST_INTEGRATION_RS_ID])
        .await
        .expect("Failed to create the sign-in policy");
    set(rsclient, ATTR_SIGN_IN_POLICY_SOURCE_CIDR, &["192.0.2.0/24"]).await;
    let tokens = assert_tokens(token_request(rsclient, secret, refresh_grant(&tokens)).await).await;

    // The password session is too weak for the new policy.
    set(
        rsclient,
        ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM,
        &["mfa"],
    )
    .await;
    assert_invalid_grant(token_request(rsclient, secret, refresh_grant(&tokens)).await).await;
    assert_invalid_grant(token_request(rsclient, secret, refresh_grant(&tokens)).await).await;

    // The same refresh token works once the policy allows it.
    set(rsclient, ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM, &[]).await;
    assert_tokens(token_request(rsclient, secret, refresh_grant(&tokens)).await).await;
}

/// A public client runs on the person's device: its address is checked for the code and for a
/// refresh token.
#[kubidmd_testkit::test]
async fn test_oauth2_sign_in_policy_refresh_public(rsclient: &KubidmClient) {
    const HERE: &[&str] = &["127.0.0.0/8", "::1/128"];
    const ELSEWHERE: &[&str] = &["192.0.2.0/24"];

    setup(rsclient, true).await;
    rsclient
        .idm_sign_in_policy_create(POLICY, None, &[TEST_INTEGRATION_RS_ID])
        .await
        .expect("Failed to create the sign-in policy");
    set(rsclient, ATTR_SIGN_IN_POLICY_SOURCE_CIDR, HERE).await;

    as_user(rsclient).await;
    let code = authorise_code(rsclient).await;

    as_admin(rsclient).await;
    set(rsclient, ATTR_SIGN_IN_POLICY_SOURCE_CIDR, ELSEWHERE).await;
    assert_invalid_grant(token_request(rsclient, None, code_grant(&code)).await).await;
    set(rsclient, ATTR_SIGN_IN_POLICY_SOURCE_CIDR, HERE).await;
    let tokens = assert_tokens(token_request(rsclient, None, code_grant(&code)).await).await;

    set(rsclient, ATTR_SIGN_IN_POLICY_SOURCE_CIDR, ELSEWHERE).await;
    assert_invalid_grant(token_request(rsclient, None, refresh_grant(&tokens)).await).await;
    set(rsclient, ATTR_SIGN_IN_POLICY_SOURCE_CIDR, HERE).await;
    assert_tokens(token_request(rsclient, None, refresh_grant(&tokens)).await).await;
}

/// All of an answer, without what differs from one request to the next.
async fn everything(
    response: reqwest::Response,
) -> (StatusCode, BTreeMap<String, Vec<u8>>, String) {
    let status = response.status();
    let headers = response
        .headers()
        .iter()
        .filter(|(name, _)| *name != "date" && !name.as_str().ends_with("-opid"))
        .map(|(name, value)| (name.to_string(), value.as_bytes().to_vec()))
        .collect();
    let body = response.text().await.expect("Failed to read the body");
    (status, headers, body)
}

/// The web UI tells the person why a policy stopped them. The JSON API does not: its answers are
/// the same as without any policy.
#[kubidmd_testkit::test]
async fn test_oauth2_sign_in_policy_json_api_has_no_cause(rsclient: &KubidmClient) {
    setup(rsclient, false).await;

    // Refused, because the person has no scopes.
    rsclient
        .idm_oauth2_rs_delete_scope_map(TEST_INTEGRATION_RS_ID, NAME_IDM_ALL_ACCOUNTS)
        .await
        .expect("Failed to delete the scope map");
    as_user(rsclient).await;
    let refused = everything(authorise(rsclient, None).await).await;
    assert_eq!(refused.0, StatusCode::FORBIDDEN);
    assert_eq!(refused.2, "");
    // Nobody is signed in.
    let signed_out = everything(authorise_with(rsclient, None, None).await).await;
    assert_eq!(signed_out.0, StatusCode::UNAUTHORIZED);
    assert_eq!(signed_out.2, "");

    as_admin(rsclient).await;
    rsclient
        .idm_oauth2_rs_update_scope_map(
            TEST_INTEGRATION_RS_ID,
            NAME_IDM_ALL_ACCOUNTS,
            vec![OAUTH2_SCOPE_OPENID],
        )
        .await
        .expect("Failed to update the scope map");
    rsclient
        .idm_sign_in_policy_create(POLICY, None, &[TEST_INTEGRATION_RS_ID])
        .await
        .expect("Failed to create the sign-in policy");
    for (attr, value, expected) in [
        (ATTR_SIGN_IN_POLICY_SOURCE_CIDR, "192.0.2.0/24", &refused),
        (
            ATTR_SIGN_IN_POLICY_TIME_WINDOW,
            closed_now().as_str(),
            &refused,
        ),
        (
            ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM,
            "passkey",
            &signed_out,
        ),
    ] {
        as_admin(rsclient).await;
        set(rsclient, attr, &[value]).await;
        as_user(rsclient).await;
        let answer = everything(authorise(rsclient, None).await).await;
        assert_eq!(&answer, expected, "{attr}");
        as_admin(rsclient).await;
        set(rsclient, attr, &[]).await;
    }
}
