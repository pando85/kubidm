#![deny(warnings)]
//! Kubidm: per-OAuth2-client sign-in policies, through the real `/oauth2/authorise` flow.

use base64::{engine::general_purpose, Engine as _};
use kubidm_client::{KubidmClient, StatusCode};
use kubidm_proto::constants::{
    uri::OAUTH2_AUTHORISE, ATTR_SIGN_IN_POLICY_CREDENTIAL_TYPE_MINIMUM,
    ATTR_SIGN_IN_POLICY_REPORT_ONLY, ATTR_SIGN_IN_POLICY_SOURCE_CIDR, OAUTH2_SCOPE_OPENID,
};
use kubidm_proto::oauth2::AuthorisationResponse;
use kubidmd_lib::{constants::NAME_IDM_ALL_ACCOUNTS, idm::oauth2::PkceS256Secret};
use kubidmd_testkit::{
    IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER, NOT_ADMIN_TEST_PASSWORD, NOT_ADMIN_TEST_USERNAME,
    TEST_INTEGRATION_RS_DISPLAY, TEST_INTEGRATION_RS_ID, TEST_INTEGRATION_RS_REDIRECT_URL,
    TEST_INTEGRATION_RS_URL,
};
use url::Url;

use super::oauth2_test::get_reqwest_client;

const POLICY: &str = "test_sign_in_policy";

/// Request authorisation of the test client for the signed in user, optionally asking
/// for `acr_values`.
async fn authorise(rsclient: &KubidmClient, acr_values: Option<&str>) -> reqwest::Response {
    let token = rsclient
        .get_token()
        .await
        .expect("No user auth token found");
    let pkce_secret = PkceS256Secret::default();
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
    get_reqwest_client()
        .get(rsclient.make_url(OAUTH2_AUTHORISE))
        .bearer_auth(token)
        .query(&query)
        .send()
        .await
        .expect("Failed to send request.")
}

async fn assert_consent_requested(rsclient: &KubidmClient, acr_values: Option<&str>) {
    let response = authorise(rsclient, acr_values).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: AuthorisationResponse = response.json().await.expect("Invalid response body");
    assert!(matches!(
        body,
        AuthorisationResponse::ConsentRequested { .. }
    ));
}

async fn as_admin(rsclient: &KubidmClient) {
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("Failed to authenticate as idm_admin");
}

async fn as_user(rsclient: &KubidmClient) {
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

#[kubidmd_testkit::test]
async fn test_oauth2_sign_in_policy(rsclient: &KubidmClient) {
    as_admin(rsclient).await;
    rsclient
        .idm_oauth2_rs_basic_create(
            TEST_INTEGRATION_RS_ID,
            TEST_INTEGRATION_RS_DISPLAY,
            TEST_INTEGRATION_RS_URL,
        )
        .await
        .expect("Failed to create the oauth2 client");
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
