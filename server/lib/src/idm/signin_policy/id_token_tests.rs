//! Kubidm: the `acr` and `amr` claims of the ID token.

use std::collections::BTreeSet;
use std::str::FromStr;

use compact_jwt::{
    JweCompact, JwsCompact, JwsEs256Verifier, JwsVerifier, OidcSubject, OidcToken, OidcUnverified,
};
use kubidm_proto::oauth2::{
    AccessTokenIntrospectRequest, AccessTokenResponse, GrantTypeReq, OAUTH2_TOKEN_TYPE_ACCESS_TOKEN,
};

use super::idm_tests::{authorise, session, RS_NAME};
use super::token_tests::{
    authorise_code, service_account_token, unrecorded_session, TestClient, CONFIDENTIAL, PUBLIC,
    START,
};
use super::ACR_VALUES;
use crate::idm::accountpolicy::ResolvedAccountPolicy;
use crate::idm::oauth2::AuthoriseResponse;
use crate::idm::server::IdmServerTransaction;
use crate::prelude::*;
use crate::value::{AuthType, OauthClaimMapJoin, SessionState};

const MINUTE: Duration = Duration::from_secs(60);

/// Every way a person can sign in, with the claims it gives.
const SIGN_INS: [(AuthType, &str, &[&str]); 8] = [
    (AuthType::Password, "urn:kubidm:acr:any", &["pwd"]),
    (AuthType::GeneratedPassword, "urn:kubidm:acr:any", &["pwd"]),
    // Only the other provider knows how strong the sign-in was.
    (AuthType::OAuth2Trust, "urn:kubidm:acr:any", &[]),
    (
        AuthType::PasswordTotp,
        "urn:kubidm:acr:mfa",
        &["pwd", "otp", "mfa"],
    ),
    (
        AuthType::PasswordBackupCode,
        "urn:kubidm:acr:mfa",
        &["pwd", "mfa"],
    ),
    (
        AuthType::PasswordSecurityKey,
        "urn:kubidm:acr:mfa",
        &["pwd", "pop", "user", "mfa"],
    ),
    (
        AuthType::Passkey,
        "urn:kubidm:acr:passkey",
        &["pop", "user", "mfa"],
    ),
    (
        AuthType::AttestedPasskey,
        "urn:kubidm:acr:attested_passkey",
        &["hwk", "user", "mfa"],
    ),
];

/// Verifies the tokens that the test client gets.
async fn verifier(idms: &IdmServer) -> JwsEs256Verifier {
    let public_key = idms
        .proxy_read()
        .await
        .expect("read txn")
        .oauth2_openid_publickey(RS_NAME)
        .expect("public keys")
        .keys
        .pop()
        .expect("public key");
    JwsEs256Verifier::try_from(&public_key).expect("verifier")
}

/// The claims of the ID token in a response. A claim that is there twice fails to parse.
async fn id_token(idms: &IdmServer, tokens: &AccessTokenResponse, ct: Duration) -> OidcToken {
    let unverified = OidcUnverified::from_str(tokens.id_token.as_deref().expect("id token"))
        .expect("parse the id token");
    verifier(idms)
        .await
        .verify(&unverified)
        .expect("verify the id token")
        .verify_exp(ct.as_secs() as i64)
        .expect("valid id token")
}

#[track_caller]
fn assert_no_claims(value: &serde_json::Value) {
    assert!(value.is_object());
    assert_eq!(value.get("acr"), None);
    assert_eq!(value.get("amr"), None);
}

/// The introspection of the access token does not have the claims.
async fn assert_not_introspected(idms: &IdmServer, tokens: &AccessTokenResponse, ct: Duration) {
    let request = AccessTokenIntrospectRequest::from(tokens.access_token.clone());
    let introspection = idms
        .proxy_read()
        .await
        .expect("read txn")
        .check_oauth2_token_introspect(&request, ct)
        .expect("introspection");
    assert!(introspection.active);
    assert_no_claims(&serde_json::to_value(&introspection).expect("json"));
}

/// The claims are in the ID token, and neither in the answer of the userinfo endpoint nor in the
/// introspection of the access token.
async fn assert_claims(
    idms: &IdmServer,
    tokens: &AccessTokenResponse,
    acr: Option<&str>,
    amr: &[&str],
    ct: Duration,
) {
    let claims = id_token(idms, tokens, ct).await;
    assert_eq!(claims.acr.as_deref(), acr);
    // An unknown `amr` is left out, and never an empty list.
    let expected: Option<Vec<String>> =
        (!amr.is_empty()).then(|| amr.iter().map(|method| method.to_string()).collect());
    assert_eq!(claims.amr, expected);

    let access_token = JweCompact::from_str(&tokens.access_token).expect("access token");
    let userinfo = idms
        .proxy_read()
        .await
        .expect("read txn")
        .oauth2_openid_userinfo(RS_NAME, &ClientAuthInfo::from(access_token), ct)
        .expect("userinfo");
    assert_eq!(userinfo.acr, None);
    assert_eq!(userinfo.amr, None);
    assert_not_introspected(idms, tokens, ct).await;
}

/// Without the `openid` scope the access token is an RFC 9068 JWT, which the client can read. It
/// does not have the claims.
async fn assert_no_claims_in_jwt_access_token(
    idms: &IdmServer,
    client: &TestClient,
    previous: &AccessTokenResponse,
    ct: Duration,
) {
    let grant_type = GrantTypeReq::RefreshToken {
        refresh_token: previous.refresh_token.clone().expect("refresh token"),
        scope: Some(BTreeSet::new()),
    };
    let tokens = client
        .token_request(idms, grant_type, ct)
        .await
        .expect("refresh without openid");
    assert_eq!(tokens.id_token, None);

    let access_token = JwsCompact::from_str(&tokens.access_token).expect("a JWT access token");
    let claims: serde_json::Value = verifier(idms)
        .await
        .verify(&access_token)
        .expect("verify the access token")
        .from_json()
        .expect("json claims");
    assert!(claims.get("parent_session_id").is_some());
    assert_no_claims(&claims);
    assert_not_introspected(idms, &tokens, ct).await;
}

/// The claims of every sign-in, for the code and for a refresh. The `acr` is exactly the
/// strongest of the `acr_values` that the authorisation accepts for the same session.
#[idm_test]
async fn test_id_token_claims_of_every_sign_in(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let mut idms_prox_write = idms.proxy_write(START).await.expect("write txn");
    idms_prox_write
        .qs_write
        .internal_modify_uuid(
            client.uuid,
            &ModifyList::new_list(vec![Modify::Present(
                Attribute::OAuth2RFC9068Tokens,
                Value::new_bool(true),
            )]),
        )
        .expect("RFC 9068 access tokens");
    idms_prox_write.commit().expect("commit");

    let mut ct = START;
    for (auth_type, acr, amr) in SIGN_INS {
        let ident = session(idms, ct, ct, auth_type, Source::Internal).await;
        let mut accepted = Vec::new();
        for (requested, _) in ACR_VALUES {
            accepted.push(matches!(
                authorise(idms, &ident, Some(requested), false, ct).await,
                Ok(AuthoriseResponse::Permitted(_) | AuthoriseResponse::ConsentRequested { .. })
            ));
        }
        let claimed = ACR_VALUES
            .iter()
            .position(|(value, _)| *value == acr)
            .expect("known acr");
        let up_to_claimed: Vec<bool> = (0..ACR_VALUES.len()).map(|at| at <= claimed).collect();
        assert_eq!(accepted, up_to_claimed, "{auth_type}");

        let code = authorise_code(idms, &ident, ct).await;
        let tokens = client.exchange(idms, &code, ct).await.expect("exchange");
        assert_claims(idms, &tokens, Some(acr), amr, ct).await;

        ct += MINUTE;
        let tokens = client.refresh(idms, &tokens, ct).await.expect("refresh");
        assert_claims(idms, &tokens, Some(acr), amr, ct).await;

        ct += MINUTE;
        assert_no_claims_in_jwt_access_token(idms, &client, &tokens, ct).await;
        ct += MINUTE;
    }
}

/// A session that has not replicated to this server has no known strength.
#[idm_test]
async fn test_id_token_claims_of_an_unknown_session(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let ident = unrecorded_session(idms).await;
    let code = authorise_code(idms, &ident, START).await;
    let tokens = client.exchange(idms, &code, START).await.expect("exchange");
    assert_claims(idms, &tokens, None, &[], START).await;

    let ct = START + MINUTE;
    let tokens = client.refresh(idms, &tokens, ct).await.expect("refresh");
    assert_claims(idms, &tokens, None, &[], ct).await;
}

/// An API token says nothing about how a person authenticated, whether the service account signs
/// in with it or exchanges it.
#[idm_test]
async fn test_id_token_claims_of_a_service_account(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, PUBLIC).await;
    let (service_account, api_token) = service_account_token(idms, None).await;
    let ident = idms
        .proxy_read()
        .await
        .expect("read txn")
        .validate_client_auth_info_to_ident(ClientAuthInfo::from(api_token.clone()), START)
        .expect("identity");
    let code = authorise_code(idms, &ident, START).await;
    let tokens = client.exchange(idms, &code, START).await.expect("exchange");
    assert_claims(idms, &tokens, None, &[], START).await;

    let grant_type = GrantTypeReq::TokenExchange {
        subject_token: api_token.to_string(),
        subject_token_type: OAUTH2_TOKEN_TYPE_ACCESS_TOKEN.to_string(),
        requested_token_type: None,
        audience: Some(RS_NAME.to_string()),
        resource: None,
        actor_token: None,
        actor_token_type: None,
        scope: Some([OAUTH2_SCOPE_OPENID.to_string()].into()),
    };
    let tokens = client
        .token_request(idms, grant_type, START)
        .await
        .expect("token exchange");
    assert_eq!(
        id_token(idms, &tokens, START).await.sub,
        OidcSubject::U(service_account)
    );
    assert_claims(idms, &tokens, None, &[], START).await;
}

/// Confirming who you are uses the same credential again: the claims stay, and new tokens have the
/// new time. A stronger sign-in is a new session, and changes nothing for the tokens of the old one.
#[idm_test]
async fn test_id_token_claims_after_a_step_up(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let password = session(idms, START, START, AuthType::Password, Source::Internal).await;
    let code = authorise_code(idms, &password, START).await;
    let first = client.exchange(idms, &code, START).await.expect("exchange");

    let later = START + MINUTE;
    let session_expiry = match &password.get_session().expect("session").state {
        SessionState::ExpiresAt(expiry) => Some(*expiry),
        SessionState::NeverExpires | SessionState::RevokedAt(_) => None,
    };
    let reauthenticated = {
        let mut idms_prox_write = idms.proxy_write(later).await.expect("write txn");
        let uat = idms_prox_write
            .target_to_account(UUID_TESTPERSON_1)
            .expect("account")
            .to_reissue_userauthtoken(
                password.get_session_id(),
                session_expiry,
                SessionScope::PrivilegeCapable,
                false,
                later,
                &ResolvedAccountPolicy::test_policy(),
            )
            .expect("uat");
        idms_prox_write
            .process_uat_to_identity(&uat, later, Source::Internal)
            .expect("identity")
    };
    let code = authorise_code(idms, &reauthenticated, later).await;
    let second = client.exchange(idms, &code, later).await.expect("exchange");
    assert_claims(idms, &second, Some("urn:kubidm:acr:any"), &["pwd"], later).await;
    assert_eq!(
        id_token(idms, &second, later).await.auth_time,
        Some(later.as_secs() as i64)
    );

    let passkey = session(idms, later, later, AuthType::Passkey, Source::Internal).await;
    let code = authorise_code(idms, &passkey, later).await;
    let strong = client.exchange(idms, &code, later).await.expect("exchange");
    assert_claims(
        idms,
        &strong,
        Some("urn:kubidm:acr:passkey"),
        &["pop", "user", "mfa"],
        later,
    )
    .await;

    let last = later + MINUTE;
    let first = client.refresh(idms, &first, last).await.expect("refresh");
    assert_claims(idms, &first, Some("urn:kubidm:acr:any"), &["pwd"], last).await;
    assert_eq!(
        id_token(idms, &first, last).await.auth_time,
        Some(START.as_secs() as i64)
    );
}

/// The administrator's own `acr` and `amr` claims stay as they were, also for an account that gets
/// no value from them.
#[idm_test]
async fn test_id_token_claims_defined_by_an_administrator(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let mut idms_prox_write = idms.proxy_write(START).await.expect("write txn");
    let claim = |value| Modify::Present(Attribute::OAuth2RsClaimMap, value);
    idms_prox_write
        .qs_write
        .internal_modify_uuid(
            client.uuid,
            &ModifyList::new_list(vec![
                claim(Value::OauthClaimMap(
                    "acr".to_string(),
                    OauthClaimMapJoin::SpaceSeparatedValue,
                )),
                claim(Value::OauthClaimValue(
                    "acr".to_string(),
                    UUID_IDM_ALL_ACCOUNTS,
                    ["gold".to_string()].into(),
                )),
                // The person is not a member of this group.
                claim(Value::OauthClaimValue(
                    "amr".to_string(),
                    UUID_IDM_ADMINS,
                    ["badge".to_string()].into(),
                )),
            ]),
        )
        .expect("claim maps");
    idms_prox_write.commit().expect("commit");

    let ident = session(idms, START, START, AuthType::Passkey, Source::Internal).await;
    let code = authorise_code(idms, &ident, START).await;
    let tokens = client.exchange(idms, &code, START).await.expect("exchange");
    let claims = id_token(idms, &tokens, START).await;
    assert_eq!(claims.acr.as_deref(), Some("gold"));
    assert_eq!(claims.amr, None);
}
