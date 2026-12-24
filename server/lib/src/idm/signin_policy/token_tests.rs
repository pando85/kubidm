//! Kubidm: sign-in policies at the token endpoint, for the exchange of an authorisation
//! code and for a refresh token.

use std::collections::BTreeMap;
use std::net::IpAddr;

use compact_jwt::JwsCompact;
use kubidm_proto::oauth2::{
    AccessTokenRequest, AccessTokenResponse, ClientPostAuth, GrantTypeReq,
    OAUTH2_TOKEN_TYPE_ACCESS_TOKEN,
};
use time::OffsetDateTime;

use super::idm_tests::{
    authorise, create_policy, session, setup_client_of_class, PKCE_VERIFIER, RS_NAME,
    TEST_CURRENT_TIME,
};
use crate::audit::{AuditEventType, AuditOutcome, AuthMethod};
use crate::idm::accountpolicy::ResolvedAccountPolicy;
use crate::idm::oauth2::{AuthoriseResponse, Oauth2Error};
use crate::idm::server::IdmServerTransaction;
use crate::idm::serviceaccount::{DestroyApiTokenEvent, GenerateApiTokenEvent};
use crate::prelude::*;
use crate::value::{AuthType, CredentialType, OAuth2Session, SessionState};

pub(super) const CONFIDENTIAL: EntryClass = EntryClass::OAuth2ResourceServerBasic;
pub(super) const PUBLIC: EntryClass = EntryClass::OAuth2ResourceServerPublic;

/// The start of the tests, Thursday 1970-01-01 01:40 UTC.
pub(super) const START: Duration = Duration::from_secs(TEST_CURRENT_TIME);

/// Thursday 1970-01-01 at `hour:minute` UTC.
fn thursday(hour: u64, minute: u64) -> Duration {
    Duration::from_secs(hour * 3600 + minute * 60)
}

fn ip(value: &str) -> IpAddr {
    value.parse().expect("ip address")
}

pub(super) struct TestClient {
    pub(super) uuid: Uuid,
    auth: ClientAuthInfo,
    client_id: Option<String>,
}

impl TestClient {
    pub(super) async fn new(idms: &IdmServer, class: EntryClass) -> Self {
        let uuid = setup_client_of_class(idms, START, class).await;
        let secret = idms
            .proxy_read()
            .await
            .expect("read txn")
            .qs_read
            .internal_search_uuid(uuid)
            .expect("client")
            .get_ava_single_secret(Attribute::OAuth2RsBasicSecret)
            .map(str::to_string);
        match secret {
            Some(secret) => TestClient {
                uuid,
                auth: ClientAuthInfo::encode_basic(RS_NAME, &secret),
                client_id: None,
            },
            None => TestClient {
                uuid,
                auth: ClientAuthInfo::none(),
                client_id: Some(RS_NAME.to_string()),
            },
        }
    }

    /// The same client, sending its requests from `address`.
    fn at(&self, address: &str) -> Self {
        let mut auth = self.auth.clone();
        auth.source = Source::Https(ip(address));
        TestClient {
            uuid: self.uuid,
            auth,
            client_id: self.client_id.clone(),
        }
    }

    /// What the token endpoint does with a request.
    pub(super) async fn token_request(
        &self,
        idms: &IdmServer,
        grant_type: GrantTypeReq,
        ct: Duration,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        let token_req = AccessTokenRequest {
            grant_type,
            client_post_auth: ClientPostAuth {
                client_id: self.client_id.clone(),
                client_secret: None,
            },
        };
        let mut idms_prox_write = idms.proxy_write(ct).await.expect("write txn");
        let result = idms_prox_write.check_oauth2_token_exchange(&self.auth, &token_req, ct);
        idms_prox_write.audit_oauth2_token_result(&self.auth, &token_req, &result, ct);
        if matches!(result, Ok(_) | Err(Oauth2Error::InvalidGrant)) {
            idms_prox_write.commit().expect("commit");
        }
        result
    }

    pub(super) async fn exchange(
        &self,
        idms: &IdmServer,
        code: &str,
        ct: Duration,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        let grant_type = GrantTypeReq::AuthorizationCode {
            code: code.to_string(),
            redirect_uri: Url::parse("https://demo.example.com/oauth2/result").expect("url"),
            code_verifier: Some(PKCE_VERIFIER.to_string()),
        };
        self.token_request(idms, grant_type, ct).await
    }

    pub(super) async fn refresh(
        &self,
        idms: &IdmServer,
        previous: &AccessTokenResponse,
        ct: Duration,
    ) -> Result<AccessTokenResponse, Oauth2Error> {
        let grant_type = GrantTypeReq::RefreshToken {
            refresh_token: previous.refresh_token.clone().expect("refresh token"),
            scope: None,
        };
        self.token_request(idms, grant_type, ct).await
    }
}

/// Authorise the client as `ident`, consenting if needed, for an authorisation code.
pub(super) async fn authorise_code(idms: &IdmServer, ident: &Identity, ct: Duration) -> String {
    match authorise(idms, ident, None, false, ct)
        .await
        .expect("authorise")
    {
        AuthoriseResponse::Permitted(permit) => permit.code,
        AuthoriseResponse::ConsentRequested { consent_token, .. } => {
            let mut idms_prox_write = idms.proxy_write(ct).await.expect("write txn");
            let permit = idms_prox_write
                .check_oauth2_authorise_permit(ident, &consent_token, ct)
                .expect("permit");
            idms_prox_write.commit().expect("commit");
            permit.code
        }
        response => panic!("the request does not proceed: {response:?}"),
    }
}

/// Create the only policy of the test, for `client`.
async fn policy(
    idms: &IdmServer,
    client: &TestClient,
    ct: Duration,
    requirements: Vec<(Attribute, Value)>,
) {
    let mut attrs = vec![(Attribute::SignInPolicyClient, Value::ReferN(client.uuid))];
    attrs.extend(requirements);
    create_policy(idms, ct, attrs).await.expect("policy");
}

/// Change the only policy of the test.
async fn change_policy(idms: &IdmServer, ct: Duration, mods: Vec<Modify>) {
    let mut idms_prox_write = idms.proxy_write(ct).await.expect("write txn");
    idms_prox_write
        .qs_write
        .internal_modify(
            &filter!(f_eq(Attribute::Class, EntryClass::SignInPolicy.into())),
            &ModifyList::new_list(mods),
        )
        .expect("modify policy");
    idms_prox_write.commit().expect("commit");
}

async fn modify_person(idms: &IdmServer, ct: Duration, mods: Vec<Modify>) {
    let mut idms_prox_write = idms.proxy_write(ct).await.expect("write txn");
    idms_prox_write
        .qs_write
        .internal_modify_uuid(UUID_TESTPERSON_1, &ModifyList::new_list(mods))
        .expect("modify person");
    idms_prox_write.commit().expect("commit");
}

fn time_window(value: &str) -> (Attribute, Value) {
    (Attribute::SignInPolicyTimeWindow, Value::new_iutf8n(value))
}

async fn oauth2_sessions(idms: &IdmServer) -> BTreeMap<Uuid, OAuth2Session> {
    idms.proxy_read()
        .await
        .expect("read txn")
        .qs_read
        .internal_search_uuid(UUID_TESTPERSON_1)
        .expect("person")
        .get_ava_as_oauth2session_map(Attribute::OAuth2Session)
        .cloned()
        .unwrap_or_default()
}

#[track_caller]
fn assert_denied(result: Result<AccessTokenResponse, Oauth2Error>) {
    assert_eq!(result.expect_err("not denied"), Oauth2Error::InvalidGrant);
}

/// A refresh outside the time window is denied, writes nothing, and works later with the
/// same refresh token. Reuse of a rotated token is still detected, outside the window too.
async fn time_window_flow(idms: &IdmServer, class: EntryClass) {
    let client = TestClient::new(idms, class).await;
    policy(
        idms,
        &client,
        START,
        vec![
            time_window("thu 01:00-02:00"),
            time_window("thu 02:30-03:00"),
        ],
    )
    .await;
    let ident = session(idms, START, START, AuthType::Password, Source::Internal).await;

    let code = authorise_code(idms, &ident, START).await;
    let first = client.exchange(idms, &code, START).await.expect("exchange");
    let second = client
        .refresh(idms, &first, thursday(1, 50))
        .await
        .expect("refresh in the window");

    let before = oauth2_sessions(idms).await;
    assert_eq!(before.len(), 1);
    assert_denied(client.refresh(idms, &second, thursday(2, 10)).await);
    assert_denied(client.refresh(idms, &second, thursday(2, 20)).await);
    assert_eq!(oauth2_sessions(idms).await, before);

    let third = client
        .refresh(idms, &second, thursday(2, 40))
        .await
        .expect("refresh with the token that was denied");
    assert!(oauth2_sessions(idms)
        .await
        .values()
        .all(|session| !matches!(session.state, SessionState::RevokedAt(_))));

    // The second token has been rotated: using it again ends the session.
    assert_denied(client.refresh(idms, &second, thursday(3, 10)).await);
    assert!(oauth2_sessions(idms)
        .await
        .values()
        .all(|session| matches!(session.state, SessionState::RevokedAt(_))));
    change_policy(
        idms,
        thursday(3, 11),
        vec![Modify::Purged(Attribute::SignInPolicyTimeWindow)],
    )
    .await;
    assert_denied(client.refresh(idms, &third, thursday(3, 12)).await);
}

#[idm_test]
async fn test_token_policy_time_window_confidential(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    time_window_flow(idms, CONFIDENTIAL).await;
}

#[idm_test]
async fn test_token_policy_time_window_public(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    time_window_flow(idms, PUBLIC).await;
}

/// The window closes between the sign-in and the exchange of the code.
#[idm_test]
async fn test_token_policy_code_outside_time_window(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    policy(idms, &client, START, vec![time_window("thu 01:00-02:00")]).await;
    let closing = thursday(2, 0);
    let before = closing - Duration::from_secs(10);
    let ident = session(idms, before, before, AuthType::Password, Source::Internal).await;

    let code = authorise_code(idms, &ident, before).await;
    assert_denied(client.exchange(idms, &code, closing).await);
    assert!(oauth2_sessions(idms).await.is_empty());
}

/// The device of a public client must be in the network, for the code and for a refresh.
#[idm_test]
async fn test_token_policy_source_of_a_public_client(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, PUBLIC).await;
    policy(
        idms,
        &client,
        START,
        vec![(
            Attribute::SignInPolicySourceCidr,
            Value::new_iutf8n("10.0.0.0/8"),
        )],
    )
    .await;
    let inside = client.at("10.1.2.3");
    let outside = client.at("192.0.2.1");
    let ident = session(
        idms,
        START,
        START,
        AuthType::Password,
        Source::Https(ip("10.1.2.3")),
    )
    .await;

    let code = authorise_code(idms, &ident, START).await;
    assert_denied(outside.exchange(idms, &code, START).await);
    // No address at all is not an allowed one, as at sign-in.
    assert_denied(client.exchange(idms, &code, START).await);
    let tokens = inside.exchange(idms, &code, START).await.expect("exchange");

    assert_denied(outside.refresh(idms, &tokens, thursday(2, 0)).await);
    inside
        .refresh(idms, &tokens, thursday(2, 5))
        .await
        .expect("refresh with the token that was denied");
}

/// A confidential client asks from its own server, whose address says nothing about the
/// person: only the sign-in is checked.
#[idm_test]
async fn test_token_policy_source_of_a_confidential_client(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    policy(
        idms,
        &client,
        START,
        vec![(
            Attribute::SignInPolicySourceCidr,
            Value::new_iutf8n("10.0.0.0/8"),
        )],
    )
    .await;
    let server = client.at("192.0.2.1");
    let inside = Source::Https(ip("10.1.2.3"));
    let ident = session(idms, START, START, AuthType::Password, inside).await;

    let code = authorise_code(idms, &ident, START).await;
    let tokens = server.exchange(idms, &code, START).await.expect("exchange");
    server
        .refresh(idms, &tokens, thursday(2, 0))
        .await
        .expect("refresh");

    let outside = Source::Https(ip("192.0.2.1"));
    let ident = session(idms, START, START, AuthType::Password, outside).await;
    assert!(matches!(
        authorise(idms, &ident, None, false, START).await,
        Err(Oauth2Error::AccessDenied)
    ));
}

/// A stricter policy takes effect at the next request, for the strength the session was
/// signed in with; a relaxed one lets the same refresh token work again.
#[idm_test]
async fn test_token_policy_strength_and_changed_policy(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let password = session(idms, START, START, AuthType::Password, Source::Internal).await;
    let passkey = session(idms, START, START, AuthType::Passkey, Source::Internal).await;

    // No policy: everything proceeds.
    let code = authorise_code(idms, &password, START).await;
    let weak = client.exchange(idms, &code, START).await.expect("exchange");
    let weak = client
        .refresh(idms, &weak, thursday(1, 45))
        .await
        .expect("refresh");
    let weak_code = authorise_code(idms, &password, thursday(1, 45)).await;

    policy(
        idms,
        &client,
        thursday(1, 45),
        vec![(
            Attribute::SignInPolicyCredentialTypeMinimum,
            CredentialType::Mfa.into(),
        )],
    )
    .await;
    assert_denied(client.exchange(idms, &weak_code, thursday(1, 45)).await);
    assert_denied(client.refresh(idms, &weak, thursday(2, 0)).await);

    let code = authorise_code(idms, &passkey, thursday(2, 0)).await;
    let strong = client
        .exchange(idms, &code, thursday(2, 0))
        .await
        .expect("exchange");
    client
        .refresh(idms, &strong, thursday(2, 15))
        .await
        .expect("refresh");

    change_policy(
        idms,
        thursday(2, 15),
        vec![Modify::Purged(Attribute::SignInPolicyCredentialTypeMinimum)],
    )
    .await;
    client
        .refresh(idms, &weak, thursday(2, 20))
        .await
        .expect("refresh with the token that was denied");
}

/// A session of testperson1, signed in at [`START`], that this server has not recorded.
pub(super) async fn unrecorded_session(idms: &IdmServer) -> Identity {
    let mut idms_prox_write = idms.proxy_write(START).await.expect("write txn");
    let uat = idms_prox_write
        .target_to_account(UUID_TESTPERSON_1)
        .expect("account")
        .to_userauthtoken(
            Uuid::new_v4(),
            SessionScope::ReadWrite,
            START,
            &ResolvedAccountPolicy::test_policy(),
        )
        .expect("uat");
    let ident = idms_prox_write
        .process_uat_to_identity(&uat, START, Source::Internal)
        .expect("identity");
    assert!(ident.get_session().is_none());
    ident
}

/// The person's session has not replicated to this server: the code, which was issued after
/// the check at sign-in, is accepted, but a refresh token needs the session.
#[idm_test]
async fn test_token_policy_strength_of_an_unknown_session(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let ident = unrecorded_session(idms).await;

    let code = authorise_code(idms, &ident, START).await;
    policy(
        idms,
        &client,
        START,
        vec![(
            Attribute::SignInPolicyCredentialTypeMinimum,
            CredentialType::Mfa.into(),
        )],
    )
    .await;
    let tokens = client.exchange(idms, &code, START).await.expect("exchange");
    let next = START + Duration::from_secs(10);
    assert_denied(client.refresh(idms, &tokens, next).await);
}

/// The maximum age is a requirement for signing in, which a renewal is not.
#[idm_test]
async fn test_token_policy_max_auth_age(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    policy(
        idms,
        &client,
        START,
        vec![(Attribute::SignInPolicyMaxAuthAge, Value::Uint32(300))],
    )
    .await;
    let ident = session(idms, START, START, AuthType::Password, Source::Internal).await;

    // The code is issued just in time, and exchanged a little later.
    let just_in_time = START + Duration::from_secs(299);
    let code = authorise_code(idms, &ident, just_in_time).await;
    let tokens = client
        .exchange(idms, &code, just_in_time + Duration::from_secs(30))
        .await
        .expect("exchange");
    client
        .refresh(idms, &tokens, thursday(3, 0))
        .await
        .expect("refresh");

    assert!(matches!(
        authorise(idms, &ident, None, false, thursday(3, 0)).await,
        Ok(AuthoriseResponse::ReauthenticationRequired { .. })
    ));
}

/// Report-only and the group scope work as at sign-in, with the memberships of now.
#[idm_test]
async fn test_token_policy_report_only_and_group(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let ident = session(idms, START, START, AuthType::Password, Source::Internal).await;
    let code = authorise_code(idms, &ident, START).await;
    let tokens = client.exchange(idms, &code, START).await.expect("exchange");

    // Outside its window, but only reported.
    policy(
        idms,
        &client,
        START,
        vec![
            time_window("sun 00:00-24:00"),
            (Attribute::SignInPolicyReportOnly, Value::new_bool(true)),
        ],
    )
    .await;
    let tokens = client
        .refresh(idms, &tokens, thursday(2, 0))
        .await
        .expect("a report-only policy denied");

    // Enforced, for a group the person isn't in.
    let group_uuid = Uuid::new_v4();
    let mut idms_prox_write = idms.proxy_write(thursday(2, 0)).await.expect("write txn");
    idms_prox_write
        .qs_write
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Group.to_value()),
            (Attribute::Name, Value::new_iname("sign_in_scoped")),
            (Attribute::Uuid, Value::Uuid(group_uuid))
        )])
        .expect("group");
    idms_prox_write.commit().expect("commit");
    change_policy(
        idms,
        thursday(2, 0),
        vec![
            Modify::Purged(Attribute::SignInPolicyReportOnly),
            Modify::Present(Attribute::SignInPolicyGroup, Value::ReferN(group_uuid)),
        ],
    )
    .await;
    let tokens = client
        .refresh(idms, &tokens, thursday(2, 10))
        .await
        .expect("the policy of another group denied");

    let mut idms_prox_write = idms.proxy_write(thursday(2, 10)).await.expect("write txn");
    idms_prox_write
        .qs_write
        .internal_modify_uuid(
            group_uuid,
            &ModifyList::new_append(Attribute::Member, Value::ReferN(UUID_TESTPERSON_1)),
        )
        .expect("modify group");
    idms_prox_write.commit().expect("commit");
    assert_denied(client.refresh(idms, &tokens, thursday(2, 20)).await);
}

/// With a policy, a code is worth nothing once the account or the session has ended. Without
/// one, the exchange is as before.
#[idm_test]
async fn test_token_policy_account_state(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let ident = session(idms, START, START, AuthType::Password, Source::Internal).await;
    let code = authorise_code(idms, &ident, START).await;

    let expired = Value::new_datetime_epoch(START - Duration::from_secs(1));
    modify_person(
        idms,
        START,
        vec![Modify::Present(Attribute::AccountExpire, expired)],
    )
    .await;
    client
        .exchange(idms, &code, START)
        .await
        .expect("exchange without a policy");

    // A policy without requirements.
    policy(idms, &client, START, vec![]).await;
    assert_denied(client.exchange(idms, &code, START).await);

    modify_person(idms, START, vec![Modify::Purged(Attribute::AccountExpire)]).await;
    client
        .exchange(idms, &code, START)
        .await
        .expect("exchange for a valid account");

    modify_person(
        idms,
        START,
        vec![Modify::Removed(
            Attribute::UserAuthTokenSession,
            PartialValue::Refer(ident.get_session_id()),
        )],
    )
    .await;
    assert_denied(client.exchange(idms, &code, START).await);
}

/// With a policy, renewals end with the session the person signed in with.
#[idm_test]
async fn test_token_policy_expired_session(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    policy(idms, &client, START, vec![]).await;
    let ident = session(idms, START, START, AuthType::Password, Source::Internal).await;
    let session_expiry = START + Duration::from_secs(u64::from(DEFAULT_AUTH_SESSION_EXPIRY));

    let code = authorise_code(idms, &ident, START).await;
    let tokens = client.exchange(idms, &code, START).await.expect("exchange");
    // Refresh tokens expire after 16 hours, so renew once in between.
    let tokens = client
        .refresh(idms, &tokens, START + Duration::from_secs(15 * 3600))
        .await
        .expect("refresh");
    let last = client
        .refresh(idms, &tokens, session_expiry - Duration::from_secs(1))
        .await
        .expect("refresh before the end of the session");
    assert_denied(client.refresh(idms, &last, session_expiry).await);
}

/// Create a service account with an API token that expires at `expiry`.
pub(super) async fn service_account_token(
    idms: &IdmServer,
    expiry: Option<Duration>,
) -> (Uuid, JwsCompact) {
    let service_account = Uuid::new_v4();
    let mut idms_prox_write = idms.proxy_write(START).await.expect("write txn");
    idms_prox_write
        .qs_write
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::Account.to_value()),
            (Attribute::Class, EntryClass::ServiceAccount.to_value()),
            (Attribute::Name, Value::new_iname("test_sign_in_sa")),
            (Attribute::Uuid, Value::Uuid(service_account)),
            (Attribute::DisplayName, Value::new_utf8s("test_sign_in_sa"))
        )])
        .expect("service account");
    let api_token = idms_prox_write
        .service_account_generate_api_token(
            &GenerateApiTokenEvent::new_internal(service_account, "token", expiry),
            START,
        )
        .expect("api token");
    idms_prox_write.commit().expect("commit");
    (service_account, api_token)
}

/// A service account that signs in to the client with its API token: with a policy, renewals
/// end when the API token expires, and a code is worth nothing once the API token is deleted.
#[idm_test]
async fn test_token_policy_api_token_sign_in(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    policy(idms, &client, START, vec![]).await;
    let (service_account, api_token) = service_account_token(idms, Some(thursday(2, 0))).await;
    let ident = idms
        .proxy_read()
        .await
        .expect("read txn")
        .validate_client_auth_info_to_ident(ClientAuthInfo::from(api_token), START)
        .expect("identity");

    let code = authorise_code(idms, &ident, START).await;
    let tokens = client.exchange(idms, &code, START).await.expect("exchange");
    let tokens = client
        .refresh(idms, &tokens, thursday(1, 59))
        .await
        .expect("refresh before the expiry of the API token");
    let code = authorise_code(idms, &ident, thursday(1, 59) + Duration::from_secs(30)).await;
    assert_denied(client.refresh(idms, &tokens, thursday(2, 0)).await);

    let deleted_at = thursday(2, 0) + Duration::from_secs(10);
    let mut idms_prox_write = idms.proxy_write(deleted_at).await.expect("write txn");
    idms_prox_write
        .service_account_destroy_api_token(&DestroyApiTokenEvent::new_internal(
            service_account,
            ident.get_session_id(),
        ))
        .expect("destroy api token");
    idms_prox_write.commit().expect("commit");
    assert_denied(client.exchange(idms, &code, deleted_at).await);
}

/// The tokens a service account got by exchanging its API token are not a person's sign-in:
/// neither the exchange nor the refresh is evaluated.
#[idm_test]
async fn test_token_policy_service_account_token_exchange(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, PUBLIC).await;
    policy(idms, &client, START, vec![time_window("sun 00:00-24:00")]).await;

    let (_, api_token) = service_account_token(idms, None).await;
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
    client
        .refresh(idms, &tokens, thursday(2, 0))
        .await
        .expect("refresh");
}

/// A denial is audited with the policy and its reasons; the client only gets
/// `invalid_grant`.
#[idm_test(audit = 1)]
async fn test_token_policy_audit(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
    idms_audit: &mut IdmServerAudit,
) {
    let client = TestClient::new(idms, PUBLIC).await;
    policy(
        idms,
        &client,
        START,
        vec![
            time_window("thu 01:00-02:00"),
            (
                Attribute::SignInPolicySourceCidr,
                Value::new_iutf8n("10.0.0.0/8"),
            ),
        ],
    )
    .await;
    let source = Source::Https(ip("10.1.2.3"));
    let ident = session(idms, START, START, AuthType::Passkey, source).await;
    let device = client.at("10.1.2.3");
    let code = authorise_code(idms, &ident, START).await;
    let tokens = device.exchange(idms, &code, START).await.expect("exchange");
    // Nothing was denied so far.
    assert!(idms_audit
        .next_event_of(AuditEventType::PolicyDecision)
        .is_none());

    // A denied refresh.
    let denied_at = thursday(2, 10);
    assert_denied(
        client
            .at("192.0.2.1")
            .refresh(idms, &tokens, denied_at)
            .await,
    );
    let event = idms_audit
        .next_event_of(AuditEventType::PolicyDecision)
        .expect("policy.decision");
    assert_eq!(event.outcome, AuditOutcome::Denied);
    assert_eq!(event.reason.as_deref(), Some("source_cidr,time_window"));
    assert_eq!(event.time, OffsetDateTime::UNIX_EPOCH + denied_at);
    let actor = event.actor.expect("actor");
    assert_eq!(actor.uuid, UUID_TESTPERSON_1);
    assert_eq!(actor.session_id, Some(ident.get_session_id()));
    assert_eq!(actor.auth_method, Some(AuthMethod::Passkey));
    assert_eq!(event.target.expect("target").uuid, Some(client.uuid));
    assert_eq!(event.details.policy.as_deref(), Some("test_sign_in_policy"));
    assert_eq!(event.details.client_id.as_deref(), Some(RS_NAME));
    assert_eq!(event.details.grant_type.as_deref(), Some("refresh_token"));
    assert_eq!(
        event.details.session_id.as_ref(),
        oauth2_sessions(idms).await.keys().next()
    );
    let event = idms_audit
        .next_event_of(AuditEventType::OAuth2TokenDenied)
        .expect("oauth2.token_denied");
    assert_eq!(event.reason.as_deref(), Some("invalid_grant"));

    // A denied sign-in is reported too, without a grant type.
    assert!(matches!(
        authorise(idms, &ident, None, false, denied_at).await,
        Err(Oauth2Error::AccessDenied)
    ));
    let event = idms_audit
        .next_event_of(AuditEventType::PolicyDecision)
        .expect("policy.decision");
    assert_eq!(event.outcome, AuditOutcome::Denied);
    assert_eq!(event.reason.as_deref(), Some("time_window"));
    assert_eq!(event.details.grant_type, None);
}
