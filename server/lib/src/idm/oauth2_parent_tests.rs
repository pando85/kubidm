//! Kubidm: OAuth2 sessions whose parent is not a session of the account: a TLS client certificate,
//! or an API token. They last as long as their parent does.

use compact_jwt::JweCompact;
use crypto_glue::{
    traits::DecodePem,
    x509::{x509_digest_public_key_sha256, Certificate},
};
use kubidm_proto::oauth2::{AccessTokenIntrospectRequest, AccessTokenResponse, ClientPostAuth};
use std::str::FromStr;
use time::OffsetDateTime;

use super::authentication::ClientCertInfo;
use super::oauth2::Oauth2Error;
use super::server::{IdmServer, IdmServerDelayed, IdmServerTransaction, ParentSession};
use super::signin_policy::token_tests::{
    authorise_code, service_account_token, TestClient, CONFIDENTIAL,
};
use crate::prelude::*;

const CERTIFICATE: Uuid = uuid!("0c4d3f9b-8f0e-4b0e-9a57-0e0b5a0f7d21");
/// TEST_X509_CERT_DATA is valid until 2025-08-03 03:31:03 UTC.
const NOT_AFTER: Duration = Duration::from_secs(1754191863);
const START: Duration = Duration::from_secs(1754191863 - 86400);

fn after(minutes: u64) -> Duration {
    START + Duration::from_secs(minutes * 60)
}

async fn modify(idms: &IdmServer, ct: Duration, uuid: Uuid, modify: Modify) {
    let mut txn = idms.proxy_write(ct).await.expect("write txn");
    txn.qs_write
        .internal_modify_uuid(uuid, &ModifyList::new_list(vec![modify]))
        .expect("modify");
    txn.commit().expect("commit");
}

/// Any change of the account, which makes the server look at all of its sessions.
async fn change_account(idms: &IdmServer, ct: Duration, uuid: Uuid) {
    let text = format!("changed at {ct:?}");
    let change = Modify::Present(Attribute::DisplayName, Value::new_utf8s(&text));
    let mut txn = idms.proxy_write(ct).await.expect("write txn");
    txn.qs_write
        .internal_modify_uuid(
            uuid,
            &ModifyList::new_list(vec![Modify::Purged(Attribute::DisplayName), change]),
        )
        .expect("modify");
    txn.commit().expect("commit");
}

/// testperson1 signs in to the client with a certificate.
async fn certificate_sign_in(
    idms: &IdmServer,
    client: &TestClient,
    ct: Duration,
) -> AccessTokenResponse {
    let mut txn = idms.proxy_write(ct).await.expect("write txn");
    txn.qs_write
        .internal_create(vec![entry_init!(
            (Attribute::Class, EntryClass::Object.to_value()),
            (Attribute::Class, EntryClass::ClientCertificate.to_value()),
            (Attribute::Uuid, Value::Uuid(CERTIFICATE)),
            (Attribute::Refers, Value::Refer(UUID_TESTPERSON_1)),
            (
                Attribute::Certificate,
                Value::Certificate(Box::new(certificate()))
            )
        )])
        .expect("create");
    txn.commit().expect("commit");

    let code = authorise_code(idms, &certificate_identity(idms, ct).await, ct).await;
    client.exchange(idms, &code, ct).await.expect("exchange")
}

fn certificate() -> Certificate {
    Certificate::from_pem(TEST_X509_CERT_DATA).expect("certificate")
}

async fn certificate_identity(idms: &IdmServer, ct: Duration) -> Identity {
    let certificate = certificate();
    let public_key_s256 = x509_digest_public_key_sha256(&certificate).expect("public key");
    let auth = ClientAuthInfo::from(ClientCertInfo {
        public_key_s256,
        certificate,
    });
    identity(idms, auth, ct).await
}

async fn identity(idms: &IdmServer, auth: ClientAuthInfo, ct: Duration) -> Identity {
    idms.proxy_read()
        .await
        .expect("read txn")
        .validate_client_auth_info_to_ident(auth, ct)
        .expect("identity")
}

async fn delete_certificate(idms: &IdmServer, ct: Duration) {
    let mut txn = idms.proxy_write(ct).await.expect("write txn");
    txn.qs_write
        .internal_delete_uuid(CERTIFICATE)
        .expect("delete");
    txn.commit().expect("commit");
}

async fn sign_in(
    idms: &IdmServer,
    client: &TestClient,
    auth: ClientAuthInfo,
    ct: Duration,
) -> AccessTokenResponse {
    let ident = identity(idms, auth, ct).await;
    let code = authorise_code(idms, &ident, ct).await;
    client.exchange(idms, &code, ct).await.expect("exchange")
}

/// What introspection and userinfo say.
async fn active(idms: &IdmServer, tokens: &AccessTokenResponse, ct: Duration) -> (bool, bool) {
    let request = AccessTokenIntrospectRequest {
        token: tokens.access_token.clone(),
        token_type_hint: None,
        client_post_auth: ClientPostAuth::default(),
    };
    let access_token = JweCompact::from_str(&tokens.access_token).expect("access token");
    let mut txn = idms.proxy_read().await.expect("read txn");
    let introspect = txn
        .check_oauth2_token_introspect(&request, ct)
        .expect("introspect")
        .active;
    let userinfo = txn
        .oauth2_openid_userinfo("test_resource_server", &access_token.into(), ct)
        .is_ok();
    (introspect, userinfo)
}

#[idm_test]
async fn test_oauth2_certificate_session_lasts(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let tokens = certificate_sign_in(idms, &client, START).await;

    // The access token is valid for 15 minutes, and the grace window is 5.
    for minutes in [1, 6, 14] {
        assert_eq!(
            active(idms, &tokens, after(minutes)).await,
            (true, true),
            "after {minutes} minutes"
        );
    }

    change_account(idms, after(14), UUID_TESTPERSON_1).await;
    assert_eq!(active(idms, &tokens, after(14)).await, (true, true));

    let tokens = client
        .refresh(idms, &tokens, after(60))
        .await
        .expect("refresh");
    change_account(idms, after(120), UUID_TESTPERSON_1).await;
    let tokens = client
        .refresh(idms, &tokens, after(180))
        .await
        .expect("refresh after a change of the account");

    // Without the certificate it ends at once.
    delete_certificate(idms, after(181)).await;
    assert_eq!(active(idms, &tokens, after(181)).await, (false, false));
    assert_eq!(
        client.refresh(idms, &tokens, after(181)).await.err(),
        Some(Oauth2Error::InvalidGrant)
    );
}

#[idm_test]
async fn test_oauth2_certificate_session_expires(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let start = NOT_AFTER - Duration::from_secs(60);
    let tokens = certificate_sign_in(idms, &client, start).await;
    assert_eq!(active(idms, &tokens, NOT_AFTER).await, (true, true));

    let expired = NOT_AFTER + Duration::from_secs(1);
    assert_eq!(active(idms, &tokens, expired).await, (false, false));
    assert_eq!(
        client.refresh(idms, &tokens, expired).await.err(),
        Some(Oauth2Error::InvalidGrant)
    );
}

/// The certificate is given to someone else.
#[idm_test]
async fn test_oauth2_certificate_session_other_account(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let tokens = certificate_sign_in(idms, &client, START).await;
    let mut txn = idms.proxy_write(after(1)).await.expect("write txn");
    txn.qs_write
        .internal_modify_uuid(
            CERTIFICATE,
            &ModifyList::new_purge_and_set(Attribute::Refers, Value::Refer(UUID_ADMIN)),
        )
        .expect("modify");
    txn.commit().expect("commit");
    assert_eq!(active(idms, &tokens, after(1)).await, (false, false));
}

/// A service account that signs in to a client with its API token.
#[idm_test]
async fn test_oauth2_api_token_session_lasts(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let (account, api_token) = service_account_token(idms, None).await;
    let tokens = sign_in(idms, &client, api_token.into(), START).await;

    change_account(idms, after(6), account).await;
    assert_eq!(active(idms, &tokens, after(6)).await, (true, true));
    let tokens = client
        .refresh(idms, &tokens, after(7))
        .await
        .expect("refresh");

    modify(
        idms,
        after(13),
        account,
        Modify::Purged(Attribute::ApiTokenSession),
    )
    .await;
    assert_eq!(active(idms, &tokens, after(13)).await, (false, false));
}

#[idm_test]
async fn test_oauth2_api_token_session_expires(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let (account, api_token) = service_account_token(idms, Some(after(10))).await;
    let tokens = sign_in(idms, &client, api_token.into(), START).await;
    let before = after(10) - Duration::from_secs(1);
    change_account(idms, before, account).await;
    assert_eq!(active(idms, &tokens, before).await, (true, true));

    assert_eq!(active(idms, &tokens, after(10)).await, (false, false));
    assert_eq!(
        client.refresh(idms, &tokens, after(10)).await.err(),
        Some(Oauth2Error::InvalidGrant)
    );
}

/// The certificate is deleted just after the sign-in. That ends it, and the code can't be used. It
/// makes no difference when the recycle bin is purged.
#[idm_test]
async fn test_oauth2_certificate_deleted(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let tokens = certificate_sign_in(idms, &client, START).await;
    let ident = certificate_identity(idms, START).await;
    let code = authorise_code(idms, &ident, after(1)).await;

    delete_certificate(idms, after(1)).await;
    let refused = Some(Oauth2Error::InvalidGrant);
    assert_eq!(active(idms, &tokens, after(1)).await, (false, false));
    assert_eq!(client.exchange(idms, &code, after(1)).await.err(), refused);
    assert_eq!(client.refresh(idms, &tokens, after(1)).await.err(), refused);

    let later = after(2) + Duration::from_secs(RECYCLEBIN_MAX_AGE);
    let mut txn = idms.proxy_write(later).await.expect("write txn");
    txn.qs_write.purge_recycled().expect("purge");
    let account = txn
        .qs_write
        .internal_search_uuid(UUID_TESTPERSON_1)
        .expect("account");
    assert_eq!(
        txn.oauth2_parent_session(&account, CERTIFICATE, later),
        Ok(ParentSession::Ended)
    );
}

/// The API token is deleted just after the sign-in. A client that refreshes often can't go on, and
/// the code can't be used.
#[idm_test]
async fn test_oauth2_api_token_deleted(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let (account, api_token) = service_account_token(idms, None).await;
    let tokens = sign_in(idms, &client, api_token.clone().into(), START).await;
    let ident = identity(idms, api_token.into(), START).await;
    let code = authorise_code(idms, &ident, after(1)).await;

    let delete = Modify::Purged(Attribute::ApiTokenSession);
    modify(idms, after(1), account, delete).await;
    let refused = Some(Oauth2Error::InvalidGrant);
    assert_eq!(client.exchange(idms, &code, after(1)).await.err(), refused);
    assert_eq!(client.refresh(idms, &tokens, after(1)).await.err(), refused);
}

/// The session of a person that is not known here yet is accepted, but frequent refreshes don't make
/// that last longer than the grace window of the sign-in.
#[idm_test]
async fn test_oauth2_refresh_with_unknown_session(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let entry = idms
        .proxy_read()
        .await
        .expect("read txn")
        .qs_read
        .internal_search_uuid(UUID_TESTPERSON_1)
        .expect("account");
    let ident = Identity::new(
        IdentType::User(IdentUser { entry }),
        Source::Internal,
        Uuid::new_v4(),
        AccessScope::ReadOnly,
        Limits::default(),
        Some(OffsetDateTime::UNIX_EPOCH + START),
    );

    let code = authorise_code(idms, &ident, START).await;
    let mut tokens = client.exchange(idms, &code, START).await.expect("exchange");
    for minutes in [2, 4] {
        tokens = client
            .refresh(idms, &tokens, after(minutes))
            .await
            .expect("refresh in the grace window");
    }
    assert_eq!(
        client.refresh(idms, &tokens, after(6)).await.err(),
        Some(Oauth2Error::InvalidGrant)
    );
}

/// Someone signs out in the minute before the client exchanges its code.
#[idm_test]
async fn test_oauth2_code_of_an_ended_session(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
) {
    use super::signin_policy::idm_tests::session;
    use crate::value::AuthType;

    let client = TestClient::new(idms, CONFIDENTIAL).await;
    let ident = session(idms, START, START, AuthType::Password, Source::Internal).await;
    let code = authorise_code(idms, &ident, START).await;
    let sign_out = Modify::Removed(
        Attribute::UserAuthTokenSession,
        PartialValue::Refer(ident.get_session_id()),
    );
    modify(idms, START, UUID_TESTPERSON_1, sign_out).await;
    assert_eq!(
        client.exchange(idms, &code, START).await.err(),
        Some(Oauth2Error::InvalidGrant)
    );
}
