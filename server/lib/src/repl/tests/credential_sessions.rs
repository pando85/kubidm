//! Kubidm: a credential is removed on one server while a session of it starts on another one.
//!
//! Only a change of the account ends the sessions whose credential is gone, and replication is not
//! such a change. So the merged account can hold a live session without its credential, and each
//! server must refuse it when it is used.
//!
//! Also: somebody else ends a session on one server while the person signs in on another one.

use super::{
    assert_repl_entry_equal, repl_entry, repl_initialise, repl_modify, repl_pull, repl_settle,
    repl_settle_pair, FirstPull,
};
use crate::credential::{tests::webauthn_credential, Credential};
use crate::idm::account::{Account, DestroySessionTokenEvent};
use crate::idm::accountpolicy::ResolvedAccountPolicy;
use crate::idm::authentication::AuthState;
use crate::idm::delayed::{AuthSessionRecord, DelayedAction};
use crate::idm::event::{AuthEvent, AuthResult};
use crate::idm::oauth2::Oauth2Error;
use crate::idm::server::{IdmServer, IdmServerDelayed, IdmServerTransaction};
use crate::idm::signin_policy::token_tests::{authorise_code, TestClient, CONFIDENTIAL};
use crate::prelude::*;
use crate::value::{AuthType, SessionState};
use compact_jwt::{JweCompact, JwsCompact};
use kubidm_lib_crypto::CryptoPolicy;
use kubidm_proto::internal::UserAuthToken;
use kubidm_proto::oauth2::{
    AccessTokenIntrospectRequest, AccessTokenRequest, AccessTokenResponse, ClientPostAuth,
    GrantTypeReq,
};
use kubidm_proto::v1::{AuthIssueSession, AuthMech};
use std::str::FromStr;
use time::OffsetDateTime;
use webauthn_rs::prelude::Passkey;

const OLD_PASSWORD: &str = "the password that is replaced";
const NEW_PASSWORD: &str = "the password that replaces it";
const CLIENT_ID: &str = "test_resource_server";

struct Server {
    idms: IdmServer,
    delayed: IdmServerDelayed,
}

impl Server {
    async fn start(server: &QueryServer, ct: Duration) -> Self {
        let origin = Url::parse("https://idm.example.com").expect("url");
        let (idms, delayed, _audit) = IdmServer::new(server.clone(), &origin, true, ct)
            .await
            .expect("Unable to start the IDM server");
        Server { idms, delayed }
    }

    /// testperson1 signs in, and the session is recorded.
    async fn sign_in(&mut self, password: &str, ct: Duration) -> JwsCompact {
        let mut auth_txn = self.idms.auth().await.expect("auth txn");
        let AuthResult { sessionid, .. } = auth_txn
            .auth(
                &AuthEvent::named_init("testperson1"),
                ct,
                Source::Internal.into(),
            )
            .await
            .expect("init");
        for step in [
            AuthEvent::begin_mech(sessionid, AuthMech::Password),
            AuthEvent::cred_step_password(sessionid, password),
        ] {
            let result = auth_txn
                .auth(&step, ct, Source::Internal.into())
                .await
                .expect("auth step");
            if let AuthState::Success(token, AuthIssueSession::Token) = result.state {
                auth_txn.commit().expect("commit");
                let record = self.delayed.try_recv().expect("no session record");
                assert!(matches!(record, DelayedAction::AuthSessionRecord(_)));
                assert_eq!(self.idms.delayed_action(ct, record).await, Ok(true));
                return *token;
            }
        }
        panic!("the sign-in failed");
    }

    async fn identity(&self, token: &JwsCompact, ct: Duration) -> Result<Identity, OperationError> {
        self.idms
            .proxy_read()
            .await
            .expect("read txn")
            .validate_client_auth_info_to_ident(token.clone().into(), ct)
    }

    async fn introspect_active(&self, tokens: &AccessTokenResponse, ct: Duration) -> bool {
        let request = AccessTokenIntrospectRequest {
            token: tokens.access_token.clone(),
            token_type_hint: None,
            client_post_auth: ClientPostAuth::default(),
        };
        self.idms
            .proxy_read()
            .await
            .expect("read txn")
            .check_oauth2_token_introspect(&request, ct)
            .expect("introspect")
            .active
    }

    /// The OAuth2 client signs in as itself, with the secret that it has on this server.
    async fn client_credentials(&self, client: Uuid, ct: Duration) -> AccessTokenResponse {
        let mut txn = self.idms.proxy_write(ct).await.expect("write txn");
        let client_secret = txn
            .qs_write
            .internal_search_uuid(client)
            .expect("client")
            .get_ava_single_secret(Attribute::OAuth2RsBasicSecret)
            .map(str::to_string);
        let request = AccessTokenRequest {
            grant_type: GrantTypeReq::ClientCredentials { scope: None },
            client_post_auth: ClientPostAuth {
                client_id: Some(CLIENT_ID.to_string()),
                client_secret,
            },
        };
        let tokens = txn
            .check_oauth2_token_exchange(&ClientAuthInfo::none(), &request, ct)
            .expect("client credentials");
        txn.commit().expect("commit");
        tokens
    }

    /// A change through the IDM server. That also makes it load the clients again.
    async fn modify(&self, uuid: Uuid, modify: Modify, ct: Duration) {
        let mut txn = self.idms.proxy_write(ct).await.expect("write txn");
        txn.qs_write
            .internal_modify_uuid(uuid, &ModifyList::new_list(vec![modify]))
            .expect("modify");
        txn.commit().expect("commit");
    }

    async fn userinfo_ok(&self, tokens: &AccessTokenResponse, ct: Duration) -> bool {
        self.idms
            .proxy_read()
            .await
            .expect("read txn")
            .oauth2_openid_userinfo(
                CLIENT_ID,
                &JweCompact::from_str(&tokens.access_token)
                    .expect("access token")
                    .into(),
                ct,
            )
            .is_ok()
    }
}

fn set_password(password: &str, ct: Duration) -> Vec<Modify> {
    let cred = Credential::new_password_only(
        &CryptoPolicy::minimum(),
        password,
        OffsetDateTime::UNIX_EPOCH + ct,
    )
    .expect("credential");
    vec![
        Modify::Purged(Attribute::PrimaryCredential),
        Modify::Present(
            Attribute::PrimaryCredential,
            Value::Cred("primary".to_string(), cred),
        ),
    ]
}

/// Someone signs in with a password on B and uses an OAuth2 client, while the password is
/// replaced on A.
async fn password_replaced(a: &QueryServer, b: &QueryServer, first: FirstPull) {
    let ct = duration_from_epoch_now();
    let at = |secs: u64| ct + Duration::from_secs(secs);

    let mut server_b = Server::start(b, ct).await;
    let client = TestClient::new(&server_b.idms, CONFIDENTIAL).await;
    repl_modify(b, ct, UUID_TESTPERSON_1, set_password(OLD_PASSWORD, ct)).await;
    let mut from_txn = b.read().await.unwrap();
    let mut to_txn = a.write(ct).await.unwrap();
    repl_initialise(&mut from_txn, &mut to_txn).expect("Failed to refresh");
    to_txn.commit().expect("Failed to commit");
    drop(from_txn);
    let server_a = Server::start(a, ct).await;

    let old = server_b.sign_in(OLD_PASSWORD, at(10)).await;
    let ident = server_b
        .identity(&old, at(11))
        .await
        .expect("the session is not valid before the change");
    let code = authorise_code(&server_b.idms, &ident, at(11)).await;
    let old_client = client
        .exchange(&server_b.idms, &code, at(12))
        .await
        .expect("exchange");
    // So that the checks below fail for the right reason.
    assert!(server_b.introspect_active(&old_client, at(13)).await);
    assert!(server_b.userinfo_ok(&old_client, at(13)).await);

    let unused_code = authorise_code(&server_b.idms, &ident, at(13)).await;

    let modify = set_password(NEW_PASSWORD, at(20));
    repl_modify(a, at(20), UUID_TESTPERSON_1, modify).await;
    repl_settle_pair(a, b, first, at(30)).await;

    // The session is not revoked by replication. If this fails, the checks below no longer test
    // what they are for.
    let entry = repl_entry(b, UUID_TESTPERSON_1).await;
    assert!(entry
        .get_ava_as_session_map(Attribute::UserAuthTokenSession)
        .expect("no sessions")
        .values()
        .all(|session| !matches!(session.state, SessionState::RevokedAt(_))));

    // A client that only reads the ID token must not sign the person in either.
    for (name, server) in [("A", &server_a), ("B", &server_b)] {
        assert_eq!(
            client
                .exchange(&server.idms, &unused_code, at(31))
                .await
                .err(),
            Some(Oauth2Error::InvalidGrant),
            "{name} exchanges the code of the session"
        );
    }

    // In the grace window and after it. The access token is valid for 15 minutes.
    let after_grace = at(12) + AUTH_TOKEN_GRACE_WINDOW + Duration::from_secs(1);
    for (name, server) in [("A", &server_a), ("B", &server_b)] {
        for ct in [at(31), after_grace] {
            assert_eq!(
                server.identity(&old, ct).await.err(),
                Some(OperationError::SessionExpired),
                "{name} accepts the session of the old password"
            );
            assert!(
                !server.introspect_active(&old_client, ct).await,
                "the OAuth2 token of the session is active on {name}"
            );
            assert!(
                !server.userinfo_ok(&old_client, ct).await,
                "{name} answers userinfo for the session"
            );
            assert_eq!(
                client.refresh(&server.idms, &old_client, ct).await.err(),
                Some(Oauth2Error::InvalidGrant),
                "{name} renews the OAuth2 session"
            );
        }
    }

    // A session of the new password is accepted everywhere, and so are its tokens.
    let start = after_grace + Duration::from_secs(1);
    let new = server_b.sign_in(NEW_PASSWORD, start).await;
    let ident = server_b.identity(&new, start).await.expect("new session");
    let code = authorise_code(&server_b.idms, &ident, start).await;
    let new_client = client
        .exchange(&server_b.idms, &code, start)
        .await
        .expect("exchange");
    repl_settle(&[a, b], start).await;
    let after_grace = start + AUTH_TOKEN_GRACE_WINDOW + Duration::from_secs(1);
    for (name, server) in [("A", &server_a), ("B", &server_b)] {
        assert!(
            server.identity(&new, after_grace).await.is_ok(),
            "{name} refuses the session of the new password"
        );
        assert!(server.introspect_active(&new_client, after_grace).await);
        assert!(server.userinfo_ok(&new_client, after_grace).await);
    }
    client
        .refresh(&server_a.idms, &new_client, after_grace)
        .await
        .expect("refresh");
}

#[qs_pair_test]
async fn test_repl_password_replaced_vs_sign_in_b_first(a: &QueryServer, b: &QueryServer) {
    password_replaced(a, b, FirstPull::BFromA).await
}

#[qs_pair_test]
async fn test_repl_password_replaced_vs_sign_in_a_first(a: &QueryServer, b: &QueryServer) {
    password_replaced(a, b, FirstPull::AFromB).await
}

fn passkey(id: u8) -> (Uuid, Modify) {
    let uuid = Uuid::new_v4();
    let key = Passkey::from(webauthn_credential(&[id; 16], 0));
    let value = Value::Passkey(uuid, format!("passkey {id}"), key);
    (uuid, Modify::Present(Attribute::PassKeys, value))
}

/// Start a session that was issued by the passkey, like a sign-in does.
async fn passkey_session(idms: &IdmServer, cred_id: Uuid, ct: Duration) -> UserAuthToken {
    let session_id = Uuid::new_v4();
    let mut txn = idms.proxy_write(ct).await.expect("write txn");
    let uat = txn
        .target_to_account(UUID_TESTPERSON_1)
        .expect("account")
        .to_userauthtoken(
            session_id,
            SessionScope::PrivilegeCapable,
            ct,
            &ResolvedAccountPolicy::test_policy(),
        )
        .expect("uat");
    txn.process_authsessionrecord(&AuthSessionRecord {
        target_uuid: UUID_TESTPERSON_1,
        session_id,
        cred_id,
        label: "Auth Session".to_string(),
        expiry: uat.expiry,
        issued_at: uat.issued_at,
        issued_by: IdentityId::User(UUID_TESTPERSON_1),
        scope: SessionScope::PrivilegeCapable,
        type_: AuthType::Passkey,
        ext_metadata: Default::default(),
    })
    .expect("session record");
    txn.commit().expect("commit");
    uat
}

/// Someone signs in with each of two passkeys on B, while one of them is removed on A. Only the
/// session of that one ends.
async fn passkey_removed(a: &QueryServer, b: &QueryServer, first: FirstPull) {
    let ct = duration_from_epoch_now();
    let at = |secs: u64| ct + Duration::from_secs(secs);

    let (removed, removed_modify) = passkey(1);
    let (kept, kept_modify) = passkey(2);
    let mut txn = b.write(ct).await.unwrap();
    txn.internal_create(vec![E_TESTPERSON_1.clone()])
        .expect("Failed to create the person");
    txn.commit().expect("Failed to commit");
    let modify = vec![removed_modify, kept_modify];
    repl_modify(b, ct, UUID_TESTPERSON_1, modify).await;
    let mut from_txn = b.read().await.unwrap();
    let mut to_txn = a.write(ct).await.unwrap();
    repl_initialise(&mut from_txn, &mut to_txn).expect("Failed to refresh");
    to_txn.commit().expect("Failed to commit");
    drop(from_txn);

    let server_b = Server::start(b, ct).await;
    let removed_uat = passkey_session(&server_b.idms, removed, at(10)).await;
    let kept_uat = passkey_session(&server_b.idms, kept, at(11)).await;

    let modify = vec![Modify::Removed(
        Attribute::PassKeys,
        PartialValue::Passkey(removed),
    )];
    repl_modify(a, at(20), UUID_TESTPERSON_1, modify).await;
    repl_settle_pair(a, b, first, at(30)).await;

    for (name, server) in [("A", a), ("B", b)] {
        let entry = repl_entry(server, UUID_TESTPERSON_1).await;
        assert!(
            !Account::check_user_auth_token_valid(at(31), &removed_uat, &entry),
            "{name} accepts the session of the removed passkey"
        );
        assert!(
            Account::check_user_auth_token_valid(at(31), &kept_uat, &entry),
            "{name} refuses the session of the other passkey"
        );
    }
}

#[qs_pair_test]
async fn test_repl_passkey_removed_vs_sign_in_b_first(a: &QueryServer, b: &QueryServer) {
    passkey_removed(a, b, FirstPull::BFromA).await
}

#[qs_pair_test]
async fn test_repl_passkey_removed_vs_sign_in_a_first(a: &QueryServer, b: &QueryServer) {
    passkey_removed(a, b, FirstPull::AFromB).await
}

/// The password is replaced on A, which knows the session. Before B learns of it, a client gets
/// tokens there. A does not know that OAuth2 session, but it knows that its parent has ended.
#[qs_pair_test]
async fn test_repl_oauth2_session_unknown_parent_ended(a: &QueryServer, b: &QueryServer) {
    let ct = duration_from_epoch_now();
    let at = |secs: u64| ct + Duration::from_secs(secs);

    let mut server_b = Server::start(b, ct).await;
    let client = TestClient::new(&server_b.idms, CONFIDENTIAL).await;
    repl_modify(b, ct, UUID_TESTPERSON_1, set_password(OLD_PASSWORD, ct)).await;
    let session = server_b.sign_in(OLD_PASSWORD, at(1)).await;
    let mut from_txn = b.read().await.unwrap();
    let mut to_txn = a.write(at(2)).await.unwrap();
    repl_initialise(&mut from_txn, &mut to_txn).expect("Failed to refresh");
    to_txn.commit().expect("Failed to commit");
    drop(from_txn);
    let server_a = Server::start(a, at(3)).await;

    let ident = server_b.identity(&session, at(10)).await.expect("session");
    let code = authorise_code(&server_b.idms, &ident, at(10)).await;
    let tokens = client
        .exchange(&server_b.idms, &code, at(11))
        .await
        .expect("exchange");
    // Not known yet, so the grace window applies.
    assert!(server_a.introspect_active(&tokens, at(12)).await);

    let modify = set_password(NEW_PASSWORD, at(20));
    repl_modify(a, at(20), UUID_TESTPERSON_1, modify).await;
    assert!(!server_a.introspect_active(&tokens, at(21)).await);
    assert!(!server_a.userinfo_ok(&tokens, at(21)).await);
}

/// The secret of an OAuth2 client is reset on A, and before B learns of it the client signs in as
/// itself there, with the old secret.
async fn client_secret_reset(a: &QueryServer, b: &QueryServer, first: FirstPull) {
    let ct = duration_from_epoch_now();
    let at = |secs: u64| ct + Duration::from_secs(secs);

    let server_b = Server::start(b, ct).await;
    TestClient::new(&server_b.idms, CONFIDENTIAL).await;
    let client = b
        .read()
        .await
        .unwrap()
        .internal_search(filter!(f_eq(
            Attribute::Name,
            PartialValue::new_iname(CLIENT_ID)
        )))
        .expect("search")
        .pop()
        .expect("client")
        .get_uuid();
    let known = server_b.client_credentials(client, at(1)).await;
    let mut from_txn = b.read().await.unwrap();
    let mut to_txn = a.write(at(2)).await.unwrap();
    repl_initialise(&mut from_txn, &mut to_txn).expect("Failed to refresh");
    to_txn.commit().expect("Failed to commit");
    drop(from_txn);
    let server_a = Server::start(a, at(3)).await;

    let reset = Modify::Purged(Attribute::OAuth2RsBasicSecret);
    server_a.modify(client, reset, at(10)).await;
    let new_a = server_a.client_credentials(client, at(11)).await;
    let old = server_b.client_credentials(client, at(20)).await;
    assert!(!server_a.introspect_active(&known, at(21)).await);
    assert!(server_b.introspect_active(&old, at(21)).await);

    repl_settle_pair(a, b, first, at(30)).await;
    // Before any other change: that would hide that a server did not send its result.
    assert_repl_entry_equal(&[a, b], client).await;
    assert!(!server_a.introspect_active(&old, at(31)).await);
    // This change is only for the test: the pull above was made without the IDM server.
    let change = Modify::Present(Attribute::Description, Value::new_utf8s("changed on B"));
    server_b.modify(client, change, at(39)).await;
    let new_b = server_b.client_credentials(client, at(40)).await;
    repl_settle(&[a, b], at(50)).await;

    assert_repl_entry_equal(&[a, b], client).await;
    for (name, server) in [("A", &server_a), ("B", &server_b)] {
        for (tokens, active) in [
            (&known, false),
            (&old, false),
            (&new_a, true),
            (&new_b, true),
        ] {
            assert_eq!(
                server.introspect_active(tokens, at(60)).await,
                active,
                "wrong state on {name}"
            );
        }
    }

    // Another change of the client that replicates leaves the sessions alone.
    let change = Modify::Purged(Attribute::Description);
    repl_modify(a, at(70), client, vec![change]).await;
    assert!(repl_pull(a, b, at(71)).await);
    assert!(server_b.introspect_active(&new_a, at(72)).await);
    assert!(server_b.introspect_active(&new_b, at(72)).await);
}

#[qs_pair_test]
async fn test_repl_client_secret_reset_a_first(a: &QueryServer, b: &QueryServer) {
    client_secret_reset(a, b, FirstPull::AFromB).await
}

#[qs_pair_test]
async fn test_repl_client_secret_reset_b_first(a: &QueryServer, b: &QueryServer) {
    client_secret_reset(a, b, FirstPull::BFromA).await
}

/// The service desk ends a session of a person on A. Before B learns of it, the person signs in
/// again there. The session ends on both servers, with the OAuth2 session that was started from
/// it, although B has the newer change. The new session stays.
async fn session_ended_by_service_desk(a: &QueryServer, b: &QueryServer, first: FirstPull) {
    let ct = duration_from_epoch_now();
    let at = |secs: u64| ct + Duration::from_secs(secs);

    let mut server_b = Server::start(b, ct).await;
    let client = TestClient::new(&server_b.idms, CONFIDENTIAL).await;
    repl_modify(b, ct, UUID_TESTPERSON_1, set_password(OLD_PASSWORD, ct)).await;
    let mut txn = b.write(ct).await.unwrap();
    txn.internal_create(vec![E_TESTPERSON_2.clone()])
        .expect("Failed to create the person at the service desk");
    txn.commit().expect("Failed to commit");
    let member = Modify::Present(Attribute::Member, Value::ReferN(UUID_TESTPERSON_2));
    repl_modify(b, ct, UUID_IDM_SERVICE_DESK, vec![member]).await;
    let mut from_txn = b.read().await.unwrap();
    let mut to_txn = a.write(ct).await.unwrap();
    repl_initialise(&mut from_txn, &mut to_txn).expect("Failed to refresh");
    to_txn.commit().expect("Failed to commit");
    drop(from_txn);
    let server_a = Server::start(a, ct).await;

    let ended = server_b.sign_in(OLD_PASSWORD, at(10)).await;
    let ident = server_b.identity(&ended, at(11)).await.expect("session");
    let code = authorise_code(&server_b.idms, &ident, at(11)).await;
    let tokens = client
        .exchange(&server_b.idms, &code, at(12))
        .await
        .expect("exchange");
    repl_settle(&[a, b], at(13)).await;
    // So that the checks below fail for the right reason.
    for server in [&server_a, &server_b] {
        assert!(server.identity(&ended, at(14)).await.is_ok());
        assert!(server.introspect_active(&tokens, at(14)).await);
    }

    let mut txn = server_a.idms.proxy_write(at(20)).await.expect("write txn");
    let service_desk = txn
        .qs_write
        .impersonate_uuid_as_readwrite_identity(UUID_TESTPERSON_2)
        .expect("identity");
    txn.account_destroy_session_token(&DestroySessionTokenEvent {
        ident: service_desk,
        target: UUID_TESTPERSON_1,
        token_id: ident.get_session_id(),
    })
    .expect("Failed to end the session");
    txn.commit().expect("commit");
    // At once on this server.
    assert_eq!(
        server_a.identity(&ended, at(21)).await.err(),
        Some(OperationError::SessionExpired)
    );
    assert!(!server_a.introspect_active(&tokens, at(21)).await);

    let kept = server_b.sign_in(OLD_PASSWORD, at(25)).await;
    repl_settle_pair(a, b, first, at(30)).await;
    assert_repl_entry_equal(&[a, b], UUID_TESTPERSON_1).await;

    // In the grace window and after it.
    let after_grace = at(25) + AUTH_TOKEN_GRACE_WINDOW + Duration::from_secs(1);
    for (name, server) in [("A", &server_a), ("B", &server_b)] {
        for ct in [at(31), after_grace] {
            assert_eq!(
                server.identity(&ended, ct).await.err(),
                Some(OperationError::SessionExpired),
                "{name} accepts the session that was ended"
            );
            assert!(
                !server.introspect_active(&tokens, ct).await,
                "the OAuth2 token of the session is active on {name}"
            );
            assert_eq!(
                client.refresh(&server.idms, &tokens, ct).await.err(),
                Some(Oauth2Error::InvalidGrant),
                "{name} renews the OAuth2 session"
            );
            assert!(
                server.identity(&kept, ct).await.is_ok(),
                "{name} refuses the new session"
            );
        }
    }
}

#[qs_pair_test]
async fn test_repl_session_ended_by_service_desk_b_first(a: &QueryServer, b: &QueryServer) {
    session_ended_by_service_desk(a, b, FirstPull::BFromA).await
}

#[qs_pair_test]
async fn test_repl_session_ended_by_service_desk_a_first(a: &QueryServer, b: &QueryServer) {
    session_ended_by_service_desk(a, b, FirstPull::AFromB).await
}
