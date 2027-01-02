use super::*;
use crate::{
    audit::ActorKind,
    idm::{
        authentication::AuthExternal,
        delayed::DelayedAction,
        event::{AuthEvent, AuthEventStep, AuthEventStepCred},
        oauth2_client::OAuth2ClientProvider,
    },
    value::AuthType,
};
use kubidm_proto::{
    oauth2::{AccessTokenResponse, AccessTokenType, AuthorisationRequest},
    oauth2_federation::OAuth2ClientIntrospectResponse,
};
use std::{collections::BTreeSet, net::Ipv4Addr};
use time::OffsetDateTime;

const NOW: Duration = Duration::from_secs(1_800_000_000);
const PROVIDER: Uuid = uuid!("5b0a4d4e-3f6f-4f0c-9f55-6a2f0b8f3c10");
const ANNA: Uuid = uuid!("5b0a4d4e-3f6f-4f0c-9f55-6a2f0b8f3c11");
const BEN: Uuid = uuid!("5b0a4d4e-3f6f-4f0c-9f55-6a2f0b8f3c12");
const SUBJECT: &str = "subject-at-the-provider";

fn url(value: &str) -> Value {
    Value::Url(Url::parse(value).expect("url"))
}

fn provider_entry(uuid: Uuid, name: &str, display_name: Option<&str>) -> EntryInitNew {
    let mut entry = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::OAuth2Federation.to_value()),
        (Attribute::Uuid, Value::Uuid(uuid)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::OAuth2ClientId, Value::new_utf8s("client_id")),
        (Attribute::OAuth2ClientSecret, Value::new_utf8s("secret")),
        (Attribute::OAuth2Issuer, url("https://idp.example.com")),
        (
            Attribute::OAuth2AuthorisationEndpoint,
            url("https://idp.example.com/authorise")
        ),
        (
            Attribute::OAuth2TokenEndpoint,
            url("https://idp.example.com/token")
        ),
        (
            Attribute::OAuth2TokenIntrospectEndpoint,
            url("https://idp.example.com/introspect")
        )
    );
    if let Some(display_name) = display_name {
        entry.add_ava(Attribute::OAuth2DisplayName, Value::new_utf8s(display_name));
    }
    entry
}

fn person(uuid: Uuid, name: &str, subject: &str) -> EntryInitNew {
    person_of(PROVIDER, uuid, name, subject)
}

fn person_of(provider: Uuid, uuid: Uuid, name: &str, subject: &str) -> EntryInitNew {
    entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::Account.to_value()),
        (Attribute::Class, EntryClass::Person.to_value()),
        (Attribute::Class, EntryClass::OAuth2Account.to_value()),
        (Attribute::Uuid, Value::Uuid(uuid)),
        (Attribute::Name, Value::new_iname(name)),
        (Attribute::DisplayName, Value::new_utf8s(name)),
        (Attribute::OAuth2AccountProvider, Value::Refer(provider)),
        (Attribute::OAuth2AccountUniqueUserId, Value::new_utf8s(name)),
        (
            Attribute::OAuth2AccountUniqueUserSub,
            Value::new_utf8s(subject)
        ),
        (
            Attribute::OAuth2AccountCredentialUuid,
            Value::Uuid(Uuid::new_v4())
        )
    )
}

async fn create(idms: &IdmServer, entries: Vec<EntryInitNew>) {
    let mut txn = idms.proxy_write(NOW).await.expect("write txn");
    txn.qs_write.internal_create(entries).expect("create");
    txn.commit().expect("commit");
}

async fn modify(idms: &IdmServer, uuid: Uuid, modlist: ModifyList<ModifyInvalid>) {
    let mut txn = idms.proxy_write(NOW).await.expect("write txn");
    txn.qs_write
        .internal_modify_uuid(uuid, &modlist)
        .expect("modify");
    txn.commit().expect("commit");
}

/// The provider, and Anna who is linked with it.
async fn provider_and_anna(idms: &IdmServer) {
    create(
        idms,
        vec![provider_entry(PROVIDER, "example_idp", Some("Example"))],
    )
    .await;
    create(idms, vec![person(ANNA, "anna", SUBJECT)]).await;
}

async fn step(
    idms: &IdmServer,
    step: AuthEventStep,
    ct: Duration,
) -> Result<AuthResult, OperationError> {
    let mut txn = idms.auth().await.expect("auth txn");
    let event = AuthEvent { ident: None, step };
    let source = Source::Https(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    let result = txn.auth(&event, ct, source.into()).await;
    txn.commit().expect("commit");
    result
}

async fn press_button(idms: &IdmServer, provider: Uuid) -> AuthResult {
    let init = AuthEventStep::InitProvider(AuthEventStepInitProvider {
        provider,
        issue: AuthIssueSession::Token,
    });
    step(idms, init, NOW).await.expect("button")
}

/// Go to the provider. Returns the id of the sign-in and the request the browser takes there.
async fn start(idms: &IdmServer) -> (Uuid, AuthorisationRequest) {
    let AuthResult { sessionid, state } = press_button(idms, PROVIDER).await;
    let AuthState::External(AuthExternal::OAuth2AuthorisationRequest { request, .. }) = state
    else {
        panic!("not sent to the provider: {state:?}");
    };
    (sessionid, request)
}

async fn answer(
    idms: &IdmServer,
    sessionid: Uuid,
    cred: AuthCredential,
    ct: Duration,
) -> Result<AuthState, OperationError> {
    let cred = AuthEventStep::Cred(AuthEventStepCred { sessionid, cred });
    step(idms, cred, ct).await.map(|result| result.state)
}

fn code(state: Option<String>) -> AuthCredential {
    AuthCredential::OAuth2AuthorisationResponse {
        code: "code".to_string(),
        state,
        iss: None,
    }
}

fn access_token() -> AuthCredential {
    AuthCredential::OAuth2AccessTokenResponse {
        response: AccessTokenResponse {
            access_token: "access_token".to_string(),
            token_type: AccessTokenType::Bearer,
            issued_token_type: None,
            expires_in: 300,
            refresh_token: None,
            scope: BTreeSet::new(),
            id_token: None,
        },
    }
}

fn introspection(subject: &str) -> AuthCredential {
    AuthCredential::OAuth2AccessTokenIntrospectResponse {
        response: OAuth2ClientIntrospectResponse {
            active: true,
            sub: Some(subject.to_string()),
            ..Default::default()
        },
    }
}

/// Up to the last answer of the provider.
async fn almost_done(idms: &IdmServer) -> Uuid {
    let (sessionid, request) = start(idms).await;
    let state = answer(idms, sessionid, code(request.state), NOW)
        .await
        .expect("code");
    assert!(
        matches!(
            state,
            AuthState::External(AuthExternal::OAuth2AccessTokenRequest { .. })
        ),
        "{state:?}"
    );
    let state = answer(idms, sessionid, access_token(), NOW)
        .await
        .expect("access token");
    assert!(
        matches!(
            state,
            AuthState::External(AuthExternal::OAuth2AccessTokenIntrospectionRequest { .. })
        ),
        "{state:?}"
    );
    sessionid
}

/// The whole way, as somebody that the provider knows as `subject`.
async fn sign_in(idms: &IdmServer, subject: &str) -> AuthState {
    let sessionid = almost_done(idms).await;
    answer(idms, sessionid, introspection(subject), NOW)
        .await
        .expect("introspection")
}

fn assert_denied(state: &AuthState, reason: &str) {
    assert!(
        matches!(state, AuthState::Denied(denied) if denied == reason),
        "{state:?} is not {reason:?}"
    );
}

fn failure(idms_audit: &mut IdmServerAudit) -> AuditEvent {
    idms_audit
        .next_event_of(AuditEventType::AuthFailed)
        .expect("no audit event")
}

/// The same answer for all, and one audit event about the account.
async fn assert_anna_refused(idms: &IdmServer, idms_audit: &mut IdmServerAudit, reason: &str) {
    assert_denied(&sign_in(idms, SUBJECT).await, PROVIDER_SIGN_IN_REFUSED);
    let event = failure(idms_audit);
    assert_eq!(event.reason.as_deref(), Some(reason));
    let actor = event.actor.expect("actor");
    assert_eq!((actor.kind, actor.uuid), (ActorKind::Account, ANNA));
    assert_eq!(event.details.auth_method, Some(AuthMethod::OAuth2Trust));
    assert!(idms_audit
        .next_event_of(AuditEventType::AuthFailed)
        .is_none());
}

/// The same answer again, and an audit event about the provider.
async fn assert_nobody_found(
    idms: &IdmServer,
    idms_audit: &mut IdmServerAudit,
    subject: &str,
    reason: &str,
) {
    assert_denied(&sign_in(idms, subject).await, PROVIDER_SIGN_IN_REFUSED);
    let event = failure(idms_audit);
    assert_eq!(event.reason.as_deref(), Some(reason));
    assert_eq!(event.actor, None);
    assert_eq!(event.target.expect("target").uuid, Some(PROVIDER));
    assert_eq!(
        event.details.extra.get("subject").map(String::as_str),
        Some(subject)
    );
}

#[idm_test(audit = 1)]
async fn test_provider_sign_in(
    idms: &IdmServer,
    idms_delayed: &mut IdmServerDelayed,
    idms_audit: &mut IdmServerAudit,
) {
    provider_and_anna(idms).await;
    create(idms, vec![person(BEN, "ben", "another-subject")]).await;

    let (sessionid, request) = start(idms).await;
    // Nobody is known yet.
    assert_eq!(request.oidc_ext.login_hint, None);
    assert!(request.pkce_request.is_some());
    let state_of_provider = request.state.clone();
    answer(idms, sessionid, code(request.state), NOW)
        .await
        .expect("code");
    // The state works once: the next answer of the browser is not what comes now.
    let other_browser = almost_done(idms).await;
    answer(idms, sessionid, access_token(), NOW)
        .await
        .expect("access token");

    let state = answer(idms, sessionid, introspection(SUBJECT), NOW)
        .await
        .expect("introspection");
    assert!(
        matches!(state, AuthState::Success(_, AuthIssueSession::Token)),
        "{state:?}"
    );

    // It is a session of Anna, which can read only.
    let Ok(DelayedAction::AuthSessionRecord(record)) = idms_delayed.try_recv() else {
        panic!("no session");
    };
    assert_eq!(record.target_uuid, ANNA);
    assert_eq!(record.scope, SessionScope::ReadOnly);
    assert_eq!(record.type_, AuthType::OAuth2Trust);
    let event = idms_audit
        .next_event_of(AuditEventType::AuthSucceeded)
        .expect("no audit event");
    assert_eq!(event.actor.expect("actor").uuid, ANNA);

    // Nothing is left of it. Another sign-in goes on.
    for cred in [code(state_of_provider), introspection(SUBJECT)] {
        assert_eq!(
            answer(idms, sessionid, cred, NOW).await.map(|_| ()),
            Err(OperationError::InvalidSessionState)
        );
    }
    let state = answer(idms, other_browser, introspection("another-subject"), NOW)
        .await
        .expect("introspection");
    assert!(matches!(state, AuthState::Success(..)), "{state:?}");
    let Ok(DelayedAction::AuthSessionRecord(record)) = idms_delayed.try_recv() else {
        panic!("no session");
    };
    assert_eq!(record.target_uuid, BEN);
}

/// Whoever may not sign in sees the same, whatever the reason is. The audit log has it.
#[idm_test(audit = 1)]
async fn test_provider_sign_in_refused(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
    idms_audit: &mut IdmServerAudit,
) {
    provider_and_anna(idms).await;

    // Nobody is linked with this subject. It is compared exactly.
    for subject in ["somebody-else", "SUBJECT-AT-THE-PROVIDER", ANNA_UUID_TEXT] {
        assert_nobody_found(idms, idms_audit, subject, AUDIT_NOT_LINKED).await;
    }

    // The validity of the account.
    let time = |ct: Duration| Value::DateTime(OffsetDateTime::UNIX_EPOCH + ct);
    let hour = Duration::from_secs(3600);
    for (attribute, value) in [
        (Attribute::AccountExpire, time(NOW - hour)),
        (Attribute::AccountValidFrom, time(NOW + hour)),
    ] {
        let set = ModifyList::new_purge_and_set(attribute.clone(), value);
        modify(idms, ANNA, set).await;
        assert_anna_refused(idms, idms_audit, "account expired").await;
        modify(idms, ANNA, ModifyList::new_purge(attribute)).await;
    }

    // High privilege accounts sign in here, not at a provider.
    let member = Value::ReferN(ANNA);
    modify(
        idms,
        UUID_IDM_HIGH_PRIVILEGE,
        ModifyList::new_append(Attribute::Member, member),
    )
    .await;
    assert_anna_refused(idms, idms_audit, HIGH_PRIVILEGE_OAUTH2_TRUST_MSG).await;
    modify(
        idms,
        UUID_IDM_HIGH_PRIVILEGE,
        ModifyList::new_remove(Attribute::Member, PartialValue::Refer(ANNA)),
    )
    .await;

    // Two accounts with the same link, even if only one of them is valid.
    create(idms, vec![person(BEN, "ben", SUBJECT)]).await;
    assert_nobody_found(idms, idms_audit, SUBJECT, AUDIT_SEVERAL_LINKED).await;
    modify(
        idms,
        BEN,
        ModifyList::new_purge_and_set(Attribute::AccountExpire, time(NOW - hour)),
    )
    .await;
    assert_nobody_found(idms, idms_audit, SUBJECT, AUDIT_SEVERAL_LINKED).await;
}

const ANNA_UUID_TEXT: &str = "5b0a4d4e-3f6f-4f0c-9f55-6a2f0b8f3c11";

/// A bad answer ends the sign-in, before any account is looked up.
#[idm_test(audit = 1)]
async fn test_provider_sign_in_bad_answer(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
    idms_audit: &mut IdmServerAudit,
) {
    provider_and_anna(idms).await;

    let (_, other) = start(idms).await;
    let refused = |state| AuthCredential::OAuth2AuthorisationRefused {
        error: "access_denied".to_string(),
        state,
    };
    let (sessionid, request) = start(idms).await;
    let from_other_issuer = AuthCredential::OAuth2AuthorisationResponse {
        code: "code".to_string(),
        state: request.state.clone(),
        iss: Some("https://evil.example.com".to_string()),
    };
    let (second, second_request) = start(idms).await;

    for (sessionid, cred, reason) in [
        (
            sessionid,
            from_other_issuer,
            "oauth2 answer of a different provider",
        ),
        (
            second,
            refused(second_request.state),
            "oauth2 provider refused the login",
        ),
        // The state of another browser, or none.
        (
            start(idms).await.0,
            code(other.state.clone()),
            "invalid oauth2 csrf state",
        ),
        (start(idms).await.0, code(None), "invalid oauth2 csrf state"),
        (
            start(idms).await.0,
            refused(other.state.clone()),
            "invalid oauth2 csrf state",
        ),
        // Something that the provider did not say.
        (
            start(idms).await.0,
            introspection(SUBJECT),
            "invalid authentication method in this context",
        ),
        (
            start(idms).await.0,
            AuthCredential::Anonymous,
            "invalid authentication method in this context",
        ),
    ] {
        let state = answer(idms, sessionid, cred, NOW).await.expect("answer");
        assert_denied(&state, reason);
        let event = failure(idms_audit);
        assert_eq!(event.reason.as_deref(), Some(reason));
        assert_eq!(event.actor, None);
        assert!(event.details.extra.is_empty());

        // It is over, also for a good answer.
        assert_eq!(
            answer(idms, sessionid, code(None), NOW).await.map(|_| ()),
            Err(OperationError::InvalidSessionState)
        );
    }
}

/// A sign-in that nobody started, or that took too long.
#[idm_test]
async fn test_provider_sign_in_gone(idms: &IdmServer, _idms_delayed: &mut IdmServerDelayed) {
    provider_and_anna(idms).await;
    let gone = Err(OperationError::InvalidSessionState);

    let (sessionid, request) = start(idms).await;
    let state = request.state;
    assert_eq!(
        answer(idms, Uuid::new_v4(), code(state.clone()), NOW)
            .await
            .map(|_| ()),
        gone
    );
    let too_late = NOW + Duration::from_secs(AUTH_SESSION_TIMEOUT);
    assert_eq!(
        answer(idms, sessionid, code(state), too_late)
            .await
            .map(|_| ()),
        gone
    );

    // The answers in between don't give it more time.
    let sessionid = almost_done(idms).await;
    assert_eq!(
        answer(idms, sessionid, introspection(SUBJECT), too_late)
            .await
            .map(|_| ()),
        gone
    );

    // They don't stay in memory either.
    start(idms).await;
    assert_eq!(idms.pending_sign_ins.len(), 1);
    let mut txn = idms.auth().await.expect("auth txn");
    txn.expire_auth_sessions(too_late).await;
    txn.commit().expect("commit");
    assert_eq!(idms.pending_sign_ins.len(), 0);
}

/// Only a provider with a display name has a button, and it can be taken away at any time.
#[idm_test(audit = 1)]
async fn test_provider_sign_in_needs_display_name(
    idms: &IdmServer,
    _idms_delayed: &mut IdmServerDelayed,
    idms_audit: &mut IdmServerAudit,
) {
    assert!(idms.sign_in_providers().is_empty());
    provider_and_anna(idms).await;
    let hidden = Uuid::new_v4();
    let first = Uuid::new_v4();
    create(
        idms,
        vec![
            provider_entry(hidden, "hidden_idp", None),
            provider_entry(first, "z_idp", Some("Another")),
        ],
    )
    .await;
    let names: Vec<_> = idms
        .sign_in_providers()
        .into_iter()
        .map(|provider| (provider.uuid, provider.display_name))
        .collect();
    assert_eq!(
        names,
        [
            (first, "Another".to_string()),
            (PROVIDER, "Example".to_string())
        ]
    );

    for uuid in [hidden, ANNA, Uuid::new_v4()] {
        let result = press_button(idms, uuid).await;
        assert_denied(&result.state, BAD_OAUTH2_PROVIDER_MSG);
    }

    let sessionid = almost_done(idms).await;
    modify(
        idms,
        PROVIDER,
        ModifyList::new_purge(Attribute::OAuth2DisplayName),
    )
    .await;
    let state = answer(idms, sessionid, introspection(SUBJECT), NOW)
        .await
        .expect("answer");
    assert_denied(&state, BAD_OAUTH2_PROVIDER_MSG);
    assert_eq!(
        failure(idms_audit).reason.as_deref(),
        Some(BAD_OAUTH2_PROVIDER_MSG)
    );
}

/// An upstream `OAuth2Client` has no issuer, and can't get one. People go on signing in
/// through it with their username, also if it names its issuer. Only the answer of another provider
/// is refused.
#[idm_test(audit = 1)]
async fn test_upstream_provider_without_issuer(
    idms: &IdmServer,
    idms_delayed: &mut IdmServerDelayed,
    idms_audit: &mut IdmServerAudit,
) {
    const OLD_PROVIDER: Uuid = uuid!("5b0a4d4e-3f6f-4f0c-9f55-6a2f0b8f3c13");
    provider_and_anna(idms).await;
    let old_provider = entry_init!(
        (Attribute::Class, EntryClass::Object.to_value()),
        (Attribute::Class, EntryClass::OAuth2Client.to_value()),
        (Attribute::Uuid, Value::Uuid(OLD_PROVIDER)),
        (Attribute::Name, Value::new_iname("old_idp")),
        (Attribute::OAuth2ClientId, Value::new_utf8s("client_id")),
        (Attribute::OAuth2ClientSecret, Value::new_utf8s("secret")),
        (
            Attribute::OAuth2AuthorisationEndpoint,
            url("https://old.example.com/authorise")
        ),
        (
            Attribute::OAuth2TokenEndpoint,
            url("https://old.example.com/token")
        ),
        (
            Attribute::OAuth2TokenIntrospectEndpoint,
            url("https://old.example.com/introspect")
        ),
        (
            Attribute::OAuth2RequestScopes,
            Value::new_oauthscope("openid").expect("scope")
        )
    );
    create(idms, vec![old_provider]).await;
    create(idms, vec![person_of(OLD_PROVIDER, BEN, "ben", SUBJECT)]).await;

    for (iss, is_refused) in [
        (None, false),
        (Some("https://old.example.com/main"), false),
        (Some("https://unknown.example.com"), false),
        // The issuer of the other provider.
        (Some("https://idp.example.com"), true),
    ] {
        let AuthResult { sessionid, .. } = step(idms, AuthEventStep::named_init("ben"), NOW)
            .await
            .expect("username");
        let begin = AuthEventStep::begin_mech(sessionid, AuthMech::OAuth2Trust);
        let state = step(idms, begin, NOW).await.expect("method").state;
        let AuthState::External(AuthExternal::OAuth2AuthorisationRequest { request, .. }) = state
        else {
            panic!("not sent to the provider: {state:?}");
        };
        let cred = AuthCredential::OAuth2AuthorisationResponse {
            code: "code".to_string(),
            state: request.state,
            iss: iss.map(str::to_string),
        };
        let state = answer(idms, sessionid, cred, NOW).await.expect("code");
        if is_refused {
            assert_denied(&state, BAD_OAUTH2_ISSUER_MSG);
            let event = failure(idms_audit);
            assert_eq!(event.reason.as_deref(), Some(BAD_OAUTH2_ISSUER_MSG));
            assert_eq!(event.actor.expect("actor").uuid, BEN);
            continue;
        }

        answer(idms, sessionid, access_token(), NOW)
            .await
            .expect("access token");
        let state = answer(idms, sessionid, introspection(SUBJECT), NOW)
            .await
            .expect("introspection");
        assert!(matches!(state, AuthState::Success(..)), "{iss:?} {state:?}");
        let Ok(DelayedAction::AuthSessionRecord(record)) = idms_delayed.try_recv() else {
            panic!("no session");
        };
        assert_eq!(record.target_uuid, BEN);
    }
}

fn test_provider() -> OAuth2ClientProvider {
    OAuth2ClientProvider::new_test(
        "client_id",
        "https://idp.example.com",
        ["openid"],
        "https://idp.example.com/introspect",
    )
}

fn pending(sign_in: &ProviderSignIn, source: &str, started: Duration) -> PendingSignIn {
    let source = Source::Https(source.parse().expect("address"));
    PendingSignIn {
        sign_in: sign_in.clone(),
        issue: AuthIssueSession::Token,
        network: network_of(&source),
        started,
    }
}

/// Whoever starts too many pushes out their own, and not the one of somebody else.
#[test]
fn test_pending_sign_ins_limit() {
    let sign_in = ProviderSignIn::new(&test_provider());
    let sign_ins = PendingSignIns::default();
    let victim = Uuid::new_v4();
    sign_ins
        .insert(victim, pending(&sign_in, "192.0.2.1", NOW))
        .expect("insert");

    let started = |n: usize| NOW + Duration::from_millis(1 + n as u64);
    let mut flood = Vec::new();
    for n in 0..MAX_PENDING_SIGN_INS + 10 {
        let session_id = Uuid::new_v4();
        // Each from another /64, but all of them are in one /48.
        let source = format!("2001:db8:0:{n:x}::1");
        sign_ins
            .insert(session_id, pending(&sign_in, &source, started(n)))
            .expect("insert");
        flood.push(session_id);
    }
    assert_eq!(sign_ins.len(), MAX_PENDING_SIGN_INS);

    // Somebody new can start too.
    let newcomer = Uuid::new_v4();
    sign_ins
        .insert(newcomer, pending(&sign_in, "198.51.100.1", started(0)))
        .expect("insert");
    assert_eq!(sign_ins.len(), MAX_PENDING_SIGN_INS);
    assert!(sign_ins.take(victim, NOW).is_some());
    assert!(sign_ins.take(newcomer, NOW).is_some());

    // The oldest of the flood are gone: 11 for the flood itself, 1 for the newcomer.
    for (n, session_id) in flood.into_iter().enumerate() {
        assert_eq!(sign_ins.take(session_id, NOW).is_some(), n >= 12, "{n}");
    }
    assert_eq!(sign_ins.len(), 0);
}

#[test]
fn test_pending_sign_ins_take() {
    let sign_in = ProviderSignIn::new(&test_provider());
    let sign_ins = PendingSignIns::default();
    let session_id = Uuid::new_v4();
    let new = || pending(&sign_in, "192.0.2.1", NOW);

    sign_ins.insert(session_id, new()).expect("insert");
    assert_eq!(
        sign_ins.insert(session_id, new()),
        Err(OperationError::InvalidSessionState)
    );
    assert!(sign_ins.take(session_id, NOW).is_some());
    assert!(sign_ins.take(session_id, NOW).is_none());

    let timeout = Duration::from_secs(AUTH_SESSION_TIMEOUT);
    sign_ins.insert(session_id, new()).expect("insert");
    sign_ins.expire(NOW + timeout - Duration::from_secs(1));
    assert_eq!(sign_ins.len(), 1);
    // One that is over is taken out too.
    assert!(sign_ins.take(session_id, NOW + timeout).is_none());
    assert_eq!(sign_ins.len(), 0);

    sign_ins.insert(session_id, new()).expect("insert");
    sign_ins.expire(NOW + timeout);
    assert_eq!(sign_ins.len(), 0);
}

#[test]
fn test_network_of_client() {
    let network = |ip: &str| {
        network_of(&Source::Https(ip.parse().expect("address"))).map(|ip| ip.to_string())
    };
    for (ip, expected) in [
        ("192.0.2.1", "192.0.2.1"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
        ("2001:db8:1:2:3:4:5:6", "2001:db8:1::"),
        ("2001:db8:1:ffff::1", "2001:db8:1::"),
        ("2001:db8:2:2:3:4:5:6", "2001:db8:2::"),
    ] {
        assert_eq!(network(ip).as_deref(), Some(expected));
    }
    assert_eq!(network_of(&Source::Internal), None);
}
