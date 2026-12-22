use super::*;
use std::net::Ipv4Addr;
use std::str::FromStr;

const EVENT_ID: &str = "00000000-0000-4000-8000-000000000001";
const OPID: &str = "00000000-0000-4000-8000-000000000002";
const NODE_ID: &str = "00000000-0000-4000-8000-000000000003";
const ACTOR: &str = "00000000-0000-4000-8000-000000000004";
const SESSION: &str = "00000000-0000-4000-8000-000000000005";
const TARGET: &str = "00000000-0000-4000-8000-000000000006";

fn uuid(value: &str) -> Uuid {
    Uuid::from_str(value).expect("invalid test uuid")
}

/// A fully populated event with fixed ids and time.
fn sample_event() -> AuditEvent {
    let mut event = AuditEvent::new(
        AuditEventType::CredentialChanged,
        AuditOutcome::Success,
        Duration::from_secs(1_766_138_400),
    );
    event.event_id = uuid(EVENT_ID);
    event.opid = Some(uuid(OPID));
    event.node_id = Some(uuid(NODE_ID));
    event
        .with_actor(
            AuditActor::account(ActorKind::Person, uuid(ACTOR), "alice@example.com")
                .with_session(uuid(SESSION))
                .with_auth_method(AuthMethod::Passkey),
        )
        .with_target(AuditTarget::new(
            TargetKind::Person,
            uuid(TARGET),
            "bob@example.com",
        ))
        .with_source(AuditSource {
            protocol: SourceProtocol::Https,
            ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            user_agent: Some("curl/8.0".to_string()),
        })
        .with_details(AuditDetails {
            credential_type: Some(CredentialType::Password),
            change_type: Some(ChangeType::Update),
            ..Default::default()
        })
}

/// The JSON form of an event is a contract with the SIEMs that read it: this golden
/// document must only change together with `AUDIT_SCHEMA_VERSION` (or by adding fields).
#[test]
fn audit_event_golden_json() {
    let json = serde_json::to_value(sample_event()).expect("serialise");
    let golden = serde_json::json!({
        "schema_version": 1,
        "event_id": EVENT_ID,
        "event_type": "credential.changed",
        "time": "2025-12-19T10:00:00Z",
        "node_id": NODE_ID,
        "opid": OPID,
        "outcome": "success",
        "actor": {
            "kind": "person",
            "uuid": ACTOR,
            "spn": "alice@example.com",
            "session_id": SESSION,
            "auth_method": "passkey",
            "auth_strength": "phishing_resistant"
        },
        "target": {
            "kind": "person",
            "uuid": TARGET,
            "name": "bob@example.com"
        },
        "source": {
            "protocol": "https",
            "ip": "192.0.2.10",
            "user_agent": "curl/8.0"
        },
        "details": {
            "credential_type": "password",
            "change_type": "update"
        }
    });
    assert_eq!(json, golden);
}

/// A minimal event omits every unset optional field.
#[test]
fn audit_event_golden_json_minimal() {
    let mut event = AuditEvent::new(
        AuditEventType::BackupCompleted,
        AuditOutcome::Failure,
        Duration::ZERO,
    );
    event.event_id = uuid(EVENT_ID);
    let event = event.with_reason("disk full");
    let json = serde_json::to_string(&event).expect("serialise");
    assert_eq!(
        json,
        format!(
            r#"{{"schema_version":1,"event_id":"{EVENT_ID}","event_type":"backup.completed","time":"1970-01-01T00:00:00Z","outcome":"failure","reason":"disk full","source":{{"protocol":"internal"}}}}"#
        )
    );
}

#[test]
fn audit_event_round_trips() {
    let event = sample_event();
    let json = event.to_json().expect("serialise");
    let parsed: AuditEvent = serde_json::from_str(&json).expect("deserialise");
    assert_eq!(parsed, event);
}

/// The stable names are unique, follow `<category>.<action>`, and are what serde writes.
#[test]
fn audit_event_type_names_are_stable() {
    let mut seen = BTreeSet::new();
    for event_type in AuditEventType::ALL {
        let name = event_type.as_str();
        assert!(seen.insert(name), "duplicate event type {name}");
        let (category, action) = name.split_once('.').expect("category.action");
        assert!(!category.is_empty() && !action.is_empty(), "{name}");
        assert!(
            name.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_'),
            "{name}"
        );
        assert_eq!(
            serde_json::to_value(event_type).expect("serialise"),
            serde_json::Value::String(name.to_string())
        );
        let parsed: AuditEventType =
            serde_json::from_value(serde_json::Value::String(name.to_string()))
                .expect("deserialise");
        assert_eq!(&parsed, event_type);
    }
    // The catalogue of the first schema version. Names may be added, never removed.
    for required in [
        "auth.succeeded",
        "auth.failed",
        "session.created",
        "session.privilege_elevated",
        "session.revoked",
        "session.expired",
        "credential.changed",
        "account.enabled",
        "account.disabled",
        "entry.created",
        "entry.modified",
        "entry.deleted",
        "group.member_added",
        "group.member_removed",
        "oauth2.token_issued",
        "oauth2.token_refreshed",
        "oauth2.token_denied",
        "oauth2.consent_granted",
        "ldap.bind",
        "radius.auth",
        "access.denied",
        "policy.decision",
        "approval.action",
        "delegation.granted",
        "delegation.revoked",
        "grant.scheduled",
        "grant.started",
        "grant.expired",
        "grant.revoked",
        "account.validity_changed",
        "admin.recover_account",
        "admin.maintenance",
        "backup.completed",
        "restore.completed",
    ] {
        assert!(seen.contains(required), "missing event type {required}");
    }
}

#[test]
fn auth_method_strengths() {
    assert_eq!(AuthMethod::Anonymous.strength(), Some(AuthStrength::None));
    assert_eq!(
        AuthMethod::Password.strength(),
        Some(AuthStrength::SingleFactor)
    );
    assert_eq!(
        AuthMethod::PasswordTotp.strength(),
        Some(AuthStrength::MultiFactor)
    );
    assert_eq!(
        AuthMethod::Passkey.strength(),
        Some(AuthStrength::PhishingResistant)
    );
    assert_eq!(
        AuthMethod::AttestedPasskey.strength(),
        Some(AuthStrength::PhishingResistantHardware)
    );
    assert_eq!(AuthMethod::OAuth2Trust.strength(), None);
    assert_eq!(
        AuthMethod::from(AuthType::PasswordTotp),
        AuthMethod::PasswordTotp
    );
}

#[tokio::test]
async fn request_context_fills_opid_and_source() {
    let context = AuditRequestContext {
        opid: Some(uuid(OPID)),
        source: AuditSource {
            protocol: SourceProtocol::Https,
            ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            user_agent: Some("agent".to_string()),
        },
    };
    let event = with_context(context.clone(), async {
        AuditEvent::new(
            AuditEventType::AuthFailed,
            AuditOutcome::Failure,
            Duration::ZERO,
        )
    })
    .await;
    assert_eq!(event.opid, context.opid);
    assert_eq!(event.source, context.source);

    // Outside of a request, the event is internal.
    let event = AuditEvent::new(
        AuditEventType::AuthFailed,
        AuditOutcome::Failure,
        Duration::ZERO,
    );
    assert_eq!(event.opid, None);
    assert_eq!(event.source, AuditSource::internal());
    // A fallback source applies only when the context gave none.
    let event = event.with_fallback_source(&Source::Ldaps(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(event.source.protocol, SourceProtocol::Ldap);
}

/// A full queue drops and counts events; emitting never blocks.
#[test]
fn full_queue_drops_without_blocking() {
    let (sender, mut receiver) = AuditSender::channel(2, Some(uuid(NODE_ID)));
    for _ in 0..10 {
        sender.emit(sample_event());
    }
    assert_eq!(sender.metrics().queued(), 2);
    assert_eq!(sender.metrics().queue_dropped(), 8);
    let events = receiver.drain();
    assert_eq!(events.len(), 2);

    // Without a receiver, events are dropped and counted too.
    drop(receiver);
    sender.emit(sample_event());
    assert_eq!(sender.metrics().queue_dropped(), 9);
}

/// The first drop is reported at once, the next ones together, once per interval.
#[test]
fn drop_warnings_are_rate_limited() {
    let warnings = super::sender::DropWarnings::new();
    assert_eq!(warnings.dropped(Duration::from_secs(1)), Some(1));
    for seconds in 2..60 {
        assert_eq!(warnings.dropped(Duration::from_secs(seconds)), None);
    }
    assert_eq!(warnings.dropped(Duration::from_secs(61)), Some(59));
    assert!(!warnings.pending());
    assert_eq!(warnings.dropped(Duration::from_secs(62)), None);
    // No other drop follows: an event that is queued later reports the last one.
    assert!(warnings.pending());
    assert_eq!(warnings.due(Duration::from_secs(120)), None);
    assert_eq!(warnings.due(Duration::from_secs(121)), Some(1));
    assert!(!warnings.pending());
    assert_eq!(warnings.due(Duration::from_secs(300)), None);
}

#[test]
fn sender_stamps_the_node_id() {
    let (sender, mut receiver) = AuditSender::channel(4, Some(uuid(NODE_ID)));
    let mut event = sample_event();
    event.node_id = None;
    sender.emit(event);
    let received = receiver.try_recv().expect("an event");
    assert_eq!(received.node_id, Some(uuid(NODE_ID)));
}
