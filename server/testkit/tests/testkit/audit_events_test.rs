//! Kubidm: the audit events of authentication, sessions and credential changes reach a
//! webhook sink and a JSON lines file sink, and never carry a secret.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kubidmd_core::config::{AuditConfig, AuditJsonConfig, AuditWebhookConfig, Configuration};
use kubidmd_testkit::{setup_async_test, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const PERSON: &str = "audit_e2e_person";
const PERSON_PASSWORD: &str = "audit-e2e-Pa55word-never-logged";
const WRONG_PASSWORD: &str = "audit-e2e-wrong-Pa55word-never-logged";

type Bodies = Arc<Mutex<Vec<String>>>;

/// A minimal HTTP/1.1 receiver: it stores the body of every request and answers 200.
async fn start_collector() -> (url::Url, Bodies) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the collector");
    let addr = listener.local_addr().expect("collector address");
    let bodies = Bodies::default();
    let received = bodies.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let received = received.clone();
            tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let mut reader = BufReader::new(read);
                loop {
                    let mut content_length = 0usize;
                    let mut line = String::new();
                    // Request line, then headers up to the empty line.
                    let mut first = true;
                    loop {
                        line.clear();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {}
                        }
                        let trimmed = line.trim_end();
                        if trimmed.is_empty() && !first {
                            break;
                        }
                        first = false;
                        if let Some((name, value)) = trimmed.split_once(':') {
                            if name.eq_ignore_ascii_case("content-length") {
                                content_length = value.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    let mut body = vec![0u8; content_length];
                    if reader.read_exact(&mut body).await.is_err() {
                        return;
                    }
                    received
                        .lock()
                        .await
                        .push(String::from_utf8_lossy(&body).into_owned());
                    if write
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    let url = url::Url::parse(&format!("http://{addr}/audit")).expect("collector url");
    (url, bodies)
}

fn parse_lines(text: &str) -> Vec<Value> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("each line is an event"))
        .collect()
}

async fn webhook_events(bodies: &Bodies) -> (String, Vec<Value>) {
    let raw = bodies.lock().await.join("\n");
    let events = parse_lines(&raw);
    (raw, events)
}

fn file_events(path: &Path) -> (String, Vec<Value>) {
    let raw = std::fs::read_to_string(path).unwrap_or_default();
    let events = parse_lines(&raw);
    (raw, events)
}

/// The events of `event_type` whose actor or target is `spn`.
fn of<'a>(events: &'a [Value], event_type: &str, spn: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|event| event["event_type"] == event_type)
        .filter(|event| event["actor"]["spn"] == spn || event["target"]["name"] == spn)
        .collect()
}

/// The events this test expects, present in `events`.
fn expected_present(events: &[Value], person_spn: &str) -> bool {
    !of(events, "auth.failed", person_spn).is_empty()
        && !of(events, "auth.succeeded", person_spn).is_empty()
        && !of(events, "session.created", person_spn).is_empty()
        && !of(events, "session.revoked", person_spn).is_empty()
        && !of(events, "credential.changed", person_spn).is_empty()
}

#[tokio::test]
async fn test_audit_events_reach_the_webhook_and_file_sinks() {
    let (webhook_url, bodies) = start_collector().await;
    let workdir = tempfile::tempdir().expect("workdir");
    let json_path = workdir.path().join("audit.jsonl");

    let mut webhook = AuditWebhookConfig::new(webhook_url);
    webhook.flush_interval_ms = 50;
    let config = Configuration {
        audit: AuditConfig {
            log: true,
            json: Some(AuditJsonConfig {
                path: Some(json_path.clone()),
                ..AuditJsonConfig::default()
            }),
            otlp: None,
            webhook: Some(webhook),
        },
        ..Configuration::new_for_test()
    };
    let mut env = setup_async_test(config).await;
    let rsclient = &env.rsclient;

    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("idm_admin login");
    let admin_token = rsclient.get_token().await.expect("idm_admin token");

    rsclient
        .idm_person_account_create(PERSON, "Audit E2E Person")
        .await
        .expect("create the person");
    rsclient
        .idm_person_account_primary_credential_set_password(PERSON, PERSON_PASSWORD)
        .await
        .expect("set the password");

    let person_client = rsclient.new_session().expect("person client");
    assert!(person_client
        .auth_simple_password(PERSON, WRONG_PASSWORD)
        .await
        .is_err());
    // The failure soft-locks the account for a moment.
    let mut logged_in = false;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        if person_client
            .auth_simple_password(PERSON, PERSON_PASSWORD)
            .await
            .is_ok()
        {
            logged_in = true;
            break;
        }
    }
    assert!(logged_in, "person login");
    let person_token = person_client.get_token().await.expect("person token");
    person_client.logout().await.expect("person logout");

    let person_spn = format!("{PERSON}@localhost");
    let mut delivered = false;
    for _ in 0..100 {
        let (_, webhook) = webhook_events(&bodies).await;
        let (_, file) = file_events(&json_path);
        if expected_present(&webhook, &person_spn) && expected_present(&file, &person_spn) {
            delivered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (webhook_raw, webhook) = webhook_events(&bodies).await;
    let (file_raw, file) = file_events(&json_path);
    assert!(
        delivered,
        "the expected events did not arrive:\nwebhook:\n{webhook_raw}\nfile:\n{file_raw}"
    );

    for events in [&webhook, &file] {
        // A wrong password: a failure with its method and reason, from the HTTPS client.
        let failed = of(events, "auth.failed", &person_spn);
        let failed = failed.first().expect("auth.failed");
        assert_eq!(failed["outcome"], "failure");
        assert_eq!(failed["schema_version"], 1);
        assert_eq!(failed["details"]["auth_method"], "password");
        assert!(failed["reason"].is_string(), "{failed}");
        assert_eq!(failed["source"]["protocol"], "https");
        assert_eq!(failed["source"]["ip"], "127.0.0.1");
        assert!(failed["opid"].is_string(), "{failed}");
        assert!(failed["node_id"].is_string(), "{failed}");

        // The login: an authentication and the session it created.
        let succeeded = of(events, "auth.succeeded", &person_spn);
        let succeeded = succeeded.last().expect("auth.succeeded");
        assert_eq!(succeeded["outcome"], "success");
        assert_eq!(succeeded["details"]["auth_method"], "password");
        assert_eq!(succeeded["details"]["auth_strength"], "single_factor");
        let created = of(events, "session.created", &person_spn);
        let created = created.first().expect("session.created");
        let session_id = created["details"]["session_id"].clone();
        assert!(session_id.is_string(), "{created}");
        assert_eq!(created["actor"]["session_id"], session_id);

        // The logout revokes that session.
        let revoked = of(events, "session.revoked", &person_spn);
        assert!(
            revoked
                .iter()
                .any(|event| event["details"]["session_id"] == session_id),
            "{revoked:?}"
        );

        // The password was set by idm_admin, through a credential update session.
        let changed = of(events, "credential.changed", &person_spn);
        let changed = changed.first().expect("credential.changed");
        assert_eq!(changed["details"]["credential_type"], "password");
        assert_eq!(changed["details"]["change_type"], "create");
        assert_eq!(changed["actor"]["spn"], "idm_admin@localhost");
        assert_eq!(changed["target"]["uuid"], created["actor"]["uuid"]);
    }

    // Both sinks got the same events.
    let ids = |events: &[Value]| {
        events
            .iter()
            .filter_map(|event| event["event_id"].as_str().map(str::to_string))
            .collect::<std::collections::BTreeSet<_>>()
    };
    let webhook_ids = ids(&webhook);
    let file_ids = ids(&file);
    for event in of(&file, "credential.changed", &person_spn) {
        assert!(webhook_ids.contains(event["event_id"].as_str().unwrap_or_default()));
    }
    assert!(!file_ids.is_empty());

    // No secret reaches a sink: not the passwords, nor the session tokens.
    for raw in [&webhook_raw, &file_raw] {
        for secret in [
            PERSON_PASSWORD,
            WRONG_PASSWORD,
            IDM_ADMIN_TEST_PASSWORD,
            admin_token.as_str(),
            person_token.as_str(),
        ] {
            assert!(!raw.contains(secret), "a secret reached an audit sink");
        }
    }

    env.core_handle.shutdown().await;
}
