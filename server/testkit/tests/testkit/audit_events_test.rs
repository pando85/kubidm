//! Kubidm: the audit events of authentication, sessions, credential changes, group
//! membership, OAuth2 tokens and access denials reach a webhook sink and a JSON lines file
//! sink, and never carry a secret.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use kubidm_proto::constants::uri::OAUTH2_TOKEN_ENDPOINT;
use kubidm_proto::oauth2::{AccessTokenRequest, AccessTokenResponse, GrantTypeReq};
use kubidm_proto::v1::UatStatusState;
use kubidmd_core::config::{AuditConfig, AuditJsonConfig, AuditWebhookConfig, Configuration};
use kubidmd_testkit::{
    setup_async_test, ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD,
    IDM_ADMIN_TEST_USER,
};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const PERSON: &str = "audit_e2e_person";
const PERSON_PASSWORD: &str = "audit-e2e-Pa55word-never-logged";
const WRONG_PASSWORD: &str = "audit-e2e-wrong-Pa55word-never-logged";
const GROUP: &str = "audit_e2e_group";
const CLIENT: &str = "audit_e2e_client";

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

/// The events of `event_type` about the OAuth2 client of this test.
fn of_client<'a>(events: &'a [Value], event_type: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|event| event["event_type"] == event_type)
        .filter(|event| event["details"]["client_id"] == CLIENT)
        .collect()
}

/// The membership changes of the group of this test.
fn of_group<'a>(events: &'a [Value], event_type: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|event| event["event_type"] == event_type)
        .filter(|event| {
            event["target"]["name"]
                .as_str()
                .is_some_and(|name| name.starts_with(GROUP))
        })
        .collect()
}

/// The events this test expects, present in `events`.
fn expected_present(events: &[Value], person_spn: &str) -> bool {
    !of(events, "auth.failed", person_spn).is_empty()
        && !of(events, "auth.succeeded", person_spn).is_empty()
        && !of(events, "session.created", person_spn).is_empty()
        && !of(events, "session.revoked", person_spn).is_empty()
        && !of(events, "credential.changed", person_spn).is_empty()
        && !of(events, "access.denied", person_spn).is_empty()
        && !of_group(events, "group.member_added").is_empty()
        && !of_client(events, "oauth2.token_issued").is_empty()
        && !of_client(events, "oauth2.token_denied").is_empty()
}

fn reqwest_client() -> reqwest::Client {
    reqwest::Client::builder()
        .tls_danger_accept_invalid_certs(true)
        .tls_danger_accept_invalid_hostnames(true)
        .no_proxy()
        .build()
        .expect("reqwest client")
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

    // The person may not set the expiry of their own account: an ACP denial over HTTP.
    assert!(person_client
        .idm_person_account_set_attr(PERSON, "account_expire", &["2099-01-01T00:00:00Z"])
        .await
        .is_err());
    person_client.logout().await.expect("person logout");

    // idm_admin ends another session of the person, once the server has recorded it.
    let ended_client = rsclient.new_session().expect("person client");
    ended_client
        .auth_simple_password(PERSON, PERSON_PASSWORD)
        .await
        .expect("person login");
    let mut ended_session = None;
    for _ in 0..100 {
        ended_session = rsclient
            .idm_account_list_user_auth_token(PERSON)
            .await
            .expect("list the sessions")
            .into_iter()
            .find(|session| !matches!(session.state, UatStatusState::Revoked))
            .map(|session| session.session_id);
        if ended_session.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let ended_session = ended_session.expect("the session of the person");
    rsclient
        .idm_account_destroy_user_auth_token(PERSON, ended_session)
        .await
        .expect("end the session");

    // idm_admin adds the person to a group.
    rsclient
        .idm_group_create(GROUP, None)
        .await
        .expect("create the group");
    rsclient
        .idm_group_add_members(GROUP, &[PERSON])
        .await
        .expect("add the member");

    // admin creates an OAuth2 client, which gets a token with the client credentials
    // grant, and is refused one for a scope it has no access to.
    let admin_client = rsclient.new_session().expect("admin client");
    admin_client
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("admin login");
    admin_client
        .idm_oauth2_rs_basic_create(CLIENT, "Audit E2E Client", "https://audit.example.com")
        .await
        .expect("create the OAuth2 client");
    let client_secret = admin_client
        .idm_oauth2_rs_get_basic_secret(CLIENT)
        .await
        .ok()
        .flatten()
        .expect("OAuth2 client secret");
    let http = reqwest_client();
    let token_request = |scope: Option<&str>| {
        let form: AccessTokenRequest = GrantTypeReq::ClientCredentials {
            scope: scope.map(|scope| std::collections::BTreeSet::from([scope.to_string()])),
        }
        .into();
        http.post(rsclient.make_url(OAUTH2_TOKEN_ENDPOINT))
            .basic_auth(CLIENT, Some(client_secret.clone()))
            .form(&form)
            .send()
    };
    let response = token_request(None).await.expect("token request");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let access_token = response
        .json::<AccessTokenResponse>()
        .await
        .expect("token response")
        .access_token;
    let response = token_request(Some("audit_e2e_unmapped"))
        .await
        .expect("token request");
    assert!(!response.status().is_success());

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

        // The other one says who ended whose session.
        let ended = revoked
            .iter()
            .find(|event| event["details"]["session_id"] == ended_session.to_string())
            .expect("session.revoked by idm_admin");
        assert_eq!(ended["outcome"], "success");
        assert_eq!(ended["actor"]["spn"], "idm_admin@localhost");
        assert_eq!(ended["target"]["name"], person_spn);
        assert_eq!(ended["target"]["uuid"], created["actor"]["uuid"]);

        // The password was set by idm_admin, through a credential update session.
        let changed = of(events, "credential.changed", &person_spn);
        let changed = changed.first().expect("credential.changed");
        assert_eq!(changed["details"]["credential_type"], "password");
        assert_eq!(changed["details"]["change_type"], "create");
        assert_eq!(changed["actor"]["spn"], "idm_admin@localhost");
        assert_eq!(changed["target"]["uuid"], created["actor"]["uuid"]);

        // The refused change names the action and the person, not the attempted value.
        let denied = of(events, "access.denied", &person_spn);
        let denied = denied.first().expect("access.denied");
        assert_eq!(denied["outcome"], "denied");
        assert_eq!(denied["details"]["action"], "modify");
        assert_eq!(denied["source"]["protocol"], "https");

        // The membership change carries the stable uuids of the group and the member.
        let added = of_group(events, "group.member_added");
        let added = added.first().expect("group.member_added");
        assert_eq!(added["target"]["kind"], "group");
        assert!(added["target"]["uuid"].is_string(), "{added}");
        assert_eq!(added["actor"]["spn"], "idm_admin@localhost");
        assert_eq!(
            added["details"]["members_added"],
            serde_json::json!([created["actor"]["uuid"]])
        );

        // The token issued to the client, and the token refused to it.
        let issued = of_client(events, "oauth2.token_issued");
        let issued = issued.first().expect("oauth2.token_issued");
        assert_eq!(issued["outcome"], "success");
        assert_eq!(issued["details"]["grant_type"], "client_credentials");
        assert!(issued["details"]["session_id"].is_string(), "{issued}");
        assert!(issued["details"]["expires_at"].is_string(), "{issued}");
        assert_eq!(issued["target"]["kind"], "oauth2_client");
        let refused = of_client(events, "oauth2.token_denied");
        let refused = refused.first().expect("oauth2.token_denied");
        assert_eq!(refused["outcome"], "denied");
        assert_eq!(refused["details"]["grant_type"], "client_credentials");
        assert!(refused["reason"].is_string(), "{refused}");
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
            ADMIN_TEST_PASSWORD,
            admin_token.as_str(),
            person_token.as_str(),
            client_secret.as_str(),
            access_token.as_str(),
        ] {
            assert!(!raw.contains(secret), "a secret reached an audit sink");
        }
    }

    env.core_handle.shutdown().await;
}
