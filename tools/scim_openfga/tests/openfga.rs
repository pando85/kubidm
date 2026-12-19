//! The adapter against a real OpenFGA server.
//!
//! The server is found through `KUBIDM_TEST_OPENFGA_URL` (default `http://127.0.0.1:8080`).
//! When it can not be reached the test is skipped, unless `KUBIDM_TEST_OPENFGA_REQUIRED` is
//! set to anything but `0` or the empty string, as in CI. To run it locally:
//!
//! ```bash
//! docker run --rm -p 8080:8080 openfga/openfga run --playground-enabled=false
//! cargo test -p kubidm-scim-openfga --test openfga
//! ```
#![deny(warnings)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use kubidm_scim_openfga::openfga::{OpenFgaClient, TupleKey};
use kubidm_scim_openfga::{router, AppState, Config};
use serde_json::{json, Value};
use url::Url;
use uuid::Uuid;

const TOKEN: &str = "adapter-test-bearer-token";
const MODEL: &str = include_str!("../model.json");

fn openfga_url() -> String {
    std::env::var("KUBIDM_TEST_OPENFGA_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".to_string())
}

fn required() -> bool {
    std::env::var("KUBIDM_TEST_OPENFGA_REQUIRED")
        .is_ok_and(|value| !value.is_empty() && value != "0")
}

/// A new store with the sample model, or `None` when OpenFGA is not reachable and not
/// required.
async fn new_store(http: &reqwest::Client, base: &str) -> Option<(String, String)> {
    // A few attempts: a busy host can delay a single health check past its timeout.
    let mut reachable = false;
    for attempt in 0..5 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        reachable = http
            .get(format!("{base}/healthz"))
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .is_ok_and(|response| response.status().is_success());
        if reachable {
            break;
        }
    }
    if !reachable {
        assert!(
            !required(),
            "OpenFGA is required but {base} is not reachable"
        );
        eprintln!("Skipping: OpenFGA is not reachable at {base}");
        return None;
    }
    let store: Value = http
        .post(format!("{base}/stores"))
        .json(&json!({ "name": format!("kubidm-test-{}", Uuid::new_v4()) }))
        .send()
        .await
        .expect("create store")
        .error_for_status()
        .expect("create store")
        .json()
        .await
        .expect("store");
    let store_id = store["id"].as_str().expect("store id").to_string();
    let model: Value = serde_json::from_str(MODEL).expect("model");
    let model: Value = http
        .post(format!("{base}/stores/{store_id}/authorization-models"))
        .json(&model)
        .send()
        .await
        .expect("write model")
        .error_for_status()
        .expect("write model")
        .json()
        .await
        .expect("model id");
    let model_id = model["authorization_model_id"]
        .as_str()
        .expect("model id")
        .to_string();
    Some((store_id, model_id))
}

struct Adapter {
    http: reqwest::Client,
    base: String,
}

impl Adapter {
    async fn send(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut request = self
            .http
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(TOKEN);
        if let Some(body) = body {
            request = request
                .header("content-type", "application/scim+json")
                .body(body.to_string());
        }
        let response = request.send().await.expect("adapter request");
        let status = response.status().as_u16();
        let text = response.text().await.expect("body");
        let body = if text.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).expect("json body")
        };
        (status, body)
    }

    async fn ok(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> Value {
        let (status, body) = self.send(method.clone(), path, body).await;
        assert!(
            (200..300).contains(&status),
            "{method} {path} answered {status}: {body}"
        );
        body
    }

    async fn create_user(&self, uuid: Uuid, name: &str) -> String {
        let body = self
            .ok(
                reqwest::Method::POST,
                "/scim/v2/Users",
                Some(json!({
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                    "externalId": uuid.to_string(),
                    "userName": name,
                    "active": true,
                })),
            )
            .await;
        let id = body["id"].as_str().expect("id").to_string();
        assert_eq!(id, uuid.to_string());
        id
    }

    async fn create_group(&self, uuid: Uuid, name: &str) -> String {
        let body = self
            .ok(
                reqwest::Method::POST,
                "/scim/v2/Groups",
                Some(json!({
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                    "externalId": uuid.to_string(),
                    "displayName": name,
                })),
            )
            .await;
        body["id"].as_str().expect("id").to_string()
    }

    async fn patch(&self, path: &str, operations: Value) {
        self.ok(
            reqwest::Method::PATCH,
            path,
            Some(json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": operations,
            })),
        )
        .await;
    }
}

async fn check(fga: &OpenFgaClient, user: &str, relation: &str, object: &str) -> bool {
    fga.check(&TupleKey::new(user, relation, object))
        .await
        .expect("check")
}

async fn tuples(fga: &OpenFgaClient) -> BTreeSet<TupleKey> {
    fga.read(None).await.expect("read").into_iter().collect()
}

#[tokio::test]
async fn scim_to_openfga() {
    let http = reqwest::Client::new();
    let base = openfga_url();
    let Some((store_id, model_id)) = new_store(&http, &base).await else {
        return;
    };
    let fga = OpenFgaClient::new(
        &Url::parse(&base).expect("url"),
        &store_id,
        Some(model_id.clone()),
        None,
    )
    .expect("client");

    let state_dir = tempfile::tempdir().expect("tempdir");
    let state_file = state_dir.path().join("state.json");
    let config = Config::try_parse_from([
        "kubidm-scim-openfga",
        "--scim-bearer-token",
        TOKEN,
        "--openfga-api-url",
        &base,
        "--openfga-store-id",
        &store_id,
        "--openfga-authorization-model-id",
        &model_id,
        "--state-file",
        state_file.to_str().expect("path"),
    ])
    .expect("config");
    let (state, had_state) = AppState::new(&config).expect("state");
    assert!(!had_state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let app = router(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let adapter = Adapter {
        http: http.clone(),
        base: format!("http://{address}"),
    };

    // Authentication.
    let response = http
        .get(format!("{}/scim/v2/Users", adapter.base))
        .bearer_auth("wrong-token-wrong-token")
        .send()
        .await
        .expect("request");
    assert_eq!(response.status().as_u16(), 401);

    let (alice_uuid, bob_uuid) = (Uuid::new_v4(), Uuid::new_v4());
    let (child_uuid, parent_uuid) = (Uuid::new_v4(), Uuid::new_v4());
    let alice = adapter.create_user(alice_uuid, "alice").await;
    let bob = adapter.create_user(bob_uuid, "bob").await;
    let child = adapter.create_group(child_uuid, "child").await;
    let parent = adapter.create_group(parent_uuid, "parent").await;
    let (user_alice, user_bob) = (format!("user:{alice}"), format!("user:{bob}"));
    let (group_child, group_parent) = (format!("group:{child}"), format!("group:{parent}"));

    // A second create with the same externalId is a conflict, found by filter.
    let (status, _) = adapter
        .send(
            reqwest::Method::POST,
            "/scim/v2/Users",
            Some(json!({"externalId": alice_uuid.to_string(), "userName": "alice2"})),
        )
        .await;
    assert_eq!(status, 409);
    let found = adapter
        .ok(
            reqwest::Method::GET,
            &format!("/scim/v2/Users?filter=externalId%20eq%20%22{alice_uuid}%22"),
            None,
        )
        .await;
    assert_eq!(found["totalResults"], 1);
    assert_eq!(found["Resources"][0]["id"], alice);

    // Memberships, as Kubidm sends them: alice in the child group, the child group and bob
    // in the parent group.
    adapter
        .patch(
            &format!("/scim/v2/Groups/{child}"),
            json!([{"op": "add", "path": "members", "value": [{"value": alice, "type": "User"}]}]),
        )
        .await;
    adapter
        .patch(
            &format!("/scim/v2/Groups/{parent}"),
            json!([{"op": "add", "path": "members", "value": [
                {"value": child, "type": "Group"},
                {"value": bob, "type": "User"},
            ]}]),
        )
        .await;
    assert_eq!(
        tuples(&fga).await,
        BTreeSet::from([
            TupleKey::new(&user_alice, "member", &group_child),
            TupleKey::new(format!("{group_child}#member"), "member", &group_parent),
            TupleKey::new(&user_bob, "member", &group_parent),
        ])
    );
    assert!(check(&fga, &user_alice, "member", &group_parent).await);

    // An application grants permissions to the parent group and to bob, and checks them
    // with the token's `sub`.
    let bob_app_tuples = BTreeSet::from([
        TupleKey::new(&user_bob, "owner", "document:budget"),
        TupleKey::new(&user_bob, "viewer", "document:roadmap"),
    ]);
    fga.write(
        &[TupleKey::new(
            format!("{group_parent}#member"),
            "viewer",
            "document:plan",
        )],
        &[],
    )
    .await
    .expect("app tuples");
    fga.write(&bob_app_tuples.iter().cloned().collect::<Vec<_>>(), &[])
        .await
        .expect("app tuples");
    assert!(check(&fga, &user_alice, "viewer", "document:plan").await);
    assert!(check(&fga, &user_bob, "viewer", "document:budget").await);

    // Deactivating bob deletes his memberships, and only them: the application's tuples
    // stay, so his access through groups goes and his direct grants remain.
    adapter
        .patch(
            &format!("/scim/v2/Users/{bob}"),
            json!([{"op": "replace", "path": "active", "value": false}]),
        )
        .await;
    assert!(!check(&fga, &user_bob, "member", &group_parent).await);
    assert!(!check(&fga, &user_bob, "viewer", "document:plan").await);
    assert!(check(&fga, &user_bob, "viewer", "document:roadmap").await);
    assert_eq!(
        fga.read_by_user(&user_bob)
            .await
            .expect("read")
            .into_iter()
            .collect::<BTreeSet<_>>(),
        bob_app_tuples
    );
    // A full sync while he is inactive does not delete them either.
    let summary = adapter.ok(reqwest::Method::POST, "/full-sync", None).await;
    assert_eq!(summary, json!({"written": 0, "deleted": 0}));
    // Reactivating him restores his memberships; the application's grants were kept.
    let reactivated = adapter
        .ok(
            reqwest::Method::PUT,
            &format!("/scim/v2/Users/{bob}"),
            Some(json!({"externalId": bob_uuid.to_string(), "userName": "bob", "active": true})),
        )
        .await;
    assert_eq!(reactivated["active"], true);
    assert!(check(&fga, &user_bob, "member", &group_parent).await);
    assert!(check(&fga, &user_bob, "owner", "document:budget").await);

    // Removing alice from the child group removes her access through the parent.
    adapter
        .patch(
            &format!("/scim/v2/Groups/{child}"),
            json!([{"op": "remove", "path": format!("members[value eq \"{alice}\"]")}]),
        )
        .await;
    assert!(!check(&fga, &user_alice, "viewer", "document:plan").await);

    // Changes made to OpenFGA behind the adapter's back are repaired by a full sync, which
    // is idempotent.
    fga.write(
        &[TupleKey::new(&user_alice, "member", &group_parent)],
        &[TupleKey::new(&user_bob, "member", &group_parent)],
    )
    .await
    .expect("drift");
    let summary = adapter.ok(reqwest::Method::POST, "/full-sync", None).await;
    assert_eq!(summary, json!({"written": 1, "deleted": 1}));
    let summary = adapter.ok(reqwest::Method::POST, "/full-sync", None).await;
    assert_eq!(summary, json!({"written": 0, "deleted": 0}));
    assert!(check(&fga, &user_bob, "member", &group_parent).await);
    assert!(!check(&fga, &user_alice, "member", &group_parent).await);

    // Deleting the child group deletes the managed tuples on it and held by its userset,
    // and keeps the application's.
    let child_app_tuple = TupleKey::new(format!("{group_child}#member"), "editor", "document:plan");
    fga.write(std::slice::from_ref(&child_app_tuple), &[])
        .await
        .expect("app tuple");
    adapter
        .ok(
            reqwest::Method::DELETE,
            &format!("/scim/v2/Groups/{child}"),
            None,
        )
        .await;
    let remaining: BTreeSet<TupleKey> = tuples(&fga)
        .await
        .into_iter()
        .filter(|tuple| tuple.user.contains(&child) || tuple.object.contains(&child))
        .collect();
    assert_eq!(remaining, BTreeSet::from([child_app_tuple]));
    let parent_group = adapter
        .ok(
            reqwest::Method::GET,
            &format!("/scim/v2/Groups/{parent}"),
            None,
        )
        .await;
    assert_eq!(parent_group["members"].as_array().map(Vec::len), Some(1));

    // Deleting alice deletes her managed tuples, which a full sync with a complete list
    // also does, and keeps the application's.
    let alice_app_tuple = TupleKey::new(&user_alice, "viewer", "document:notes");
    fga.write(
        &[
            alice_app_tuple.clone(),
            TupleKey::new(&user_alice, "member", &group_parent),
        ],
        &[],
    )
    .await
    .expect("app tuple");
    adapter
        .ok(
            reqwest::Method::DELETE,
            &format!("/scim/v2/Users/{alice}"),
            None,
        )
        .await;
    assert_eq!(
        fga.read_by_user(&user_alice).await.expect("read"),
        vec![alice_app_tuple.clone()]
    );
    let summary = adapter
        .ok(
            reqwest::Method::POST,
            "/full-sync",
            Some(json!({
                "Users": [{"externalId": bob_uuid.to_string(), "userName": "bob"}],
                "Groups": [{"externalId": parent_uuid.to_string(), "displayName": "parent",
                            "members": [{"value": bob}]}],
            })),
        )
        .await;
    assert_eq!(summary, json!({"written": 0, "deleted": 0}));
    assert_eq!(
        tuples(&fga)
            .await
            .into_iter()
            .filter(|tuple| tuple.relation == "member")
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([TupleKey::new(&user_bob, "member", &group_parent)])
    );
    let all = tuples(&fga).await;
    assert!(all.contains(&alice_app_tuple), "{all:?}");
    assert!(bob_app_tuples.is_subset(&all), "{all:?}");

    // The state survives a restart, and a full sync on start repairs OpenFGA.
    fga.write(&[], &[TupleKey::new(&user_bob, "member", &group_parent)])
        .await
        .expect("drift");
    let (restarted, had_state) = AppState::new(&config).expect("state");
    assert!(had_state);
    let summary = restarted.full_sync(None).await.expect("sync");
    assert_eq!(summary.written, 1);
    assert!(check(&fga, &user_bob, "member", &group_parent).await);
}
