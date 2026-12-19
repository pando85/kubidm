//! Kubidm: outbound SCIM provisioning through the SCIM-to-OpenFGA adapter into a real
//! OpenFGA server, and a permission check with the user's UUID, as an application does
//! with the `sub` of a Kubidm token.
//!
//! OpenFGA is found through `KUBIDM_TEST_OPENFGA_URL` (default `http://127.0.0.1:8080`).
//! The test is skipped when it can not be reached, unless `KUBIDM_TEST_OPENFGA_REQUIRED` is
//! set to anything but `0` or the empty string.
#![deny(warnings)]
use std::sync::Arc;
use std::time::Duration;

use kubidm_client::KubidmClient;
use kubidm_proto::constants::{
    ATTR_SCIM_TARGET_ENABLED, ATTR_SCIM_TARGET_GROUP, ATTR_SCIM_TARGET_SCOPE_GROUP, ATTR_UUID,
};
use kubidm_scim_openfga::openfga::{OpenFgaClient, TupleKey};
use kubidm_scim_openfga::{router, AppState, Config};
use kubidmd_testkit::{
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD, IDM_ADMIN_TEST_USER,
};
use serde_json::{json, Value};
use url::Url;

const TOKEN: &str = "scim-openfga-e2e-bearer-token";
const MODEL: &str = include_str!("../../../../tools/scim_openfga/model.json");
const WAIT: Duration = Duration::from_secs(45);

async fn openfga() -> Option<(String, String, String)> {
    let base = std::env::var("KUBIDM_TEST_OPENFGA_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:8080".to_string());
    let required = std::env::var("KUBIDM_TEST_OPENFGA_REQUIRED")
        .is_ok_and(|value| !value.is_empty() && value != "0");
    let http = reqwest::Client::new();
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
        assert!(!required, "OpenFGA is required but {base} is not reachable");
        eprintln!("Skipping: OpenFGA is not reachable at {base}");
        return None;
    }
    let store: Value = http
        .post(format!("{base}/stores"))
        .json(&json!({ "name": "kubidm-scim-e2e" }))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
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
        .and_then(reqwest::Response::error_for_status)
        .expect("write model")
        .json()
        .await
        .expect("model");
    let model_id = model["authorization_model_id"]
        .as_str()
        .expect("model id")
        .to_string();
    Some((base, store_id, model_id))
}

async fn uuid_of(entry: Option<kubidm_proto::v1::Entry>) -> String {
    entry
        .and_then(|entry| entry.attrs.get(ATTR_UUID).and_then(|v| v.first().cloned()))
        .expect("no uuid")
}

async fn eventually(fga: &OpenFgaClient, tuple: &TupleKey, expected: bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if fga.check(tuple).await.expect("check") == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "Timed out waiting for {tuple} to be {expected}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[kubidmd_testkit::test(scim_provisioning_node = true)]
async fn test_scim_openfga_end_to_end(rsclient: &KubidmClient) {
    let Some((base, store_id, model_id)) = openfga().await else {
        return;
    };
    let config = Config {
        listen: "127.0.0.1:0".to_string(),
        scim_bearer_token: Some(TOKEN.to_string()),
        scim_bearer_token_file: None,
        openfga_api_url: Url::parse(&base).expect("url"),
        openfga_store_id: store_id.clone(),
        openfga_authorization_model_id: Some(model_id.clone()),
        openfga_api_token: None,
        state_file: None,
    };
    let (state, _) = AppState::new(&config).expect("adapter");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let app = router(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let fga = OpenFgaClient::new(
        &Url::parse(&base).expect("url"),
        &store_id,
        Some(model_id),
        None,
    )
    .expect("client");

    // alice is in scope and in the editors group, which is nested in the pushed app group.
    let _ = rsclient.logout().await;
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("login");
    rsclient
        .idm_person_account_create("fga_alice", "Alice")
        .await
        .expect("person");
    for group in ["fga_scope", "fga_app", "fga_editors"] {
        rsclient.idm_group_create(group, None).await.expect("group");
    }
    rsclient
        .idm_group_add_members("fga_scope", &["fga_alice"])
        .await
        .expect("members");
    rsclient
        .idm_group_add_members("fga_editors", &["fga_alice"])
        .await
        .expect("members");
    rsclient
        .idm_group_add_members("fga_app", &["fga_editors"])
        .await
        .expect("members");
    let alice = uuid_of(
        rsclient
            .idm_person_account_get("fga_alice")
            .await
            .expect("get"),
    )
    .await;
    let app = uuid_of(rsclient.idm_group_get("fga_app").await.expect("get")).await;

    let _ = rsclient.logout().await;
    rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("login");
    let target_url = Url::parse(&format!("http://{address}/scim/v2")).expect("url");
    rsclient
        .idm_scim_target_create("openfga", &target_url, None)
        .await
        .expect("target");
    rsclient
        .idm_scim_target_set_bearer_token("openfga", TOKEN)
        .await
        .expect("token");
    rsclient
        .idm_scim_target_add_attr("openfga", ATTR_SCIM_TARGET_SCOPE_GROUP, &["fga_scope"])
        .await
        .expect("scope");
    rsclient
        .idm_scim_target_add_attr("openfga", ATTR_SCIM_TARGET_GROUP, &["fga_app"])
        .await
        .expect("group");
    rsclient
        .idm_scim_target_set_attr("openfga", ATTR_SCIM_TARGET_ENABLED, &["true"])
        .await
        .expect("enable");

    // alice is a member of the app group through the nested editors group.
    let user = format!("user:{alice}");
    eventually(
        &fga,
        &TupleKey::new(&user, "member", format!("group:{app}")),
        true,
    )
    .await;
    // The application grants the app group a permission, and checks it for the `sub`.
    fga.write(
        &[TupleKey::new(
            format!("group:{app}#member"),
            "viewer",
            "document:roadmap",
        )],
        &[],
    )
    .await
    .expect("grant");
    let can_view = TupleKey::new(&user, "viewer", "document:roadmap");
    assert!(fga.check(&can_view).await.expect("check"));

    // alice leaves the scope: she is deactivated, and loses the permission.
    let _ = rsclient.logout().await;
    rsclient
        .auth_simple_password(IDM_ADMIN_TEST_USER, IDM_ADMIN_TEST_PASSWORD)
        .await
        .expect("login");
    rsclient
        .idm_group_remove_members("fga_scope", &["fga_alice"])
        .await
        .expect("remove");
    eventually(&fga, &can_view, false).await;
    assert!(fga.read_by_user(&user).await.expect("read").is_empty());
}
