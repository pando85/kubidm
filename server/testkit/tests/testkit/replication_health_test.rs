//! Replication health end to end: real servers that replicate over mTLS, their `/readyz`
//! and their replication tracker, through every state an operator sees.
//!
//! The topology, every node in a domain of its own until replication joins them:
//!
//! * `a` created the domain. It only supplies `b`.
//! * `b` is a fresh replica. It pulls from `a` with `automatic_refresh`, and is a
//!   `mutual-pull` partner of `c` without it.
//! * `c` is a `mutual-pull` partner of `b`, created on its own: a peer in another domain.
//!
//! Each node is started once with an empty peer map to read its replication certificate
//! over the admin socket, as an operator does with `kubidmd show-replication-certificate`,
//! and restarted on the same database with the certificates of its peers.

use futures::{SinkExt, StreamExt};
use kubidm_client::KubidmClient;
use kubidmd_core::{
    admin::{AdminTaskRequest, AdminTaskResponse, ClientCodec},
    config::{Configuration, IntegrationTestConfig},
};
use kubidmd_lib::{
    prelude::QueryServerTransactionPublic,
    status::{tracker_now, PeerInfo},
};
use kubidmd_testkit::{
    allocate_port, login_put_admin_idm_admins, setup_async_test, AsyncTestEnvironment,
    ADMIN_TEST_PASSWORD, ADMIN_TEST_USER,
};
use serde_json::{json, Value};
use std::{
    future::Future,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{net::UnixStream, time::Instant};
use tokio_util::codec::Framed;
use uuid::Uuid;

/// The replication poll interval of the nodes, in seconds. A supplier is stale after four
/// intervals without a sync, and replication failed after twenty of failing applies.
pub(super) const POLL_INTERVAL: u64 = 1;
/// Long enough for any state change that takes a few polls, with room for a runner loaded
/// by the rest of the testkit: every wait polls, so a fast run does not wait any longer.
pub(super) const CONVERGE: Duration = Duration::from_secs(180);

const GROUP_FROM_A: &str = "replicated_from_a";

fn run<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("Failed to build the tokio runtime")
        .block_on(Box::pin(future))
}

/// A node of the topology: its database, admin socket and replication address persist
/// across restarts. The replication port stays reserved for this process while the node
/// is down, so that no other test takes it before the node is restarted on it.
pub(super) struct Node {
    db_path: PathBuf,
    pub(super) admin_socket: PathBuf,
    repl_port: u16,
}

impl Node {
    pub(super) fn new(dir: &Path, name: &str) -> Self {
        Node {
            db_path: dir.join(format!("{name}.db")),
            admin_socket: dir.join(format!("{name}.sock")),
            repl_port: allocate_port(),
        }
    }

    /// The replication origin of this node, as its peers name it.
    pub(super) fn origin(&self) -> String {
        format!("repl://localhost:{}", self.repl_port)
    }

    /// The `[replication]` section of this node with `peers`, as the server config holds it.
    fn config(&self, peers: Value) -> Configuration {
        let mut section = json!({
            "origin": self.origin(),
            "bindaddress": format!("127.0.0.1:{}", self.repl_port),
            "task_poll_interval": POLL_INTERVAL,
        });
        if let (Some(section), Some(peers)) = (section.as_object_mut(), peers.as_object()) {
            section.extend(peers.clone());
        }
        Configuration {
            db_path: Some(self.db_path.clone()),
            adminbindpath: self
                .admin_socket
                .to_str()
                .expect("The admin socket path is not UTF-8")
                .to_string(),
            integration_test_config: Some(Box::new(IntegrationTestConfig {
                admin_socket: true,
                replication: true,
                ..Default::default()
            })),
            repl_config: Some(
                serde_json::from_value(section).expect("Invalid replication configuration"),
            ),
            ..Configuration::new_for_test()
        }
    }

    pub(super) async fn start(&self, peers: Value) -> AsyncTestEnvironment {
        setup_async_test(self.config(peers)).await
    }

    /// Create the database of this node in a domain of its own, and return its
    /// replication certificate.
    pub(super) async fn bootstrap(&self) -> String {
        let mut env = self.start(json!({})).await;
        let cert = match admin(
            &self.admin_socket,
            AdminTaskRequest::ShowReplicationCertificate,
        )
        .await
        {
            AdminTaskResponse::ShowReplicationCertificate { cert } => cert,
            other => panic!(
                "Unexpected certificate response: {}",
                serde_json::to_string(&other).unwrap_or_default()
            ),
        };
        env.core_handle.shutdown().await;
        cert
    }
}

/// One request over the admin socket, returning every response until it closes.
async fn admin_all(socket: &Path, request: AdminTaskRequest) -> Vec<AdminTaskResponse> {
    let stream = UnixStream::connect(socket)
        .await
        .expect("Unable to connect to the admin socket");
    let mut framed = Framed::new(stream, ClientCodec);
    framed
        .send(request)
        .await
        .expect("Unable to send the admin request");
    let mut responses = Vec::new();
    while let Some(response) = framed.next().await {
        let response = response.expect("Unable to decode the admin response");
        let last = !matches!(response, AdminTaskResponse::RefreshStarted { .. });
        responses.push(response);
        if last {
            break;
        }
    }
    responses
}

async fn admin(socket: &Path, request: AdminTaskRequest) -> AdminTaskResponse {
    admin_all(socket, request)
        .await
        .pop()
        .expect("The admin socket closed without a response")
}

fn describe(responses: &[AdminTaskResponse]) -> String {
    serde_json::to_string(responses).unwrap_or_else(|err| format!("<unserializable: {err}>"))
}

async fn readyz(rsclient: &KubidmClient) -> (u16, Value) {
    let res = rsclient
        .client()
        .get(rsclient.make_url("/readyz"))
        .send()
        .await
        .expect("Failed to send request");
    let status = res.status().as_u16();
    let body = res.json().await.expect("Failed to parse JSON");
    (status, body)
}

/// Poll `/readyz` until `accept` holds, and return the matching answer.
pub(super) async fn wait_readyz(
    rsclient: &KubidmClient,
    what: &str,
    accept: impl Fn(u16, &Value) -> bool,
) -> Value {
    let deadline = Instant::now() + CONVERGE;
    loop {
        let (status, body) = readyz(rsclient).await;
        if accept(status, &body) {
            return body;
        }
        if Instant::now() > deadline {
            panic!("Timed out waiting for {what}, last /readyz: {status} {body}");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn domain_uuid(env: &AsyncTestEnvironment) -> Uuid {
    env.core_handle
        .query_server()
        .read()
        .await
        .expect("Unable to read the query server")
        .get_domain_uuid()
}

/// The replication tracker's view of the supplier `origin`.
fn peer(env: &AsyncTestEnvironment, origin: &str) -> PeerInfo {
    env.core_handle
        .query_server()
        .health()
        .get_peers(tracker_now())
        .expect("Replication is not tracked")
        .into_iter()
        .find(|peer| peer.url == origin)
        .unwrap_or_else(|| panic!("{origin} is not a tracked supplier"))
}

pub(super) async fn admin_client(env: &AsyncTestEnvironment) -> &KubidmClient {
    env.rsclient
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
        .expect("Unable to log in as admin");
    &env.rsclient
}

/// Refresh the node behind `socket` from `from`, as
/// `kubidmd refresh-replication-consumer --from` does.
pub(super) async fn refresh_from(socket: &Path, from: &str) -> Vec<AdminTaskResponse> {
    admin_all(
        socket,
        AdminTaskRequest::RefreshReplicationConsumerFrom {
            from: from.to_string(),
        },
    )
    .await
}

// The fault injection that makes applying replicated changes fail only exists in debug
// builds.
#[cfg(debug_assertions)]
#[test]
fn test_replication_health_end_to_end() {
    run(async {
        let dir = tempfile::tempdir().expect("Unable to create a temporary directory");
        let (a, b, c) = (
            Node::new(dir.path(), "a"),
            Node::new(dir.path(), "b"),
            Node::new(dir.path(), "c"),
        );
        let a_cert = a.bootstrap().await;
        let b_cert = b.bootstrap().await;
        let c_cert = c.bootstrap().await;

        let a_peers = json!({ b.origin(): { "type": "allow-pull", "consumer_cert": b_cert } });
        let b_peers = json!({
            a.origin(): { "type": "pull", "supplier_cert": a_cert, "automatic_refresh": true },
            c.origin(): { "type": "mutual-pull", "partner_cert": c_cert },
        });
        let c_peers = json!({ b.origin(): { "type": "mutual-pull", "partner_cert": b_cert } });

        // 1. A fresh replica whose automatic_refresh supplier is down. Its other partner
        // answers from another domain, and is not configured with automatic_refresh: the
        // replica must not request a refresh from it, and must not take traffic.
        let mut env_c = c.start(c_peers.clone()).await;
        let mut env_b = b.start(b_peers.clone()).await;
        let b_domain = domain_uuid(&env_b).await;
        let c_domain = domain_uuid(&env_c).await;
        assert_ne!(b_domain, c_domain);

        let body = wait_readyz(&env_b.rsclient, "b to hear from c", |_, body| {
            body["replication_state"] == "refresh_required"
        })
        .await;
        assert_eq!(body["serving_ready"], "not_ready", "{body}");
        assert_eq!(body["peers"]["total"], 2, "{body}");
        assert_eq!(body["peers"]["foreign"], 0, "{body}");
        // Several polls of c later, b is still in its own domain and not ready.
        tokio::time::sleep(Duration::from_secs(5 * POLL_INTERVAL)).await;
        assert_eq!(domain_uuid(&env_b).await, b_domain);
        let (status, body) = readyz(&env_b.rsclient).await;
        assert_eq!(status, 503, "{body}");
        assert_eq!(body["replication_state"], "refresh_required", "{body}");
        assert!(!peer(&env_b, &a.origin()).connected);

        // 2. The supplier comes up: the replica is refreshed from it, and it is ready. The
        // refresh a requires is restricted to a: before, it went to whichever supplier task
        // took it first, and c's task, idle while a's closed its connection, usually won,
        // leaving b in c's domain and a refused by the guard forever. The partner in another
        // domain is now held back by the domain mismatch guard: b holds replicated content,
        // so it is never replaced with c's, and b reports degraded.
        let mut env_a = a.start(a_peers.clone()).await;
        let a_domain = domain_uuid(&env_a).await;
        let (status, body) = readyz(&env_a.rsclient).await;
        assert_eq!(status, 200, "The domain origin is ready at once: {body}");

        // a must be fresh as well: under load, a poll of a can come later than the four
        // intervals after which a is stale.
        let body = wait_readyz(
            &env_b.rsclient,
            "b to be refreshed from a",
            |status, body| {
                status == 200 && body["peers"]["foreign"] == 1 && body["peers"]["healthy"] == 1
            },
        )
        .await;
        assert_eq!(body["serving_ready"], "ready", "{body}");
        assert_eq!(body["replication_state"], "degraded", "{body}");
        assert_eq!(
            body["message"],
            "Degraded: 1 peer(s) in another domain; operator action required"
        );
        assert_eq!(
            domain_uuid(&env_b).await,
            a_domain,
            "b must be refreshed from its automatic_refresh supplier a, never from c"
        );
        let c_on_b = peer(&env_b, &c.origin());
        assert!(c_on_b.foreign_domain && c_on_b.stale, "{c_on_b:?}");
        let a_on_b = peer(&env_b, &a.origin());
        assert!(a_on_b.connected && !a_on_b.stale && !a_on_b.foreign_domain);
        // The guard holds over further polls of c.
        tokio::time::sleep(Duration::from_secs(3 * POLL_INTERVAL)).await;
        assert_eq!(domain_uuid(&env_b).await, a_domain);
        assert!(peer(&env_b, &c.origin()).foreign_domain);

        // Changes on a reach b incrementally.
        login_put_admin_idm_admins(&env_a.rsclient).await;
        env_a
            .rsclient
            .idm_group_create(GROUP_FROM_A, None)
            .await
            .expect("Unable to create a group on a");
        let rsclient_b = admin_client(&env_b).await;
        let deadline = Instant::now() + CONVERGE;
        while rsclient_b
            .idm_group_get(GROUP_FROM_A)
            .await
            .expect("Unable to read a group on b")
            .is_none()
        {
            assert!(Instant::now() < deadline, "The group never reached b");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        // 3. The operator resolves the mismatch as b's error message says: c is the node
        // out of the domain, so c is refreshed from b with `--from`. A refresh from a node
        // that is not a supplier is refused first.
        let refused = refresh_from(&c.admin_socket, &a.origin()).await;
        assert!(
            matches!(
                refused.as_slice(),
                [AdminTaskResponse::ErrorMessage { message }]
                    if message.contains("is not a replication supplier of this node")
            ),
            "{}",
            describe(&refused)
        );
        assert_eq!(domain_uuid(&env_c).await, c_domain);

        let refreshed = refresh_from(&c.admin_socket, &b.origin()).await;
        assert!(
            matches!(
                refreshed.as_slice(),
                [
                    AdminTaskResponse::RefreshStarted { supplier },
                    AdminTaskResponse::Success
                ] if *supplier == b.origin()
            ),
            "{}",
            describe(&refreshed)
        );
        assert_eq!(domain_uuid(&env_c).await, a_domain);

        let body = wait_readyz(&env_b.rsclient, "b to sync with c again", |status, body| {
            status == 200 && body["replication_state"] == "healthy"
        })
        .await;
        assert_eq!(body["peers"]["foreign"], 0, "{body}");
        assert_eq!(body["peers"]["healthy"], 2, "{body}");
        assert_eq!(body["message"], "Ready to serve traffic");

        // 4. The supplier goes down: b keeps serving, degraded, with a stale supplier.
        env_a.core_handle.shutdown().await;
        // Under load c can go stale for a moment as well: wait for a to be the stale one.
        let body = wait_readyz(&env_b.rsclient, "a to go stale on b", |_, body| {
            body["replication_state"] == "degraded"
                && body["peers"]["stale"] == 1
                && peer(&env_b, &a.origin()).stale
        })
        .await;
        assert_eq!(body["serving_ready"], "ready", "{body}");
        assert_eq!(body["peers"]["stale"], 1, "{body}");
        assert_eq!(body["peers"]["foreign"], 0, "{body}");
        assert_eq!(body["message"], "Ready to serve traffic");
        let a_on_b = peer(&env_b, &a.origin());
        assert!(!a_on_b.connected && a_on_b.stale && !a_on_b.foreign_domain);

        // It comes back: healthy again.
        let mut env_a = a.start(a_peers).await;
        wait_readyz(&env_b.rsclient, "b to sync with a again", |status, body| {
            status == 200 && body["replication_state"] == "healthy"
        })
        .await;

        // 5. b can no longer apply what its suppliers send: once that lasted the failed
        // window, replication is failed. The failing commits make the database unhealthy
        // as well, so b is not ready all along.
        let qs_b = env_b.core_handle.query_server();
        qs_b.inject_commit_failures(u32::MAX);
        let body = wait_readyz(&env_b.rsclient, "b's replication to fail", |_, body| {
            body["replication_state"] == "failed"
        })
        .await;
        assert_eq!(body["serving_ready"], "not_ready", "{body}");
        assert_eq!(body["database_health"], "unhealthy", "{body}");
        let (status, _) = readyz(&env_b.rsclient).await;
        assert_eq!(status, 503);

        // Once b applies changes again, the next sync recovers it.
        qs_b.inject_commit_failures(0);
        let body = wait_readyz(&env_b.rsclient, "b to recover", |status, body| {
            status == 200 && body["replication_state"] == "healthy"
        })
        .await;
        assert_eq!(body["database_health"], "healthy", "{body}");

        env_c.core_handle.shutdown().await;
        env_b.core_handle.shutdown().await;
        env_a.core_handle.shutdown().await;
    });
}
