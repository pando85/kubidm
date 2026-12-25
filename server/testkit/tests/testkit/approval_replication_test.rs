//! The approval gate over HTTP, on two real servers that replicate over mTLS with the default
//! poll interval, and are not running at the same time while people change groups on both.

use futures::{SinkExt, StreamExt};
use kubidm_client::KubidmClient;
use kubidm_proto::v1::{
    ApprovalOperationType, ApprovalPattern, ApprovalPolicyCreateRequest,
    ApprovalRequestCreateRequest, ApprovalRequestState,
};
use kubidmd_core::{
    admin::{AdminTaskRequest, AdminTaskResponse, ClientCodec},
    config::{Configuration, IntegrationTestConfig},
};
use kubidmd_testkit::{
    allocate_port, login_put_admin_idm_admins, setup_async_test, AsyncTestEnvironment,
    NOT_ADMIN_TEST_PASSWORD,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{net::UnixStream, time::Instant};
use tokio_util::codec::Framed;

struct Node {
    db_path: PathBuf,
    admin_socket: PathBuf,
    repl_port: u16,
}

impl Node {
    fn new(dir: &Path, name: &str) -> Self {
        Node {
            db_path: dir.join(format!("{name}.db")),
            admin_socket: dir.join(format!("{name}.sock")),
            repl_port: allocate_port(),
        }
    }

    fn origin(&self) -> String {
        format!("repl://localhost:{}", self.repl_port)
    }

    async fn start(&self, peers: Value) -> AsyncTestEnvironment {
        // No task_poll_interval: the default.
        let mut section = json!({
            "origin": self.origin(),
            "bindaddress": format!("127.0.0.1:{}", self.repl_port),
        });
        section
            .as_object_mut()
            .unwrap()
            .extend(peers.as_object().unwrap().clone());
        setup_async_test(Configuration {
            db_path: Some(self.db_path.clone()),
            adminbindpath: self.admin_socket.to_str().unwrap().to_string(),
            integration_test_config: Some(Box::new(IntegrationTestConfig {
                admin_socket: true,
                replication: true,
                ..Default::default()
            })),
            repl_config: Some(serde_json::from_value(section).expect("config")),
            ..Configuration::new_for_test()
        })
        .await
    }

    async fn bootstrap(&self) -> String {
        let mut env = self.start(json!({})).await;
        let stream = UnixStream::connect(&self.admin_socket)
            .await
            .expect("socket");
        let mut framed = Framed::new(stream, ClientCodec);
        framed
            .send(AdminTaskRequest::ShowReplicationCertificate)
            .await
            .expect("send");
        let cert = match framed.next().await {
            Some(Ok(AdminTaskResponse::ShowReplicationCertificate { cert })) => cert,
            _ => panic!("no certificate"),
        };
        env.core_handle.shutdown().await;
        cert
    }
}

/// A new privileged session of `who` on the server of `client`, once `who` is known there.
async fn session(client: &KubidmClient, who: &str) -> KubidmClient {
    let start = Instant::now();
    loop {
        let client = client.new_session().expect("session");
        if client
            .auth_simple_password(who, NOT_ADMIN_TEST_PASSWORD)
            .await
            .is_ok()
        {
            client
                .reauth_simple_password(NOT_ADMIN_TEST_PASSWORD)
                .await
                .expect("reauth");
            return client;
        }
        assert!(start.elapsed() < LIMIT, "{who} can't log in");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// How long the servers may take to tell each other.
const LIMIT: Duration = Duration::from_secs(180);

async fn uuid(client: &KubidmClient, who: &str) -> String {
    client
        .idm_person_account_get(who)
        .await
        .expect("read")
        .expect("person")
        .attrs["uuid"][0]
        .clone()
}

async fn has(client: &KubidmClient, group: &str, attr: &str, name: &str) -> bool {
    client
        .idm_group_get(group)
        .await
        .expect("read")
        .expect("group")
        .attrs
        .get(attr)
        .is_some_and(|values| {
            values
                .iter()
                .any(|value| value.starts_with(&format!("{name}@")))
        })
}

/// Whether TEAM is in OPERATORS, and MALLORY in TEAM and high privilege.
async fn state(client: &KubidmClient) -> (bool, bool, bool) {
    let high_privilege = client
        .idm_person_account_get("mallory")
        .await
        .expect("read")
        .expect("person")
        .attrs
        .get("memberof")
        .is_some_and(|groups| groups.iter().any(|g| g.starts_with("idm_high_privilege@")));
    (
        has(client, "operators", "member", "team").await,
        has(client, "team", "member", "mallory").await,
        high_privilege,
    )
}

async fn wait_for(name: &str, client: &KubidmClient, wanted: (bool, bool, bool)) {
    let start = Instant::now();
    loop {
        let now = state(client).await;
        if now == wanted {
            return;
        }
        assert!(start.elapsed() < LIMIT, "{name} is {now:?}, not {wanted:?}");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// `requester` asks to add `member` to `target`, and `approver` approves.
async fn approved(client: &KubidmClient, target: &str, member: String) -> String {
    let request = session(client, "requester")
        .await
        .approval_request_create(&ApprovalRequestCreateRequest {
            policy_name: "gate".to_string(),
            operation_type: ApprovalOperationType::GroupMembershipHighPrivilege,
            target: target.to_string(),
            operation_details: BTreeMap::from([("member".to_string(), member)]),
        })
        .await
        .expect("request")
        .to_string();
    session(client, "approver")
        .await
        .approval_request_approve(&request, None)
        .await
        .expect("approve");
    request
}

#[test]
fn test_approval_gate_after_offline() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(Box::pin(async {
            let dir = tempfile::tempdir().unwrap();
            let (a, b) = (Node::new(dir.path(), "a"), Node::new(dir.path(), "b"));
            let a_cert = a.bootstrap().await;
            let b_cert = b.bootstrap().await;
            let a_peers = json!({ b.origin(): { "type": "mutual-pull", "partner_cert": b_cert } });
            let b_peers = json!({ a.origin(): {
                "type": "mutual-pull", "partner_cert": a_cert, "automatic_refresh": true
            } });
            let mut env_a = a.start(a_peers.clone()).await;
            let mut env_b = b.start(b_peers.clone()).await;

            // idm_admin sets the scene on A.
            let admin = &env_a.rsclient;
            login_put_admin_idm_admins(admin).await;
            for who in ["requester", "approver", "mallory"] {
                admin
                    .idm_person_account_create(who, who)
                    .await
                    .expect("person");
                admin
                    .idm_person_account_primary_credential_set_password(
                        who,
                        NOT_ADMIN_TEST_PASSWORD,
                    )
                    .await
                    .expect("password");
            }
            // Not a built-in group as the target: a start of a development build can write the
            // members of those again, and the newest list of members wins.
            for group in ["team", "operators"] {
                admin
                    .idm_group_create(group, Some("requester"))
                    .await
                    .expect("group");
            }
            admin
                .idm_group_add_members("idm_people_admins", &["operators"])
                .await
                .expect("high privilege");
            admin
                .idm_group_add_members("idm_admins", &["requester"])
                .await
                .expect("admin");
            admin
                .idm_group_add_members("idm_approval_admins", &["approver"])
                .await
                .expect("approver");
            let approver = uuid(admin, "approver").await.parse().unwrap();
            let mallory = uuid(admin, "mallory").await;
            let team = admin.idm_group_get("team").await.unwrap().unwrap().attrs["uuid"][0].clone();
            admin
                .approval_policy_create(&ApprovalPolicyCreateRequest {
                    name: "gate".to_string(),
                    description: None,
                    operation_types: vec![ApprovalOperationType::GroupMembershipHighPrivilege],
                    approvers: vec![approver],
                    backup_approvers: vec![],
                    pattern: ApprovalPattern::AnyOne,
                    timeout_seconds: 3600,
                    escalation_timeout_seconds: None,
                    target_groups: vec![],
                })
                .await
                .expect("policy");
            let request = approved(admin, "operators", team).await;

            // Wait until B knows all of it: the gate is on there and the request is approved.
            let on_b = session(&env_b.rsclient, "requester").await;
            let start = Instant::now();
            while !matches!(
                on_b.approval_request_get(&request).await.map(|r| r.state),
                Ok(ApprovalRequestState::Approved)
            ) {
                assert!(start.elapsed() < LIMIT, "B never caught up");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }

            // A is down while somebody joins the group on B, and B while the group is put in
            // OPERATORS on A.
            env_a.core_handle.shutdown().await;
            on_b.idm_group_add_members("team", &["mallory"])
                .await
                .expect("add");
            assert_eq!(state(&on_b).await, (false, true, false));
            env_b.core_handle.shutdown().await;
            let mut env_a = a.start(a_peers).await;
            let on_a = session(&env_a.rsclient, "requester").await;
            on_a.approval_request_execute(&request)
                .await
                .expect("execute");
            assert_eq!(state(&on_a).await, (true, false, false));

            // They meet: the approved group stays, without the member that nobody approved.
            let mut env_b = b.start(b_peers).await;
            let on_b = session(&env_b.rsclient, "requester").await;
            for (name, client) in [("b", &on_b), ("a", &on_a)] {
                wait_for(name, client, (true, false, false)).await;
            }
            // It stays so for more than a poll in each direction.
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(35) {
                for client in [&on_a, &on_b] {
                    assert_eq!(state(client).await, (true, false, false));
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }

            // With an approval of their own they can join.
            let request = approved(&env_b.rsclient, "team", mallory).await;
            on_b.approval_request_execute(&request)
                .await
                .expect("execute");
            for (name, client) in [("b", &on_b), ("a", &on_a)] {
                wait_for(name, client, (true, true, true)).await;
            }
            env_b.core_handle.shutdown().await;
            env_a.core_handle.shutdown().await;
        }));
}
