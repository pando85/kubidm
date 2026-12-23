#![deny(warnings)]
//! The maintenance control plane end to end, on a real server driven over its admin socket.
//!
//! A test binary of its own, against the advice of `DO_NOT_ADD_MORE_TESTS_HERE`: the
//! maintenance state is process global (`kubidmd_lib::maintenance`), so draining a server in
//! the shared `integration_test` binary would refuse the writes of every test running next to
//! it. The tests here hold `SERIAL` so they never drain at the same time either.

use futures::{SinkExt, StreamExt};
use kubidm_client::{ClientError, KubidmClient, StatusCode};
use kubidm_proto::{internal::OperationError, v1::AuthMech};
use kubidmd_core::{
    admin::{
        AdminTaskRequest, AdminTaskResponse, ClientCodec, MaintenanceErrorCode,
        MaintenanceOperation, ReplicationFence, ReplicationSyncResult,
    },
    config::{Configuration, IntegrationTestConfig},
};
use kubidmd_lib::maintenance::{
    maintenance_state, set_maintenance_error, set_maintenance_state, FenceSatisfaction,
    MaintenanceState,
};
use kubidmd_testkit::{
    login_put_admin_idm_admins, setup_async_test, AsyncTestEnvironment, ADMIN_TEST_PASSWORD,
    ADMIN_TEST_USER,
};
use std::{
    future::Future,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{net::UnixStream, sync::Mutex, time::timeout};
use tokio_util::codec::Framed;
use uuid::Uuid;

/// Serialises the tests of this binary: the maintenance state they drive is process global.
static SERIAL: Mutex<()> = Mutex::const_new(());

fn run<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("Failed to build the tokio runtime")
        .block_on(Box::pin(future))
}

/// A test server with its admin socket in `dir`.
async fn start_server(dir: &Path) -> (AsyncTestEnvironment, PathBuf) {
    // A test that failed while its server was drained leaves the process global state
    // behind: every test starts from a serving process.
    set_maintenance_state(MaintenanceState::Serving, None);
    set_maintenance_error(None);
    let admin_socket = dir.join("admin.sock");
    let config = Configuration {
        adminbindpath: admin_socket
            .to_str()
            .expect("The admin socket path is not UTF-8")
            .to_string(),
        integration_test_config: Some(Box::new(IntegrationTestConfig {
            admin_socket: true,
            ..Default::default()
        })),
        ..Configuration::new_for_test()
    };
    let env = setup_async_test(config).await;
    login_put_admin_idm_admins(&env.rsclient).await;
    (env, admin_socket)
}

/// One request over the admin socket, as `kubidmd maintenance` sends it.
async fn admin(socket: &Path, request: AdminTaskRequest) -> AdminTaskResponse {
    let stream = UnixStream::connect(socket)
        .await
        .expect("Unable to connect to the admin socket");
    let mut framed = Framed::new(stream, ClientCodec);
    framed
        .send(request)
        .await
        .expect("Unable to send the admin request");
    framed
        .next()
        .await
        .expect("The admin socket closed without a response")
        .expect("Unable to decode the admin response")
}

fn describe(response: &AdminTaskResponse) -> String {
    serde_json::to_string(response).unwrap_or_else(|err| format!("<unserializable: {err}>"))
}

async fn drain(socket: &Path, operation_id: Uuid) -> ReplicationFence {
    match admin(socket, AdminTaskRequest::MaintenanceDrain { operation_id }).await {
        AdminTaskResponse::MaintenanceDrain {
            operation_id: drained,
            fence,
        } => {
            assert_eq!(drained, operation_id);
            fence
        }
        other => panic!("Unexpected drain response: {}", describe(&other)),
    }
}

async fn resume(socket: &Path, operation_id: Uuid) {
    match admin(socket, AdminTaskRequest::MaintenanceResume { operation_id }).await {
        AdminTaskResponse::MaintenanceResume {
            operation_id: resumed,
        } => assert_eq!(resumed, operation_id),
        other => panic!("Unexpected resume response: {}", describe(&other)),
    }
}

async fn get_json(rsclient: &KubidmClient, path: &str) -> (u16, serde_json::Value) {
    let res = rsclient
        .client()
        .get(rsclient.make_url(path))
        .send()
        .await
        .expect("Failed to send request");
    let status = res.status().as_u16();
    let body = res.json().await.expect("Failed to parse JSON");
    (status, body)
}

fn assert_refused_in_maintenance(result: Result<(), ClientError>) {
    match result {
        Err(ClientError::Http(
            StatusCode::SERVICE_UNAVAILABLE,
            Some(OperationError::MT0001NodeInMaintenance),
            _,
        )) => {}
        other => panic!("A drained node must refuse this: {other:?}"),
    }
}

/// A login on its own session, so that the session of `rsclient` is kept.
async fn login(rsclient: &KubidmClient) -> Result<(), ClientError> {
    rsclient
        .new_session()
        .expect("Unable to create a client")
        .auth_simple_password(ADMIN_TEST_USER, ADMIN_TEST_PASSWORD)
        .await
}

/// Drain, write refused, not ready, run verify, resume: writes work and the node is ready
/// again. Every step goes through the admin socket of a running server.
#[test]
fn test_maintenance_drain_verify_resume() {
    run(async {
        let _serial = SERIAL.lock().await;
        let dir = tempfile::tempdir().expect("Unable to create a temporary directory");
        let (mut env, socket) = start_server(dir.path()).await;
        let rsclient = &env.rsclient;

        match admin(&socket, AdminTaskRequest::MaintenanceCapabilities).await {
            AdminTaskResponse::MaintenanceCapabilities { capabilities } => {
                assert!(capabilities.drain);
                assert!(capabilities.replication_fence);
                assert!(capabilities.sync_until);
                assert!(capabilities.reindex);
                assert!(capabilities.verify);
                // Neither has an online maintenance operation (`MaintenanceOperation` only
                // has reindex and verify): vacuum and restore are offline `kubidmd database`
                // commands.
                assert!(!capabilities.vacuum);
                assert!(!capabilities.restore);
            }
            other => panic!("Unexpected capabilities response: {}", describe(&other)),
        }

        rsclient
            .idm_group_create("before_drain", None)
            .await
            .expect("A serving node must accept writes");
        let (status, body) = get_json(rsclient, "/readyz").await;
        assert_eq!(status, 200, "{body}");

        // A login that has begun, but not finished, when the node is drained.
        let begun = rsclient.new_session().expect("Unable to create a client");
        begun
            .auth_step_init(ADMIN_TEST_USER)
            .await
            .expect("Unable to start a login");
        begun
            .auth_step_begin(AuthMech::Password)
            .await
            .expect("Unable to begin a login");

        let operation_id = Uuid::new_v4();
        let fence = drain(&socket, operation_id).await;
        assert_eq!(maintenance_state(), MaintenanceState::Fenced);
        // A repeated drain of the same operation returns the same fence.
        assert_eq!(drain(&socket, operation_id).await, fence);

        // Another operation can not take over the drained node.
        match admin(
            &socket,
            AdminTaskRequest::MaintenanceResume {
                operation_id: Uuid::new_v4(),
            },
        )
        .await
        {
            AdminTaskResponse::MaintenanceError { code, .. } => {
                assert_eq!(code, MaintenanceErrorCode::OperationMismatch)
            }
            other => panic!("Unexpected resume response: {}", describe(&other)),
        }

        // Not ready, writes refused, reads still served.
        let (status, body) = get_json(rsclient, "/readyz").await;
        assert_eq!(status, 503, "{body}");
        assert_eq!(body["serving_ready"], "not_ready");
        assert_eq!(
            body["message"],
            "Node is unavailable for maintenance (state: Fenced)"
        );
        let (status, body) = get_json(rsclient, "/maintenance").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["state"], "fenced");
        assert_refused_in_maintenance(rsclient.idm_group_create("while_drained", None).await);
        // A login would start a session that this node can't record. A session that exists
        // keeps reading, and can't be given privileges again.
        assert_refused_in_maintenance(login(rsclient).await);
        assert_refused_in_maintenance(
            begun
                .auth_step_password(ADMIN_TEST_PASSWORD)
                .await
                .map(|_| ()),
        );
        assert_refused_in_maintenance(rsclient.reauth_simple_password(ADMIN_TEST_PASSWORD).await);
        // Anonymous sessions are not recorded. The Unix resolver depends on them.
        let anonymous = rsclient.new_session().expect("Unable to create a client");
        anonymous
            .auth_anonymous()
            .await
            .expect("A drained node must accept anonymous logins");
        anonymous
            .whoami()
            .await
            .expect("Unable to use the anonymous session")
            .expect("The anonymous session is not valid");
        assert!(rsclient
            .idm_group_get("before_drain")
            .await
            .expect("A drained node must serve reads")
            .is_some());

        match admin(&socket, AdminTaskRequest::MaintenanceStatus).await {
            AdminTaskResponse::MaintenanceStatus {
                status,
                fence: status_fence,
            } => {
                assert_eq!(status.state, MaintenanceState::Fenced);
                assert_eq!(status.active_operation_id, Some(operation_id));
                assert_eq!(status_fence.as_ref(), Some(&fence));
            }
            other => panic!("Unexpected status response: {}", describe(&other)),
        }

        // The fence describes the node: nothing was written since it was captured.
        match admin(&socket, AdminTaskRequest::ReplicationFence).await {
            AdminTaskResponse::ReplicationFence { fence: current } => {
                assert_eq!(fence.satisfaction(&current), FenceSatisfaction::Satisfied);
            }
            other => panic!("Unexpected fence response: {}", describe(&other)),
        }

        match admin(
            &socket,
            AdminTaskRequest::MaintenanceRun {
                operation_id,
                operation: MaintenanceOperation::Verify,
            },
        )
        .await
        {
            AdminTaskResponse::MaintenanceRun { result } => {
                assert!(result.success, "{result:?}");
                assert!(result.verification_errors.is_empty(), "{result:?}");
                assert_eq!(result.operation, MaintenanceOperation::Verify);
                assert_eq!(result.fence.as_ref(), Some(&fence));
            }
            other => panic!("Unexpected run response: {}", describe(&other)),
        }
        // Still fenced after the run: only a resume serves again.
        assert_eq!(maintenance_state(), MaintenanceState::Fenced);
        let (status, body) = get_json(rsclient, "/readyz").await;
        assert_eq!(status, 503, "{body}");
        assert_refused_in_maintenance(rsclient.idm_group_create("while_drained", None).await);

        // The local sync-until of the owner releases and re-takes its fence, and is satisfied.
        match admin(
            &socket,
            AdminTaskRequest::ReplicationSyncUntil {
                operation_id,
                fence: fence.clone(),
                timeout_seconds: Some(1),
            },
        )
        .await
        {
            AdminTaskResponse::ReplicationSyncUntil { result, .. } => {
                assert_eq!(result, ReplicationSyncResult::Satisfied)
            }
            other => panic!("Unexpected sync-until response: {}", describe(&other)),
        }
        assert_eq!(maintenance_state(), MaintenanceState::Fenced);
        assert_refused_in_maintenance(rsclient.idm_group_create("while_drained", None).await);

        resume(&socket, operation_id).await;
        // A repeated resume is an idempotent success.
        resume(&socket, operation_id).await;
        assert_eq!(maintenance_state(), MaintenanceState::Serving);

        let (status, body) = get_json(rsclient, "/readyz").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["serving_ready"], "ready");
        let (_, body) = get_json(rsclient, "/maintenance").await;
        assert_eq!(body["state"], "serving");
        login(rsclient)
            .await
            .expect("A resumed node must accept logins");
        rsclient
            .idm_group_create("after_resume", None)
            .await
            .expect("A resumed node must accept writes");
        assert!(rsclient
            .idm_group_get("while_drained")
            .await
            .expect("Unable to read the group")
            .is_none());

        match admin(&socket, AdminTaskRequest::MaintenanceStatus).await {
            AdminTaskResponse::MaintenanceStatus { status, fence } => {
                assert_eq!(status.state, MaintenanceState::Serving);
                assert_eq!(status.active_operation_id, None);
                assert_eq!(status.last_error, None);
                assert_eq!(fence, None);
            }
            other => panic!("Unexpected status response: {}", describe(&other)),
        }

        env.core_handle.shutdown().await;
    });
}

/// A writer that was already waiting for the write permit when the drain began must not
/// slip through once it gets the permit: it re-checks the maintenance state and is refused.
/// A reindex then runs on the fenced node, and resuming serves writes again.
#[test]
fn test_maintenance_drain_refuses_queued_writer() {
    run(async {
        let _serial = SERIAL.lock().await;
        let dir = tempfile::tempdir().expect("Unable to create a temporary directory");
        let (mut env, socket) = start_server(dir.path()).await;
        let qs = env.core_handle.query_server();

        // Hold the single writer permit, as a long write transaction does.
        let held_write = qs
            .write(kubidmd_lib::prelude::duration_from_epoch_now())
            .await
            .expect("Unable to begin a write transaction");

        // A writer that starts while the node serves passes the maintenance check and
        // queues for the permit.
        let mut queued_write = Box::pin(qs.write(kubidmd_lib::prelude::duration_from_epoch_now()));
        assert!(
            timeout(Duration::from_millis(100), &mut queued_write)
                .await
                .is_err(),
            "The writer must be queued behind the held write transaction"
        );

        // The drain begins and queues behind both.
        let operation_id = Uuid::new_v4();
        let drain_socket = socket.clone();
        let drain_task = tokio::spawn(async move { drain(&drain_socket, operation_id).await });
        for _ in 0..100 {
            if maintenance_state() == MaintenanceState::Draining {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(maintenance_state(), MaintenanceState::Draining);
        let (status, _) = get_json(&env.rsclient, "/readyz").await;
        assert_eq!(status, 503);
        // Let the drain reach the write permit queue.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The held transaction ends: the queued writer gets the permit first and must be
        // refused, then the drain fences the node.
        drop(held_write);
        match queued_write.await {
            Err(OperationError::MT0001NodeInMaintenance) => {}
            Err(err) => panic!("The queued writer failed for another reason: {err:?}"),
            Ok(_) => panic!("A writer queued before the drain slipped through the fence"),
        }
        let fence = drain_task.await.expect("The drain task failed");
        assert_eq!(maintenance_state(), MaintenanceState::Fenced);
        assert!(matches!(
            qs.write(kubidmd_lib::prelude::duration_from_epoch_now())
                .await,
            Err(OperationError::MT0001NodeInMaintenance)
        ));

        // A reindex unfences the node while it runs and re-fences it afterwards.
        match admin(
            &socket,
            AdminTaskRequest::MaintenanceRun {
                operation_id,
                operation: MaintenanceOperation::Reindex,
            },
        )
        .await
        {
            AdminTaskResponse::MaintenanceRun { result } => {
                assert!(result.success, "{result:?}");
                assert_eq!(result.operation, MaintenanceOperation::Reindex);
                let refence = result.fence.expect("A reindex must re-fence the node");
                assert_eq!(fence.satisfaction(&refence), FenceSatisfaction::Satisfied);
            }
            other => panic!("Unexpected run response: {}", describe(&other)),
        }
        assert_eq!(maintenance_state(), MaintenanceState::Fenced);
        assert_refused_in_maintenance(env.rsclient.idm_group_create("while_drained", None).await);

        resume(&socket, operation_id).await;
        env.rsclient
            .idm_group_create("after_resume", None)
            .await
            .expect("A resumed node must accept writes");
        let (status, body) = get_json(&env.rsclient, "/readyz").await;
        assert_eq!(status, 200, "{body}");

        env.core_handle.shutdown().await;
    });
}
