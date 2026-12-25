#![deny(warnings)]
use kanidm_hsm_crypto::{
    provider::{BoxedDynTpm, SoftTpm, Tpm},
    AuthValue,
};
use kubidm_client::{KubidmClient, KubidmClientBuilder};
use kubidm_proto::constants::ATTR_ACCOUNT_EXPIRE;
use kubidmd_core::{
    config::{Configuration, IntegrationTestConfig, ServerRole},
    create_server_core,
};
use kubidmd_testkit::allocate_port;
use sparkle_resolver_common::{
    db::{Cache, CacheWriteTxn, Db},
    idprovider::{interface::Id, kubidm::KubidmProvider, system::SystemProvider},
    resolver::Resolver,
};
use sparkle_unix_common::{
    constants::{
        DEFAULT_CACHE_TIMEOUT, DEFAULT_CACHE_TIMEOUT_JITTER_MS, DEFAULT_GID_ATTR_MAP,
        DEFAULT_HOME_ALIAS, DEFAULT_HOME_ATTR, DEFAULT_HOME_PREFIX, DEFAULT_SHELL,
        DEFAULT_UID_ATTR_MAP,
    },
    unix_config::{GroupMap, KubidmConfig},
    unix_passwd::{CryptPw, EtcGroup, EtcShadow, EtcUser},
    unix_proto::{PamAuthRequest, PamAuthResponse, PamServiceInfo},
};
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, SystemTime},
};
use time::OffsetDateTime;
use tokio::{
    io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{broadcast, mpsc, watch},
    task,
};
use tracing::debug;

const ADMIN_TEST_USER: &str = "admin";
const ADMIN_TEST_PASSWORD: &str = "integration test admin password";
const IDM_ADMIN_TEST_USER: &str = "idm_admin";
const IDM_ADMIN_TEST_PASSWORD: &str = "integration test idm_admin password";
const TESTACCOUNT1_PASSWORD_A: &str = "password a for account1 test";
const TESTACCOUNT1_PASSWORD_B: &str = "password b for account1 test";
const TESTACCOUNT1_PASSWORD_INC: &str = "never going to work";
const ACCOUNT_EXPIRE: &str = "1970-01-01T00:00:00+00:00";

type Fixture = Box<dyn FnOnce(KubidmClient) -> Pin<Box<dyn Future<Output = ()>>>>;

fn fixture<T>(f: fn(KubidmClient) -> T) -> Fixture
where
    T: Future<Output = ()> + 'static,
{
    Box::new(move |n| Box::pin(f(n)))
}

/// How the network between the resolver and the server behaves.
#[derive(Clone, Copy, Debug)]
enum Network {
    Up,
    /// Connections are closed.
    Closed,
    /// Connections stay open, but nothing answers.
    Silent,
    /// A proxy answers, and has no server.
    Unavailable,
}

/// Forward connections to the server on this port. Returns the port to use instead.
async fn start_network(server_port: u16) -> (u16, watch::Sender<Network>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (network_tx, network_rx) = watch::channel(Network::Up);

    task::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut network_rx = network_rx.clone();
            task::spawn(async move {
                let network = *network_rx.borrow_and_update();
                let connection = async {
                    match network {
                        Network::Up => {
                            let mut server = TcpStream::connect(("127.0.0.1", server_port))
                                .await
                                .unwrap();
                            let _ = copy_bidirectional(&mut stream, &mut server).await;
                        }
                        Network::Closed => {}
                        Network::Silent => std::future::pending().await,
                        Network::Unavailable => {
                            let mut request = [0; 4096];
                            let _ = stream.read(&mut request).await;
                            let _ = stream
                                .write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                                )
                                .await;
                        }
                    }
                };
                // When the network changes, the connections of before are gone.
                tokio::select! {
                    _ = connection => {}
                    Ok(()) = network_rx.changed() => {}
                }
            });
        }
    });

    (port, network_tx)
}

async fn setup_test(fix_fn: Fixture) -> (Resolver, mpsc::Receiver<Id>, KubidmClient) {
    let (cachelayer, async_refresh_rx, client, _) = setup_test_network(fix_fn).await;
    (cachelayer, async_refresh_rx, client)
}

async fn setup_test_network(
    fix_fn: Fixture,
) -> (
    Resolver,
    mpsc::Receiver<Id>,
    KubidmClient,
    watch::Sender<Network>,
) {
    sketching::test_init();

    let port = allocate_port();

    let int_config = Box::new(IntegrationTestConfig {
        admin_user: ADMIN_TEST_USER.to_string(),
        admin_password: ADMIN_TEST_PASSWORD.to_string(),
        idm_admin_user: IDM_ADMIN_TEST_USER.to_string(),
        idm_admin_password: IDM_ADMIN_TEST_PASSWORD.to_string(),
        admin_socket: false,
        replication: false,
    });

    // Setup the config ...
    let mut config = Configuration::new_for_test();
    config.address = vec![format!("127.0.0.1:{port}")];
    config.integration_test_config = Some(int_config);
    config.role = ServerRole::WriteReplicaNoUI;
    config.threads = 1;

    create_server_core(config, false)
        .await
        .expect("failed to start server core");
    // We have to yield now to guarantee that the elements are setup.
    task::yield_now().await;

    // Setup the client, and the address we selected.
    let addr = format!("http://127.0.0.1:{port}");

    // Run fixtures
    let adminclient = KubidmClientBuilder::new()
        .address(addr.clone())
        .enable_native_ca_roots(false)
        .no_proxy()
        .build()
        .expect("Failed to build sync client");

    let res = adminclient
        .auth_simple_password("admin", ADMIN_TEST_PASSWORD)
        .await;
    debug!("auth_simple_password res: {res:?}");
    assert!(res.is_ok());

    // Setup a service-account that can access the unix parts.
    adminclient
        .idm_service_account_create("unixd_service", "Unixd Service Account", "idm_admins")
        .await
        .expect("Unable to create service account");

    adminclient
        .idm_group_add_members("idm_unix_authentication_read", &["unixd_service"])
        .await
        .expect("Unable to add service account to unixd read group");

    let service_api_token = adminclient
        .idm_service_account_generate_api_token("unixd_service", "accesstoken", None, false, false)
        .await
        .expect("Unable to create service account api token");

    // Now we can disable the anonymous account.
    adminclient
        .idm_service_account_set_attr("anonymous", ATTR_ACCOUNT_EXPIRE, &[ACCOUNT_EXPIRE])
        .await
        .expect("Failed to disable the anonymous account");

    // Finally execute the test fixtures
    fix_fn(adminclient).await;

    let client = KubidmClientBuilder::new()
        .address(addr.clone())
        .enable_native_ca_roots(false)
        .no_proxy()
        .build()
        .expect("Failed to build async admin client");

    let (network_port, network_tx) = start_network(port).await;
    let rsclient = KubidmClientBuilder::new()
        .address(format!("http://127.0.0.1:{network_port}"))
        .request_timeout(1)
        .enable_native_ca_roots(false)
        .no_proxy()
        .build()
        .expect("Failed to build client");

    let db = Db::new(
        "", // The sqlite db path, this is in memory.
    )
    .expect("Failed to setup DB");

    let mut dbtxn = db.write().await;
    dbtxn.migrate().expect("Unable to migrate cache db");

    let mut hsm = BoxedDynTpm::new(SoftTpm::default());

    let auth_value = AuthValue::ephemeral().unwrap();

    let loadable_machine_key = hsm.root_storage_key_create(&auth_value).unwrap();
    let machine_key = hsm
        .root_storage_key_load(&auth_value, &loadable_machine_key)
        .unwrap();

    let system_provider = SystemProvider::new().unwrap();

    let idprovider = KubidmProvider::new(
        rsclient,
        &KubidmConfig {
            conn_timeout: 1,
            request_timeout: 1,
            pam_allowed_login_groups: vec!["allowed_group".to_string()],
            map_group: vec![GroupMap {
                local: "extensible_group".to_string(),
                with: "testgroup1".to_string(),
            }],
            service_account_token: Some(service_api_token),
        },
        SystemTime::now(),
        &mut (&mut dbtxn).into(),
        &mut hsm,
        &machine_key,
    )
    .await
    .unwrap();

    drop(machine_key);

    dbtxn.commit().expect("Unable to commit dbtxn");

    let (cachelayer, async_refresh_rx) = Resolver::new(
        db,
        Arc::new(system_provider),
        vec![Arc::new(idprovider)],
        hsm,
        DEFAULT_CACHE_TIMEOUT,
        DEFAULT_SHELL.to_string(),
        DEFAULT_HOME_PREFIX.into(),
        DEFAULT_HOME_ATTR,
        DEFAULT_HOME_ALIAS,
        DEFAULT_UID_ATTR_MAP,
        DEFAULT_GID_ATTR_MAP,
    )
    .await
    .expect("Failed to build cache layer.");

    // test_fn(cachelayer, client);
    (cachelayer, async_refresh_rx, client, network_tx)
    // We DO NOT need teardown, as sqlite is in mem
    // let the tables hit the floor
}

/// This is the test fixture. It sets up the following:
/// - creates a test account (testaccount1)
/// - extends the test account with posix attrs
/// - adds a ssh public key to the test account
/// - sets a posix password for the test account
/// - creates a test group (testgroup1) and adds the test account to the test group
/// - extends testgroup1 with posix attrs
/// - creates two more groups with unix perms (allowed_group, masked_group)
async fn test_fixture(rsclient: KubidmClient) {
    // Create a new account
    rsclient
        .idm_person_account_create("testaccount1", "Posix Demo Account")
        .await
        .unwrap();

    // Extend the account with posix attrs.
    rsclient
        .idm_person_account_unix_extend("testaccount1", Some(20000), None)
        .await
        .unwrap();
    // Assign an ssh public key.
    rsclient
        .idm_person_account_post_ssh_pubkey("testaccount1", "tk",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAeGW1P6Pc2rPq0XqbRaDKBcXZUPRklo0L1EyR30CwoP william@amethyst")
        .await
        .unwrap();
    // Set a posix password
    rsclient
        .idm_person_account_unix_cred_put("testaccount1", TESTACCOUNT1_PASSWORD_A)
        .await
        .unwrap();

    // Setup a group
    rsclient.idm_group_create("testgroup1", None).await.unwrap();
    rsclient
        .idm_group_add_members("testgroup1", &["testaccount1"])
        .await
        .unwrap();
    rsclient
        .idm_group_unix_extend("testgroup1", Some(20001))
        .await
        .unwrap();

    // Setup the allowed group
    rsclient
        .idm_group_create("allowed_group", None)
        .await
        .unwrap();
    rsclient
        .idm_group_unix_extend("allowed_group", Some(20002))
        .await
        .unwrap();

    // Setup a group that is masked by nxset, but allowed in overrides
    rsclient
        .idm_group_create("masked_group", None)
        .await
        .unwrap();
    rsclient
        .idm_group_unix_extend("masked_group", Some(20003))
        .await
        .unwrap();
}

#[tokio::test]
async fn test_cache_sshkey() {
    let (cachelayer, async_refresh_rx, _adminclient) = setup_test(fixture(test_fixture)).await;

    // Force offline. Show we have no keys.
    cachelayer.mark_offline().await;

    let sk = cachelayer
        .get_sshkeys("testaccount1")
        .await
        .expect("Failed to get from cache.");
    assert!(sk.is_empty());

    // Bring ourselves online.
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);

    let sk = cachelayer
        .get_sshkeys("testaccount1")
        .await
        .expect("Failed to get from cache.");
    assert_eq!(sk.len(), 1);

    // Go offline, and get from cache.
    cachelayer.mark_offline().await;
    let sk = cachelayer
        .get_sshkeys("testaccount1")
        .await
        .expect("Failed to get from cache.");
    assert_eq!(sk.len(), 1);
    assert!(async_refresh_rx.is_empty());

    // -- Now assert a local account prevents ssh keys working

    // Important! This is what sets up that testaccount1 now can't resolve
    // as they are a local account.
    cachelayer
        .reload_system_identities(
            vec![EtcUser {
                name: "testaccount1".to_string(),
                uid: 30000,
                gid: 30000,
                password: Default::default(),
                gecos: Default::default(),
                homedir: Default::default(),
                shell: Default::default(),
            }],
            vec![],
            vec![],
        )
        .await;

    let sk = cachelayer
        .get_sshkeys("testaccount1")
        .await
        .expect("Failed to get from cache.");
    assert_eq!(sk.len(), 0);
}

#[tokio::test]
async fn test_cache_account() {
    let (cachelayer, async_refresh_rx, _adminclient) = setup_test(fixture(test_fixture)).await;

    let current_time = SystemTime::now();
    // We know that async refreshes occur in the last 1/3rd of the entries
    // expiry. However we have to account for jitter. This means we need the expiry minus jitter
    // and a bit
    let refresh_time = SystemTime::now()
        + (Duration::from_secs(DEFAULT_CACHE_TIMEOUT)
            - (Duration::from_millis(DEFAULT_CACHE_TIMEOUT_JITTER_MS) + Duration::from_secs(1)));

    // Force offline. Show we have no account
    cachelayer.mark_offline().await;

    let ut = cachelayer
        .get_nssaccount_name_time("testaccount1", current_time)
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_none());

    // go online
    cachelayer.mark_next_check_now(current_time).await;
    assert!(cachelayer.test_connection().await);

    // get the account
    let ut = cachelayer
        .get_nssaccount_name_time("testaccount1", current_time)
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_some());

    // #392: Check that a `shell=None` is set to `default_shell`.
    assert_eq!(ut.unwrap().shell, *DEFAULT_SHELL);

    // go offline
    cachelayer.mark_offline().await;

    // can still get account
    let ut = cachelayer
        .get_nssaccount_name_time("testaccount1", current_time)
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_some());

    // Finally, check we have "all accounts" in the list.
    let us = cachelayer
        .get_nssaccounts()
        .await
        .expect("failed to list all accounts");
    assert_eq!(us.len(), 1);

    // Set the time to when an async refresh should occur
    let ut = cachelayer
        .get_nssaccount_name_time("testaccount1", refresh_time)
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_some());
    // Check that it's now in the queue to refresh.
    assert_eq!(async_refresh_rx.len(), 1);
}

#[tokio::test]
async fn test_cache_group() {
    let (cachelayer, async_refresh_rx, _adminclient) = setup_test(fixture(test_fixture)).await;
    // Force offline. Show we have no groups.
    cachelayer.mark_offline().await;
    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");
    assert!(gt.is_none());

    // go online. Get the group
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);
    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");
    assert!(gt.is_some());

    // go offline. still works
    cachelayer.mark_offline().await;
    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");
    assert!(gt.is_some());
    // And check we have no members in the group. Members are an artifact of
    // user lookups!
    assert!(gt.unwrap().members.is_empty());

    // clear cache, go online
    assert!(cachelayer.invalidate().await.is_ok());
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);

    // get an account with the group
    // DO NOT get the group yet.
    let ut = cachelayer
        .get_nssaccount_name("testaccount1")
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_some());

    // go offline.
    cachelayer.mark_offline().await;

    // show we have the group despite no direct calls
    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");
    assert!(gt.is_some());
    // And check we have members in the group, since we came from a userlook up
    assert_eq!(gt.unwrap().members.len(), 1);

    // Finally, check we have "all groups" in the list.
    let gs = cachelayer
        .get_nssgroups()
        .await
        .expect("failed to list all groups");
    assert_eq!(gs.len(), 2);
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

#[tokio::test]
async fn test_cache_group_delete() {
    let (cachelayer, async_refresh_rx, adminclient) = setup_test(fixture(test_fixture)).await;
    // get the group
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);
    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");
    assert!(gt.is_some());

    // delete it.
    adminclient
        .auth_simple_password("admin", ADMIN_TEST_PASSWORD)
        .await
        .expect("failed to auth as admin");
    adminclient
        .idm_group_delete("testgroup1")
        .await
        .expect("failed to delete");

    // invalidate cache
    assert!(cachelayer.invalidate().await.is_ok());

    // "get it"
    // should be empty.
    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");
    assert!(gt.is_none());
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

#[tokio::test]
async fn test_cache_account_delete() {
    let (cachelayer, async_refresh_rx, adminclient) = setup_test(fixture(test_fixture)).await;
    // get the account
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);
    let ut = cachelayer
        .get_nssaccount_name("testaccount1")
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_some());

    // delete it.
    adminclient
        .auth_simple_password("admin", ADMIN_TEST_PASSWORD)
        .await
        .expect("failed to auth as admin");
    adminclient
        .idm_person_account_delete("testaccount1")
        .await
        .expect("failed to delete");

    // invalidate cache
    assert!(cachelayer.invalidate().await.is_ok());

    // "get it"
    let ut = cachelayer
        .get_nssaccount_name("testaccount1")
        .await
        .expect("Failed to get from cache");
    // should be empty.
    assert!(ut.is_none());

    // The group should be removed too.
    let gt = cachelayer
        .get_nssgroup_name("testaccount1")
        .await
        .expect("Failed to get from cache");
    assert!(gt.is_none());
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

#[tokio::test]
async fn test_cache_account_password() {
    #[allow(clippy::disallowed_methods)]
    let current_time = OffsetDateTime::now_utc();

    let current_time_st = SystemTime::now();

    let (cachelayer, async_refresh_rx, adminclient) = setup_test(fixture(test_fixture)).await;
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    // Test authentication failure.
    let a1 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_INC)
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, Some(false));

    // We have to wait due to softlocking.
    tokio::time::sleep(Duration::from_secs(1)).await;

    // Test authentication success.
    let a2 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_A)
        .await
        .expect("failed to authenticate");
    assert_eq!(a2, Some(true));

    // change pw
    adminclient
        .auth_simple_password("admin", ADMIN_TEST_PASSWORD)
        .await
        .expect("failed to auth as admin");
    adminclient
        .idm_person_account_unix_cred_put("testaccount1", TESTACCOUNT1_PASSWORD_B)
        .await
        .expect("Failed to change password");

    // test auth (old pw) fail
    let a3 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_A)
        .await
        .expect("failed to authenticate");
    assert_eq!(a3, Some(false));

    // We have to wait due to softlocking.
    tokio::time::sleep(Duration::from_secs(1)).await;

    // test auth (new pw) success
    let a4 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_B)
        .await
        .expect("failed to authenticate");
    assert_eq!(a4, Some(true));

    // Has to be online

    assert!(cachelayer.invalidate().await.is_ok());

    let ut = cachelayer
        .get_nssaccount_name_time("testaccount1", current_time_st + Duration::from_secs(3600))
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_some());

    // Because this is a "number" inside of the name field, this can trip up the cache
    // as it thinks that this is the *name* of the account, not it's Gid.
    let ut = cachelayer
        .get_nssaccount_name_time("20000", current_time_st + Duration::from_secs(3600))
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_some());

    // Go offline.
    cachelayer.mark_offline().await;

    // Test auth success
    let a5 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_B)
        .await
        .expect("failed to authenticate");
    assert_eq!(a5, Some(true));

    // No softlock during offline.

    // Test auth failure.
    let a6 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_INC)
        .await
        .expect("failed to authenticate");
    assert_eq!(a6, Some(false));

    // clear cache
    cachelayer
        .clear_cache()
        .await
        .expect("failed to clear cache");

    // test auth good (fail)
    let a7 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_B)
        .await
        .expect("failed to authenticate");
    assert!(a7.is_none());

    // go online
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);

    // test auth success
    let a8 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_B)
        .await
        .expect("failed to authenticate");
    assert_eq!(a8, Some(true));
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

#[tokio::test]
async fn test_cache_account_pam_allowed() {
    let (cachelayer, async_refresh_rx, adminclient) = setup_test(fixture(test_fixture)).await;
    cachelayer.mark_next_check_now(SystemTime::now()).await;

    let pam_info = PamServiceInfo::default();

    // Should fail
    let a1 = cachelayer
        .pam_account_allowed("testaccount1", &pam_info)
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, Some(false));

    adminclient
        .auth_simple_password("admin", ADMIN_TEST_PASSWORD)
        .await
        .expect("failed to auth as admin");
    adminclient
        .idm_group_add_members("allowed_group", &["testaccount1"])
        .await
        .unwrap();

    // Invalidate cache to force a refresh
    assert!(cachelayer.invalidate().await.is_ok());

    // Should pass
    let a2 = cachelayer
        .pam_account_allowed("testaccount1", &pam_info)
        .await
        .expect("failed to authenticate");
    assert_eq!(a2, Some(true));
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

#[tokio::test]
async fn test_cache_account_pam_nonexist() {
    #[allow(clippy::disallowed_methods)]
    let current_time = OffsetDateTime::now_utc();
    let (cachelayer, async_refresh_rx, _adminclient) = setup_test(fixture(test_fixture)).await;
    cachelayer.mark_next_check_now(SystemTime::now()).await;

    let pam_info = PamServiceInfo::default();

    let a1 = cachelayer
        .pam_account_allowed("NO_SUCH_ACCOUNT", &pam_info)
        .await
        .expect("failed to authenticate");
    assert!(a1.is_none());

    let a2 = cachelayer
        .pam_account_authenticate("NO_SUCH_ACCOUNT", current_time, TESTACCOUNT1_PASSWORD_B)
        .await
        .expect("failed to authenticate");
    assert!(a2.is_none());

    cachelayer.mark_offline().await;

    let a1 = cachelayer
        .pam_account_allowed("NO_SUCH_ACCOUNT", &pam_info)
        .await
        .expect("failed to authenticate");
    assert!(a1.is_none());

    let a2 = cachelayer
        .pam_account_authenticate("NO_SUCH_ACCOUNT", current_time, TESTACCOUNT1_PASSWORD_B)
        .await
        .expect("failed to authenticate");
    assert!(a2.is_none());
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

#[tokio::test]
async fn test_cache_account_expiry() {
    #[allow(clippy::disallowed_methods)]
    let current_time = OffsetDateTime::now_utc();
    let (cachelayer, async_refresh_rx, adminclient) = setup_test(fixture(test_fixture)).await;
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);

    let pam_info = PamServiceInfo::default();

    // We need one good auth first to prime the cache with a hash.
    let a1 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_A)
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, Some(true));
    // Invalidate to make sure we go online next checks.
    assert!(cachelayer.invalidate().await.is_ok());

    // expire the account
    adminclient
        .auth_simple_password("admin", ADMIN_TEST_PASSWORD)
        .await
        .expect("failed to auth as admin");
    adminclient
        .idm_person_account_set_attr("testaccount1", ATTR_ACCOUNT_EXPIRE, &[ACCOUNT_EXPIRE])
        .await
        .unwrap();
    // auth will fail
    let a2 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_A)
        .await
        .expect("failed to authenticate");
    assert_eq!(a2, Some(false));

    // ssh keys should be empty
    let sk = cachelayer
        .get_sshkeys("testaccount1")
        .await
        .expect("Failed to get from cache.");
    assert!(sk.is_empty());

    // Pam account allowed should be denied.
    let a3 = cachelayer
        .pam_account_allowed("testaccount1", &pam_info)
        .await
        .expect("failed to authenticate");
    assert_eq!(a3, Some(false));

    // go offline
    cachelayer.mark_offline().await;

    // Now, check again. The server has refused the cached pw, so this is no longer possible.
    let a4 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_A)
        .await;
    assert!(!matches!(a4, Ok(Some(true))));

    // ssh keys should be empty
    let sk = cachelayer
        .get_sshkeys("testaccount1")
        .await
        .expect("Failed to get from cache.");
    assert!(sk.is_empty());

    // Pam account allowed should be denied.
    let a5 = cachelayer
        .pam_account_allowed("testaccount1", &pam_info)
        .await
        .expect("failed to authenticate");
    assert_eq!(a5, Some(false));
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

#[tokio::test]
async fn test_cache_nxcache() {
    let (cachelayer, async_refresh_rx, _adminclient) = setup_test(fixture(test_fixture)).await;
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);
    // Is it in the nxcache?

    assert!(cachelayer
        .check_nxcache(&Id::Name("oracle".to_string()))
        .await
        .is_none());
    assert!(cachelayer.check_nxcache(&Id::Gid(2000)).await.is_none());
    assert!(cachelayer
        .check_nxcache(&Id::Name("oracle_group".to_string()))
        .await
        .is_none());
    assert!(cachelayer.check_nxcache(&Id::Gid(3000)).await.is_none());

    // Look for the acc id + nss id
    let ut = cachelayer
        .get_nssaccount_name("oracle")
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_none());
    let ut = cachelayer
        .get_nssaccount_gid(2000)
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_none());

    let gt = cachelayer
        .get_nssgroup_name("oracle_group")
        .await
        .expect("Failed to get from cache");
    assert!(gt.is_none());
    let gt = cachelayer
        .get_nssgroup_gid(3000)
        .await
        .expect("Failed to get from cache");
    assert!(gt.is_none());

    // Should all now be nxed
    assert!(
        cachelayer
            .check_nxcache(&Id::Name("oracle".to_string()))
            .await
            .is_some(),
        "'oracle' Wasn't in the nxcache!"
    );
    assert!(cachelayer.check_nxcache(&Id::Gid(2000)).await.is_some());
    assert!(cachelayer
        .check_nxcache(&Id::Name("oracle_group".to_string()))
        .await
        .is_some());
    assert!(cachelayer.check_nxcache(&Id::Gid(3000)).await.is_some());

    // invalidate cache
    assert!(cachelayer.invalidate().await.is_ok());

    // Both should NOT be in nxcache now.
    assert!(cachelayer
        .check_nxcache(&Id::Name("oracle".to_string()))
        .await
        .is_none());
    assert!(cachelayer.check_nxcache(&Id::Gid(2000)).await.is_none());
    assert!(cachelayer
        .check_nxcache(&Id::Name("oracle_group".to_string()))
        .await
        .is_none());
    assert!(cachelayer.check_nxcache(&Id::Gid(3000)).await.is_none());
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

#[tokio::test]
async fn test_cache_nxset_account() {
    let (cachelayer, async_refresh_rx, _adminclient) = setup_test(fixture(test_fixture)).await;

    // Important! This is what sets up that testaccount1 won't be resolved
    // because it's in the "local" user set.
    cachelayer
        .reload_system_identities(
            vec![EtcUser {
                name: "testaccount1".to_string(),
                uid: 30000,
                gid: 30000,
                password: Default::default(),
                gecos: Default::default(),
                homedir: Default::default(),
                shell: Default::default(),
            }],
            vec![],
            vec![],
        )
        .await;

    // go online
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);

    // get the account
    let ut = cachelayer
        .get_nssaccount_name("testaccount1")
        .await
        .expect("Failed to get from cache");

    let ut = ut.unwrap();
    // Assert the user is the system version.
    assert_eq!(ut.uid, 30000);

    // go offline
    cachelayer.mark_offline().await;

    // still not present, was not cached.
    let ut = cachelayer
        .get_nssaccount_name("testaccount1")
        .await
        .expect("Failed to get from cache");

    let ut = ut.unwrap();
    // Assert the user is the system version.
    assert_eq!(ut.uid, 30000);

    // Finally, check it's the system version in all accounts.
    let us = cachelayer
        .get_nssaccounts()
        .await
        .expect("failed to list all accounts");

    let us: Vec<_> = us
        .into_iter()
        .filter(|nss_user| nss_user.name == "testaccount1")
        .collect();

    assert_eq!(us.len(), 1);
    assert_eq!(us[0].gid, 30000);
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

#[tokio::test]
async fn test_cache_nxset_group() {
    let (cachelayer, async_refresh_rx, _adminclient) = setup_test(fixture(test_fixture)).await;

    // Important! This is what sets up that testgroup1 won't be resolved
    // because it's in the "local" group set.
    cachelayer
        .reload_system_identities(
            vec![],
            vec![],
            vec![EtcGroup {
                name: "testgroup1".to_string(),
                // Important! We set the GID to differ from what kubidm stores so we can
                // tell we got the system version.
                gid: 30001,
                password: Default::default(),
                members: Default::default(),
            }],
        )
        .await;

    // go online. Get the group
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);
    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");

    // We get the group, it's the system version. Check the gid.
    let gt = gt.unwrap();
    assert_eq!(gt.gid, 30001);

    // go offline. still works
    cachelayer.mark_offline().await;
    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");

    let gt = gt.unwrap();
    assert_eq!(gt.gid, 30001);

    // clear cache, go online
    assert!(cachelayer.invalidate().await.is_ok());
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);

    // get a kubidm account with the kubidm equivalent group
    let ut = cachelayer
        .get_nssaccount_name("testaccount1")
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_some());

    // go offline.
    cachelayer.mark_offline().await;

    // show that the group we have is still the system version, and lacks our
    // member.
    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");

    let gt = gt.unwrap();
    assert_eq!(gt.gid, 30001);
    assert!(gt.members.is_empty());

    // Finally, check we only have the system group version in the list.
    let gs = cachelayer
        .get_nssgroups()
        .await
        .expect("failed to list all groups");

    let gs: Vec<_> = gs
        .into_iter()
        .filter(|nss_group| nss_group.name == "testgroup1")
        .collect();

    debug!("{gs:?}");
    assert_eq!(gs.len(), 1);
    assert_eq!(gs[0].gid, 30001);
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

#[tokio::test]
async fn test_cache_authenticate_system_account() {
    const SECURE_PASSWORD: &str = "a";

    let current_time = OffsetDateTime::UNIX_EPOCH + time::Duration::days(365);
    let expire_time = OffsetDateTime::UNIX_EPOCH + time::Duration::days(380);
    let (cachelayer, async_refresh_rx, _adminclient) = setup_test(fixture(test_fixture)).await;

    let yescrypted_username = "yescrypted_account".to_string();

    let pam_info = PamServiceInfo::default();

    // Important! This is what sets up that testaccount1 won't be resolved
    // because it's in the "local" user set.
    cachelayer
        .reload_system_identities(
            vec![
            EtcUser {
                name: "testaccount1".to_string(),
                uid: 30000,
                gid: 30000,
                password: Default::default(),
                gecos: Default::default(),
                homedir: Default::default(),
                shell: Default::default(),
            },
            EtcUser {
                name: "testaccount2".to_string(),
                uid: 30001,
                gid: 30001,
                password: Default::default(),
                gecos: Default::default(),
                homedir: Default::default(),
                shell: Default::default(),
            },
            EtcUser {
                name: yescrypted_username.clone(),
                uid: 30002,
                gid: 30002,
                password: Default::default(),
                gecos: Default::default(),
                homedir: Default::default(),
                shell: Default::default(),
            }
            ],
            vec![
                EtcShadow {
                    name: "testaccount1".to_string(),
                    // The very secure password, "a".
                    password: CryptPw::Sha512("$6$5.bXZTIXuVv.xI3.$sAubscCJPwnBWwaLt2JR33lo539UyiDku.aH5WVSX0Tct9nGL2ePMEmrqT3POEdBlgNQ12HJBwskewGu2dpF//".to_string()),
                    epoch_change_seconds: None,
                    days_min_password_age: 0,
                    days_max_password_age: Some(1),
                    days_warning_period: 1,
                    days_inactivity_period: None,
                    epoch_expire_seconds: Some(time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(380)),
                    flag_reserved: None
                },
                EtcShadow {
                    name: "testaccount2".to_string(),
                    // The very secure password, "a".
                    password: CryptPw::Sha512("$6$5.bXZTIXuVv.xI3.$sAubscCJPwnBWwaLt2JR33lo539UyiDku.aH5WVSX0Tct9nGL2ePMEmrqT3POEdBlgNQ12HJBwskewGu2dpF//".to_string()),
                    epoch_change_seconds: Some(time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(364)),
                    days_min_password_age: 0,
                    days_max_password_age: Some(2),
                    days_warning_period: 1,
                    days_inactivity_period: None,
                    epoch_expire_seconds: Some(time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(380)),
                    flag_reserved: None
                },
                EtcShadow {
                    name: yescrypted_username.clone(),
                    // The very secure password, "a".
                    password: CryptPw::YesCrypt("$y$j9T$LdJMENpBABJJ3hIHjB1Bi.$GFxnbKnR8WaEdBMGMctf6JGMs56hU5dYcy6UrKGWr62".to_string()),
                    epoch_change_seconds: Some(time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(364)),
                    days_min_password_age: 0,
                    days_max_password_age: Some(2),
                    days_warning_period: 1,
                    days_inactivity_period: None,
                    epoch_expire_seconds: Some(time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(380)),
                    flag_reserved: None
                },
            ],
            vec![],
        )
        .await;

    // get the accounts to assert they exist,
    let _ = cachelayer
        .get_nssaccount_name("testaccount1")
        .await
        .expect("Failed to get from cache");
    let _ = cachelayer
        .get_nssaccount_name("testaccount2")
        .await
        .expect("Failed to get from cache");
    let _ = cachelayer
        .get_nssaccount_name(&yescrypted_username)
        .await
        .expect("Failed to get from cache");

    // Non exist name
    let a1 = cachelayer
        .pam_account_authenticate("testaccount69", current_time, SECURE_PASSWORD)
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, None);

    // Check wrong pw.
    let a1 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, "wrong password")
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, Some(false));

    let a1 = cachelayer
        .pam_account_authenticate("testaccount2", current_time, "wrong password")
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, Some(false));

    let a1 = cachelayer
        .pam_account_authenticate(&yescrypted_username, current_time, "wrong password")
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, Some(false));

    // Check correct pw (both accounts)
    let a1 = cachelayer
        .pam_account_authenticate("testaccount1", current_time, SECURE_PASSWORD)
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, Some(true));

    let a1 = cachelayer
        .pam_account_authenticate("testaccount2", current_time, SECURE_PASSWORD)
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, Some(true));

    let a1 = cachelayer
        .pam_account_authenticate(&yescrypted_username, current_time, SECURE_PASSWORD)
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, Some(true), "yescrypted password failed to authenticate");

    // Check expired time (both accounts)
    let a1 = cachelayer
        .pam_account_authenticate("testaccount1", expire_time, SECURE_PASSWORD)
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, Some(false));

    let a1 = cachelayer
        .pam_account_authenticate("testaccount2", expire_time, SECURE_PASSWORD)
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, Some(false));

    let a1 = cachelayer
        .pam_account_authenticate(&yescrypted_username, expire_time, SECURE_PASSWORD)
        .await
        .expect("failed to authenticate");
    assert_eq!(a1, Some(false));

    // due to how posix auth works, session and authorisation are simpler, and should
    // always just return "true".
    let a1 = cachelayer
        .pam_account_allowed("testaccount1", &pam_info)
        .await
        .expect("failed to authorise");
    assert_eq!(a1, Some(true));

    let a1 = cachelayer
        .pam_account_allowed("testaccount2", &pam_info)
        .await
        .expect("failed to authorise");
    assert_eq!(a1, Some(true));

    let a1 = cachelayer
        .pam_account_allowed(&yescrypted_username, &pam_info)
        .await
        .expect("failed to authorise");
    assert_eq!(a1, Some(true));

    // Should we make home dirs?
    let a1 = cachelayer
        .pam_account_beginsession("testaccount1", &pam_info)
        .await
        .expect("failed to begin session");
    assert_eq!(a1, None);

    let a1 = cachelayer
        .pam_account_beginsession("testaccount2", &pam_info)
        .await
        .expect("failed to begin session");
    assert_eq!(a1, None);
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

/// Issue 1830. If cache items expire where we have an account and a group, and we
/// refresh the group *first*, the group appears to drop it's members. This is because
/// sqlite "INSERT OR REPLACE INTO" triggers a delete cascade of the foreign key elements
/// which then makes the group appear empty.
///
/// We can reproduce this by retrieving an account + group, wait for expiry, then retrieve
/// only the group.
#[tokio::test]
async fn test_cache_group_fk_deferred() {
    let (cachelayer, async_refresh_rx, _adminclient) = setup_test(fixture(test_fixture)).await;

    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);

    // Get the account then the group.
    let ut = cachelayer
        .get_nssaccount_name("testaccount1")
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_some());

    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");
    assert!(gt.is_some());
    assert_eq!(gt.unwrap().members.len(), 1);

    // Invalidate all items.
    cachelayer.mark_offline().await;
    assert!(cachelayer.invalidate().await.is_ok());
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);

    // Get the *group*. It *should* still have it's members.
    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");
    assert!(gt.is_some());
    // And check we have members in the group, since we came from a userlook up
    assert_eq!(gt.unwrap().members.len(), 1);
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

#[tokio::test]
/// Test group extension. Groups extension is not the same as "overriding". Extension
/// only allows the *members* of a remote group to supplement the members of the local
/// group. This prevents a remote group changing the gidnumber of the local group and
/// causing breakages.
async fn test_cache_extend_group_members() {
    let (cachelayer, async_refresh_rx, _adminclient) = setup_test(fixture(test_fixture)).await;

    cachelayer
        .reload_system_identities(
            vec![EtcUser {
                name: "local_account".to_string(),
                uid: 30000,
                gid: 30000,
                password: Default::default(),
                gecos: Default::default(),
                homedir: Default::default(),
                shell: Default::default(),
            }],
            vec![],
            vec![EtcGroup {
                // This group is configured to allow extension from
                // the group "testgroup1"
                name: "extensible_group".to_string(),
                gid: 30001,
                password: Default::default(),
                // We have the local account as a member, it should NOT be stomped.
                members: vec!["local_account".to_string()],
            }],
        )
        .await;

    // Force offline. Show we have no groups.
    cachelayer.mark_offline().await;
    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");
    assert!(gt.is_none());

    // While offline, extensible_group has only local_account as a member.
    let gt = cachelayer
        .get_nssgroup_name("extensible_group")
        .await
        .expect("Failed to get from cache");

    let gt = gt.unwrap();
    assert_eq!(gt.gid, 30001);
    assert_eq!(gt.members.as_slice(), &["local_account".to_string()]);

    // Go online. Group now exists, extensible_group has group members.
    // Need to resolve test-account first so that the membership is linked.
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);

    let ut = cachelayer
        .get_nssaccount_name("testaccount1")
        .await
        .expect("Failed to get from cache");
    assert!(ut.is_some());

    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");

    let gt = gt.unwrap();
    assert_eq!(gt.gid, 20001);
    assert_eq!(
        gt.members.as_slice(),
        &["testaccount1@idm.example.com".to_string()]
    );

    let gt = cachelayer
        .get_nssgroup_name("extensible_group")
        .await
        .expect("Failed to get from cache");

    let gt = gt.unwrap();
    // Even though it's extended, still needs to be the local uid/gid
    assert_eq!(gt.gid, 30001);
    assert_eq!(
        gt.members.as_slice(),
        &[
            "local_account".to_string(),
            "testaccount1@idm.example.com".to_string()
        ]
    );

    let groups = cachelayer
        .get_nssgroups()
        .await
        .expect("Failed to get from cache");

    assert!(groups.iter().any(|group| {
        group.name == "extensible_group"
            && group.members.as_slice()
                == [
                    "local_account".to_string(),
                    "testaccount1@idm.example.com".to_string(),
                ]
    }));

    // Go offline. Group cached, extensible_group has members.
    cachelayer.mark_offline().await;

    let gt = cachelayer
        .get_nssgroup_name("testgroup1")
        .await
        .expect("Failed to get from cache");

    let gt = gt.unwrap();
    assert_eq!(gt.gid, 20001);
    assert_eq!(
        gt.members.as_slice(),
        &["testaccount1@idm.example.com".to_string()]
    );

    let gt = cachelayer
        .get_nssgroup_name("extensible_group")
        .await
        .expect("Failed to get from cache");

    let gt = gt.unwrap();
    // Even though it's extended, still needs to be the local uid/gid
    assert_eq!(gt.gid, 30001);
    assert_eq!(
        gt.members.as_slice(),
        &[
            "local_account".to_string(),
            "testaccount1@idm.example.com".to_string()
        ]
    );

    // clear cache
    cachelayer
        .clear_cache()
        .await
        .expect("failed to clear cache");

    // No longer has testaccount.
    let gt = cachelayer
        .get_nssgroup_name("extensible_group")
        .await
        .expect("Failed to get from cache");

    let gt = gt.unwrap();
    assert_eq!(gt.gid, 30001);
    assert_eq!(gt.members.as_slice(), &["local_account".to_string()]);
    // Assert no outstanding async requests
    assert!(async_refresh_rx.is_empty());
}

async fn set_network(network_tx: &watch::Sender<Network>, network: Network) {
    network_tx.send_replace(network);
    // Until both sides have seen that the old connections are gone.
    tokio::time::sleep(Duration::from_millis(100)).await;
}

async fn sign_in_with(cachelayer: &Resolver, password: &str) -> Option<bool> {
    #[allow(clippy::disallowed_methods)]
    let current_time = OffsetDateTime::now_utc();
    cachelayer
        .pam_account_authenticate("testaccount1", current_time, password)
        .await
        .expect("failed to authenticate")
}

async fn is_online(cachelayer: &Resolver) {
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);
}

/// The resolver still thinks that it is online when the person enters the password.
#[tokio::test]
async fn test_server_lost_during_authentication() {
    let (cachelayer, _async_refresh_rx, _adminclient, network) =
        setup_test_network(fixture(test_fixture)).await;

    for lost in [Network::Closed, Network::Silent] {
        // Nothing is cached yet, so only the server could check the password.
        cachelayer.clear_cache().await.unwrap();
        set_network(&network, Network::Up).await;
        is_online(&cachelayer).await;
        assert!(cachelayer
            .get_nssaccount_name("testaccount1")
            .await
            .unwrap()
            .is_some());
        set_network(&network, lost).await;
        assert_eq!(
            sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
            Some(false),
            "{lost:?}"
        );

        // This caches the password.
        set_network(&network, Network::Up).await;
        is_online(&cachelayer).await;
        assert_eq!(
            sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
            Some(true)
        );

        for (password, expected) in [
            (TESTACCOUNT1_PASSWORD_A, true),
            (TESTACCOUNT1_PASSWORD_INC, false),
        ] {
            set_network(&network, Network::Up).await;
            is_online(&cachelayer).await;
            set_network(&network, lost).await;
            // The first time the server is lost during the authentication, the second time the
            // resolver knows that it is offline.
            for attempt in 1..=2 {
                assert_eq!(
                    sign_in_with(&cachelayer, password).await,
                    Some(expected),
                    "{lost:?} {password} {attempt}"
                );
            }
        }
    }
}

/// An answer of the server is final, also when the cached credentials say something else.
#[tokio::test]
async fn test_server_answer_beats_cached_credentials() {
    let (cachelayer, _async_refresh_rx, adminclient, network) =
        setup_test_network(fixture(test_fixture)).await;
    is_online(&cachelayer).await;
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(true)
    );

    // Something answers, but it can't check the password.
    set_network(&network, Network::Unavailable).await;
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(false)
    );
    set_network(&network, Network::Up).await;

    // The server has a new password, the cache has the old one.
    adminclient
        .auth_simple_password("admin", ADMIN_TEST_PASSWORD)
        .await
        .expect("failed to auth as admin");
    adminclient
        .idm_person_account_unix_cred_put("testaccount1", TESTACCOUNT1_PASSWORD_B)
        .await
        .unwrap();
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(false)
    );

    // The account has expired on the server, the cache still has it as valid.
    adminclient
        .idm_person_account_unix_cred_put("testaccount1", TESTACCOUNT1_PASSWORD_A)
        .await
        .unwrap();
    adminclient
        .idm_person_account_set_attr("testaccount1", ATTR_ACCOUNT_EXPIRE, &[ACCOUNT_EXPIRE])
        .await
        .unwrap();
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(false)
    );
}

/// Sign in with password A once, so that it is cached.
async fn setup_cached_password() -> (Resolver, KubidmClient, watch::Sender<Network>) {
    let (cachelayer, _async_refresh_rx, adminclient, network) =
        setup_test_network(fixture(test_fixture)).await;
    adminclient
        .auth_simple_password("admin", ADMIN_TEST_PASSWORD)
        .await
        .expect("failed to auth as admin");
    adminclient
        .idm_group_add_members("allowed_group", &["testaccount1"])
        .await
        .unwrap();
    is_online(&cachelayer).await;
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(true)
    );
    (cachelayer, adminclient, network)
}

async fn is_allowed(cachelayer: &Resolver) -> Option<bool> {
    cachelayer
        .pam_account_allowed("testaccount1", &PamServiceInfo::default())
        .await
        .unwrap()
}

/// What the server has refused is not accepted offline later.
#[tokio::test]
async fn test_refused_password_is_forgotten() {
    for case in ["new password", "no password", "expired", "deleted"] {
        let (cachelayer, adminclient, network) = setup_cached_password().await;
        match case {
            "new password" => {
                adminclient
                    .idm_person_account_unix_cred_put("testaccount1", TESTACCOUNT1_PASSWORD_B)
                    .await
            }
            "no password" => {
                adminclient
                    .idm_person_account_unix_cred_delete("testaccount1")
                    .await
            }
            "expired" => {
                adminclient
                    .idm_person_account_set_attr(
                        "testaccount1",
                        ATTR_ACCOUNT_EXPIRE,
                        &[ACCOUNT_EXPIRE],
                    )
                    .await
            }
            _ => adminclient.idm_person_account_delete("testaccount1").await,
        }
        .unwrap();

        assert_eq!(
            sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
            Some(false),
            "{case}"
        );

        // First the server is lost during the sign-in, then the resolver knows it.
        set_network(&network, Network::Closed).await;
        for _ in 0..2 {
            #[allow(clippy::disallowed_methods)]
            let current_time = OffsetDateTime::now_utc();
            let result = cachelayer
                .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_A)
                .await;
            // It is an error if there is no cached password at all.
            assert!(!matches!(result, Ok(Some(true))), "{case}");
        }

        if case == "new password" {
            // The new one works offline once the server has accepted it.
            // After a wrong password, the server accepts none for a second.
            tokio::time::sleep(Duration::from_millis(1100)).await;
            set_network(&network, Network::Up).await;
            is_online(&cachelayer).await;
            assert_eq!(
                sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_B).await,
                Some(true)
            );
            set_network(&network, Network::Closed).await;
            assert_eq!(
                sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_B).await,
                Some(true)
            );
        }
    }
}

/// A wrong password only says something about the person who has typed it.
#[tokio::test]
async fn test_wrong_password_keeps_the_cached_one() {
    let (cachelayer, adminclient, network) = setup_cached_password().await;

    for _ in 0..4 {
        assert_eq!(
            sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_INC).await,
            Some(false)
        );
    }
    set_network(&network, Network::Closed).await;
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(true)
    );
    assert_eq!(is_allowed(&cachelayer).await, Some(true));

    // The server also says that the account has expired when the password is wrong. That is enough
    // to refuse the account, with a password or with an SSH key.
    set_network(&network, Network::Up).await;
    is_online(&cachelayer).await;
    adminclient
        .idm_person_account_set_attr("testaccount1", ATTR_ACCOUNT_EXPIRE, &[ACCOUNT_EXPIRE])
        .await
        .unwrap();
    assert_eq!(is_allowed(&cachelayer).await, Some(true));
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_INC).await,
        Some(false)
    );
    set_network(&network, Network::Closed).await;
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(false)
    );
    assert_eq!(is_allowed(&cachelayer).await, Some(false));
    assert!(cachelayer
        .get_sshkeys("testaccount1")
        .await
        .unwrap()
        .is_empty());

    // It is not forgotten, so it works again after the server has said that the account is valid.
    set_network(&network, Network::Up).await;
    is_online(&cachelayer).await;
    adminclient
        .idm_person_account_purge_attr("testaccount1", ATTR_ACCOUNT_EXPIRE)
        .await
        .unwrap();
    cachelayer.invalidate().await.unwrap();
    assert_eq!(is_allowed(&cachelayer).await, Some(true));
    set_network(&network, Network::Closed).await;
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(true)
    );
}

/// While offline, wrong passwords slow down the source that they come from, and nobody else.
#[tokio::test]
async fn test_offline_guesses_are_limited() {
    let (cachelayer, _adminclient, network) = setup_cached_password().await;
    set_network(&network, Network::Closed).await;

    let try_from = async |rhost: &str, password: &str| {
        #[allow(clippy::disallowed_methods)]
        let current_time = OffsetDateTime::now_utc();
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let pam_info = PamServiceInfo {
            service: "sshd".to_string(),
            tty: None,
            rhost: Some(rhost.to_string()),
        };
        let (mut session, _) = cachelayer
            .pam_account_authenticate_init("testaccount1", &pam_info, current_time, shutdown_rx)
            .await
            .unwrap();
        let cred = password.to_string();
        let response = cachelayer
            .pam_account_authenticate_step(&mut session, PamAuthRequest::Password { cred })
            .await
            .unwrap();
        matches!(response, PamAuthResponse::Success)
    };

    for _ in 0..3 {
        assert!(!try_from("192.0.2.1", TESTACCOUNT1_PASSWORD_INC).await);
    }
    // Too soon, even with the right password. Nobody else has to wait.
    assert!(!try_from("192.0.2.1", TESTACCOUNT1_PASSWORD_A).await);
    assert!(try_from("192.0.2.2", TESTACCOUNT1_PASSWORD_A).await);

    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert!(try_from("192.0.2.1", TESTACCOUNT1_PASSWORD_A).await);
}
