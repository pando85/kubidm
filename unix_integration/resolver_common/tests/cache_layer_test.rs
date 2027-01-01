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
    resolver::{AuthSession, Resolver},
};
use sparkle_unix_common::{
    constants::{
        DEFAULT_CACHE_TIMEOUT, DEFAULT_CACHE_TIMEOUT_JITTER_MS, DEFAULT_GID_ATTR_MAP,
        DEFAULT_HOME_ALIAS, DEFAULT_HOME_ATTR, DEFAULT_HOME_PREFIX, DEFAULT_SHELL,
        DEFAULT_UID_ATTR_MAP,
    },
    unix_config::{GroupMap, KubidmConfig, SharedUid, UidAttr},
    unix_passwd::{CryptPw, EtcGroup, EtcShadow, EtcUser},
    unix_proto::{PamAuthRequest, PamAuthResponse, PamServiceInfo, ProviderStatus},
};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime},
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

/// How long the resolver waits for an answer. This is the default. If it is shorter, the server can be
/// too slow for it on a busy machine.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(4);

/// How long after the server was lost a sign-in may ask it again, soon after the start.
const CHECK_INTERVAL: Duration = Duration::from_secs(5);

struct NetworkControl {
    network_tx: watch::Sender<Network>,
    /// Connections since the last change of the network, while it is not up.
    lost_connections: Arc<AtomicUsize>,
}

impl NetworkControl {
    /// The resolver has asked the lost server since `begin`, but not more often than it may. This
    /// counts the connections, because a time limit would depend on the speed of the machine.
    fn assert_asked_when_due(&self, begin: Instant) {
        let checks = self.lost_connections.load(Ordering::Relaxed);
        // The interval begins when the resolver has given up.
        let waited = match *self.network_tx.borrow() {
            Network::Silent => REQUEST_TIMEOUT * checks as u32,
            _ => Duration::ZERO,
        };
        let elapsed = begin.elapsed();
        let due = 1 + elapsed.saturating_sub(waited).as_secs() / CHECK_INTERVAL.as_secs();
        assert!(
            checks >= 1 && checks as u64 <= due,
            "asked {checks} times in {elapsed:?}"
        );
    }
}

/// Forward connections to the server on this port. Returns the port to use instead.
async fn start_network(server_port: u16) -> (u16, NetworkControl) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (network_tx, network_rx) = watch::channel(Network::Up);
    let lost_connections = Arc::new(AtomicUsize::new(0));
    let control = NetworkControl {
        network_tx,
        lost_connections: lost_connections.clone(),
    };

    task::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut network_rx = network_rx.clone();
            let network = *network_rx.borrow_and_update();
            if !matches!(network, Network::Up) {
                lost_connections.fetch_add(1, Ordering::Relaxed);
            }
            task::spawn(async move {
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

    (port, control)
}

fn local_user(name: &str, uid: u32) -> EtcUser {
    EtcUser {
        name: name.to_string(),
        uid,
        gid: uid,
        password: Default::default(),
        gecos: Default::default(),
        homedir: Default::default(),
        shell: Default::default(),
    }
}

fn local_group(name: &str, gid: u32) -> EtcGroup {
    EtcGroup {
        name: name.to_string(),
        gid,
        password: Default::default(),
        members: Default::default(),
    }
}

async fn setup_test(fix_fn: Fixture) -> (Resolver, mpsc::Receiver<Id>, KubidmClient) {
    let (cachelayer, async_refresh_rx, client) =
        setup_test_without_local_accounts(fix_fn, Vec::new()).await;

    cachelayer
        .reload_system_identities(
            vec![local_user("root", 0)],
            vec![],
            vec![local_group("root", 0)],
        )
        .await;

    (cachelayer, async_refresh_rx, client)
}

/// The resolver as it is before it has read the local accounts.
async fn setup_test_without_local_accounts(
    fix_fn: Fixture,
    allow_shared_uid: Vec<SharedUid>,
) -> (Resolver, mpsc::Receiver<Id>, KubidmClient) {
    setup_test_with_attr_map(
        fix_fn,
        allow_shared_uid,
        DEFAULT_UID_ATTR_MAP,
        DEFAULT_GID_ATTR_MAP,
    )
    .await
}

async fn setup_test_with_attr_map(
    fix_fn: Fixture,
    allow_shared_uid: Vec<SharedUid>,
    uid_attr_map: UidAttr,
    gid_attr_map: UidAttr,
) -> (Resolver, mpsc::Receiver<Id>, KubidmClient) {
    let (cachelayer, async_refresh_rx, client, _) =
        setup_test_full(fix_fn, allow_shared_uid, uid_attr_map, gid_attr_map).await;
    (cachelayer, async_refresh_rx, client)
}

async fn setup_test_network(
    fix_fn: Fixture,
) -> (Resolver, mpsc::Receiver<Id>, KubidmClient, NetworkControl) {
    let (cachelayer, async_refresh_rx, client, network) = setup_test_full(
        fix_fn,
        Vec::new(),
        DEFAULT_UID_ATTR_MAP,
        DEFAULT_GID_ATTR_MAP,
    )
    .await;

    cachelayer
        .reload_system_identities(
            vec![local_user("root", 0)],
            vec![],
            vec![local_group("root", 0)],
        )
        .await;

    (cachelayer, async_refresh_rx, client, network)
}

async fn setup_test_full(
    fix_fn: Fixture,
    allow_shared_uid: Vec<SharedUid>,
    uid_attr_map: UidAttr,
    gid_attr_map: UidAttr,
) -> (Resolver, mpsc::Receiver<Id>, KubidmClient, NetworkControl) {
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

    let (network_port, network) = start_network(port).await;
    let rsclient = KubidmClientBuilder::new()
        .address(format!("http://127.0.0.1:{network_port}"))
        .request_timeout(REQUEST_TIMEOUT.as_secs())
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
            request_timeout: REQUEST_TIMEOUT.as_secs(),
            pam_allowed_login_groups: vec!["allowed_group".to_string()],
            map_group: vec![
                GroupMap {
                    local: "extensible_group".to_string(),
                    with: "testgroup1".to_string(),
                },
                GroupMap {
                    local: "masked_group".to_string(),
                    with: "masked_group".to_string(),
                },
            ],
            allow_shared_uid,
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
        uid_attr_map,
        gid_attr_map,
    )
    .await
    .expect("Failed to build cache layer.");

    // test_fn(cachelayer, client);
    (cachelayer, async_refresh_rx, client, network)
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
async fn test_cache_sshkey_by_uid() {
    let (cachelayer, _async_refresh_rx, _adminclient) = setup_test(fixture(test_fixture)).await;

    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);

    // sshd sends the uid when AuthorizedKeysCommand has %U.
    let sk = cachelayer
        .get_sshkeys("20000")
        .await
        .expect("Failed to get from cache.");
    assert_eq!(sk.len(), 1);

    // A local account with the same uid must not get the keys, whatever its name is.
    cachelayer
        .reload_system_identities(
            vec![local_user("localaccount", 20000)],
            vec![],
            vec![local_group("root", 0)],
        )
        .await;

    let sk = cachelayer
        .get_sshkeys("20000")
        .await
        .expect("Failed to get from cache.");
    assert!(sk.is_empty());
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
    // This is testaccount1 and the local root.
    assert_eq!(us.len(), 2);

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
    // With the local root.
    assert_eq!(gs.len(), 3);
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
    #[allow(clippy::disallowed_methods)]
    let current_time = OffsetDateTime::now_utc();
    let (cachelayer, async_refresh_rx, adminclient) = setup_test(fixture(test_fixture)).await;
    cachelayer.mark_next_check_now(SystemTime::now()).await;

    let pam_info = PamServiceInfo::default();

    // Should fail
    let a1 = cachelayer
        .pam_account_allowed("testaccount1", &pam_info, current_time)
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
        .pam_account_allowed("testaccount1", &pam_info, current_time)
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
        .pam_account_allowed("NO_SUCH_ACCOUNT", &pam_info, current_time)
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
        .pam_account_allowed("NO_SUCH_ACCOUNT", &pam_info, current_time)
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
        .pam_account_allowed("testaccount1", &pam_info, current_time)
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
        .pam_account_allowed("testaccount1", &pam_info, current_time)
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
            vec![local_user("root", 0)],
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

    // The password plays no part in the authorisation.
    let a1 = cachelayer
        .pam_account_allowed("testaccount1", &pam_info, current_time)
        .await
        .expect("failed to authorise");
    assert_eq!(a1, Some(true));

    let a1 = cachelayer
        .pam_account_allowed("testaccount2", &pam_info, current_time)
        .await
        .expect("failed to authorise");
    assert_eq!(a1, Some(true));

    let a1 = cachelayer
        .pam_account_allowed(&yescrypted_username, &pam_info, current_time)
        .await
        .expect("failed to authorise");
    assert_eq!(a1, Some(true));

    // An account that has expired is refused here too: a sign-in with an SSH key only comes here.
    for account_id in ["testaccount1", "testaccount2", yescrypted_username.as_str()] {
        let a1 = cachelayer
            .pam_account_allowed(account_id, &pam_info, expire_time)
            .await
            .expect("failed to authorise");
        assert_eq!(a1, Some(false), "{account_id}");
    }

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

const TESTACCOUNT1_SPN: &str = "testaccount1@idm.example.com";

/// Bring the resolver online and allow testaccount1 to sign in.
async fn setup_sign_in(cachelayer: &Resolver, adminclient: &KubidmClient) {
    adminclient
        .auth_simple_password("admin", ADMIN_TEST_PASSWORD)
        .await
        .expect("failed to auth as admin");
    adminclient
        .idm_group_add_members("allowed_group", &["testaccount1"])
        .await
        .unwrap();

    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(cachelayer.test_connection().await);
}

/// Everything that testaccount1 needs for a session on this host, by the name that is used to sign
/// in, and what sshd asks for with `%U`.
#[derive(Debug, PartialEq)]
struct SignIn {
    resolves: bool,
    listed: bool,
    password: Option<bool>,
    allowed: Option<bool>,
    home: bool,
    keys: bool,
    keys_by_uid: bool,
}

const SIGN_IN_WORKS: SignIn = SignIn {
    resolves: true,
    listed: true,
    password: Some(true),
    allowed: Some(true),
    home: true,
    keys: true,
    keys_by_uid: true,
};

const SIGN_IN_REFUSED: SignIn = SignIn {
    resolves: false,
    listed: false,
    password: Some(false),
    allowed: Some(false),
    home: false,
    keys: false,
    keys_by_uid: false,
};

async fn sign_in(cachelayer: &Resolver, account_id: &str) -> SignIn {
    #[allow(clippy::disallowed_methods)]
    let current_time = OffsetDateTime::now_utc();
    let pam_info = PamServiceInfo::default();

    // The password first, this also caches it for later.
    let password = cachelayer
        .pam_account_authenticate(account_id, current_time, TESTACCOUNT1_PASSWORD_A)
        .await
        .unwrap();

    SignIn {
        password,
        resolves: cachelayer
            .get_nssaccount_name(account_id)
            .await
            .unwrap()
            .is_some(),
        listed: cachelayer
            .get_nssaccounts()
            .await
            .unwrap()
            .iter()
            .any(|user| user.gecos == "Posix Demo Account"),
        allowed: cachelayer
            .pam_account_allowed(account_id, &pam_info, current_time)
            .await
            .unwrap(),
        home: cachelayer
            .pam_account_beginsession(account_id, &pam_info)
            .await
            .unwrap()
            .is_some(),
        keys: !cachelayer.get_sshkeys(account_id).await.unwrap().is_empty(),
        keys_by_uid: !cachelayer.get_sshkeys("20000").await.unwrap().is_empty(),
    }
}

#[tokio::test]
async fn test_local_uid_refused() {
    #[allow(clippy::disallowed_methods)]
    let current_time = OffsetDateTime::now_utc();
    let (cachelayer, _async_refresh_rx, adminclient) = setup_test(fixture(test_fixture)).await;
    setup_sign_in(&cachelayer, &adminclient).await;

    assert_eq!(sign_in(&cachelayer, TESTACCOUNT1_SPN).await, SIGN_IN_WORKS);

    let local = vec![local_user("root", 0), local_user("localaccount", 20000)];
    cachelayer
        .reload_system_identities(local.clone(), vec![], vec![local_group("root", 0)])
        .await;

    // Whatever name is used, the session would have the uid of the local account.
    for account_id in ["testaccount1", TESTACCOUNT1_SPN, "20000"] {
        assert_eq!(
            sign_in(&cachelayer, account_id).await,
            SIGN_IN_REFUSED,
            "{account_id}"
        );
    }

    // The local account itself is not affected, and is found by its uid.
    let user = cachelayer.get_nssaccount_gid(20000).await.unwrap().unwrap();
    assert_eq!(user.name, "localaccount");
    assert_eq!(
        cachelayer
            .pam_account_allowed("localaccount", &PamServiceInfo::default(), current_time)
            .await
            .unwrap(),
        Some(true)
    );

    // An empty list is a failure to read it. It must not open the account again.
    cachelayer
        .reload_system_identities(vec![], vec![], vec![])
        .await;
    assert_eq!(
        sign_in(&cachelayer, TESTACCOUNT1_SPN).await,
        SIGN_IN_REFUSED
    );

    // Offline, with a password that is cached, and with an expired cache.
    cachelayer.mark_offline().await;
    assert_eq!(
        sign_in(&cachelayer, TESTACCOUNT1_SPN).await,
        SIGN_IN_REFUSED
    );
    cachelayer.invalidate().await.unwrap();
    assert_eq!(
        sign_in(&cachelayer, TESTACCOUNT1_SPN).await,
        SIGN_IN_REFUSED
    );

    // Without the local account the person can sign in again, also offline.
    cachelayer
        .reload_system_identities(
            vec![local_user("root", 0)],
            vec![],
            vec![local_group("root", 0)],
        )
        .await;
    assert_eq!(sign_in(&cachelayer, TESTACCOUNT1_SPN).await, SIGN_IN_WORKS);
}

/// The uid is checked again at the end of the authentication.
#[tokio::test]
async fn test_local_uid_changed_while_authenticating() {
    let (cachelayer, _async_refresh_rx, adminclient) = setup_test(fixture(test_fixture)).await;
    setup_sign_in(&cachelayer, &adminclient).await;

    #[allow(clippy::disallowed_methods)]
    let current_time = OffsetDateTime::now_utc();
    let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let (mut auth_session, response) = cachelayer
        .pam_account_authenticate_init(
            TESTACCOUNT1_SPN,
            &PamServiceInfo::default(),
            current_time,
            shutdown_rx,
        )
        .await
        .unwrap();
    assert!(matches!(response, PamAuthResponse::Password));

    cachelayer
        .reload_system_identities(
            vec![local_user("localaccount", 20000)],
            vec![],
            vec![local_group("root", 0)],
        )
        .await;

    let response = cachelayer
        .pam_account_authenticate_step(
            &mut auth_session,
            PamAuthRequest::Password {
                cred: TESTACCOUNT1_PASSWORD_A.to_string(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(response, PamAuthResponse::Denied));
    assert!(auth_session.is_complete());
}

#[tokio::test]
async fn test_local_uid_shared_on_purpose() {
    let (cachelayer, _async_refresh_rx, adminclient) = setup_test_without_local_accounts(
        fixture(test_fixture),
        vec![SharedUid {
            local: "localaccount".to_string(),
            with: TESTACCOUNT1_SPN.to_string(),
        }],
    )
    .await;
    setup_sign_in(&cachelayer, &adminclient).await;

    cachelayer
        .reload_system_identities(
            vec![local_user("localaccount", 20000)],
            vec![],
            vec![local_group("root", 0)],
        )
        .await;
    assert_eq!(sign_in(&cachelayer, TESTACCOUNT1_SPN).await, SIGN_IN_WORKS);

    // The local account still only has its own password.
    assert!(cachelayer
        .get_sshkeys("localaccount")
        .await
        .unwrap()
        .is_empty());
    #[allow(clippy::disallowed_methods)]
    let current_time = OffsetDateTime::now_utc();
    assert_ne!(
        cachelayer
            .pam_account_authenticate("localaccount", current_time, TESTACCOUNT1_PASSWORD_A)
            .await
            .unwrap(),
        Some(true)
    );

    // It is only for this pair: every local account with the uid must be listed.
    for local in [
        vec![local_user("other", 20000)],
        vec![
            local_user("localaccount", 20000),
            local_user("other", 20000),
        ],
        vec![
            local_user("other", 20000),
            local_user("localaccount", 20000),
        ],
    ] {
        cachelayer
            .reload_system_identities(local, vec![], vec![local_group("root", 0)])
            .await;
        assert_eq!(
            sign_in(&cachelayer, TESTACCOUNT1_SPN).await,
            SIGN_IN_REFUSED
        );
    }

    // With `%U` the keys open the local account, where PAM does not check the allowed groups.
    cachelayer
        .reload_system_identities(
            vec![local_user("localaccount", 20000)],
            vec![],
            vec![local_group("root", 0)],
        )
        .await;
    adminclient
        .idm_group_remove_members("allowed_group", &["testaccount1"])
        .await
        .unwrap();
    cachelayer.invalidate().await.unwrap();
    assert!(cachelayer.get_sshkeys("20000").await.unwrap().is_empty());
}

/// When the local accounts can't be read, nobody who may have the uid of one can sign in.
#[tokio::test]
async fn test_local_accounts_not_known() {
    let (cachelayer, _async_refresh_rx, adminclient) =
        setup_test_without_local_accounts(fixture(test_fixture), Vec::new()).await;
    setup_sign_in(&cachelayer, &adminclient).await;

    assert_eq!(
        sign_in(&cachelayer, TESTACCOUNT1_SPN).await,
        SIGN_IN_REFUSED
    );

    // Most accounts have an automatic uid, which is never the uid of a local account.
    adminclient
        .idm_person_account_unix_extend("testaccount1", Some(0x7000_0000), None)
        .await
        .unwrap();
    cachelayer.invalidate().await.unwrap();
    assert_eq!(
        sign_in(&cachelayer, TESTACCOUNT1_SPN).await,
        SignIn {
            keys_by_uid: false,
            ..SIGN_IN_WORKS
        }
    );
    assert_eq!(cachelayer.get_sshkeys("1879048192").await.unwrap().len(), 1);
}

/// Whether testgroup1, with the gid 20001, is a group on this host: by name, by gid and in the list.
async fn has_testgroup1(cachelayer: &Resolver) -> [bool; 3] {
    let is_it = |name: &str| name == "testgroup1@idm.example.com";
    [
        cachelayer
            .get_nssgroup_name("testgroup1")
            .await
            .unwrap()
            .is_some_and(|group| is_it(&group.name)),
        cachelayer
            .get_nssgroup_gid(20001)
            .await
            .unwrap()
            .is_some_and(|group| is_it(&group.name)),
        // This is where the groups of a new session come from.
        cachelayer
            .get_nssgroups()
            .await
            .unwrap()
            .iter()
            .any(|group| is_it(&group.name)),
    ]
}

#[tokio::test]
async fn test_local_gid_refused() {
    let (cachelayer, _async_refresh_rx, adminclient) = setup_test(fixture(test_fixture)).await;
    setup_sign_in(&cachelayer, &adminclient).await;

    assert_eq!(sign_in(&cachelayer, TESTACCOUNT1_SPN).await, SIGN_IN_WORKS);
    assert_eq!(has_testgroup1(&cachelayer).await, [true; 3]);

    // The group has the gid of a local one. Its members can still sign in.
    let root = local_user("root", 0);
    cachelayer
        .reload_system_identities(
            vec![root.clone()],
            vec![],
            vec![local_group("localgroup", 20001)],
        )
        .await;
    assert_eq!(has_testgroup1(&cachelayer).await, [false; 3]);
    assert_eq!(sign_in(&cachelayer, TESTACCOUNT1_SPN).await, SIGN_IN_WORKS);

    // An empty list is a failure to read it.
    cachelayer
        .reload_system_identities(vec![root.clone()], vec![], vec![])
        .await;
    assert_eq!(has_testgroup1(&cachelayer).await, [false; 3]);

    // A gid that only /etc/passwd has.
    let mut other = local_user("other", 30000);
    other.gid = 20001;
    cachelayer
        .reload_system_identities(vec![other], vec![], vec![local_group("root", 0)])
        .await;
    assert_eq!(has_testgroup1(&cachelayer).await, [false; 3]);

    // The own group of the account has the gid of a local one, online and offline.
    cachelayer
        .reload_system_identities(
            vec![root.clone()],
            vec![],
            vec![local_group("localgroup", 20000)],
        )
        .await;
    assert_eq!(has_testgroup1(&cachelayer).await, [true; 3]);
    assert_eq!(
        sign_in(&cachelayer, TESTACCOUNT1_SPN).await,
        SIGN_IN_REFUSED
    );
    cachelayer.mark_offline().await;
    assert_eq!(
        sign_in(&cachelayer, TESTACCOUNT1_SPN).await,
        SIGN_IN_REFUSED
    );

    cachelayer
        .reload_system_identities(vec![root], vec![], vec![local_group("root", 0)])
        .await;
    assert_eq!(sign_in(&cachelayer, TESTACCOUNT1_SPN).await, SIGN_IN_WORKS);
}

/// With `map_group` the members of the group are members of the local one on purpose.
#[tokio::test]
async fn test_local_gid_mapped() {
    let (cachelayer, _async_refresh_rx, adminclient) = setup_test(fixture(test_fixture)).await;
    setup_sign_in(&cachelayer, &adminclient).await;
    assert_eq!(sign_in(&cachelayer, TESTACCOUNT1_SPN).await, SIGN_IN_WORKS);

    let root = local_user("root", 0);
    let mapped = local_group("extensible_group", 20001);
    cachelayer
        .reload_system_identities(vec![root.clone()], vec![], vec![mapped.clone()])
        .await;

    // The gid itself stays with the local group, which has the members of both.
    assert_eq!(has_testgroup1(&cachelayer).await, [true, false, true]);
    let group = cachelayer.get_nssgroup_gid(20001).await.unwrap().unwrap();
    assert_eq!(group.name, "extensible_group");
    assert_eq!(group.members, [TESTACCOUNT1_SPN]);

    // Every local group with the gid must be mapped.
    cachelayer
        .reload_system_identities(
            vec![root],
            vec![],
            vec![mapped, local_group("other", 20001)],
        )
        .await;
    assert_eq!(has_testgroup1(&cachelayer).await, [false; 3]);
}

/// When the local groups can't be read, a gid that may belong to one is refused.
#[tokio::test]
async fn test_local_groups_not_known() {
    let (cachelayer, _async_refresh_rx, adminclient) =
        setup_test_without_local_accounts(fixture(test_fixture), Vec::new()).await;
    setup_sign_in(&cachelayer, &adminclient).await;

    cachelayer
        .reload_system_identities(vec![local_user("root", 0)], vec![], vec![])
        .await;
    assert_eq!(
        sign_in(&cachelayer, TESTACCOUNT1_SPN).await,
        SIGN_IN_REFUSED
    );
    assert_eq!(has_testgroup1(&cachelayer).await, [false; 3]);
}

async fn rename(cachelayer: &Resolver, adminclient: &KubidmClient, from: &str, to: &str) -> String {
    adminclient
        .idm_person_account_update(from, Some(to), None, None, None)
        .await
        .unwrap();
    cachelayer.invalidate().await.unwrap();
    format!("{to}@idm.example.com")
}

async fn group_members(cachelayer: &Resolver, group: &str) -> Vec<String> {
    let group = cachelayer.get_nssgroup_name(group).await.unwrap().unwrap();
    // The list is another way to the same answer.
    let listed = cachelayer.get_nssgroups().await.unwrap();
    let listed = listed.iter().find(|nss| nss.name == group.name).unwrap();
    assert_eq!(listed.members, group.members);
    group.members
}

/// The names that this host shows are compared too.
#[tokio::test]
async fn test_local_names_compared() {
    let (cachelayer, _async_refresh_rx, adminclient) = setup_test_with_attr_map(
        fixture(test_fixture),
        Vec::new(),
        UidAttr::Name,
        UidAttr::Name,
    )
    .await;
    setup_sign_in(&cachelayer, &adminclient).await;

    let users = vec![local_user("root", 0), local_user("localaccount", 30000)];
    let groups = vec![
        local_group("root", 0),
        // Sudo ignores the case.
        local_group("LocalGroup", 30001),
        local_group("extensible_group", 30002),
    ];
    cachelayer
        .reload_system_identities(users.clone(), vec![], groups.clone())
        .await;

    assert_eq!(sign_in(&cachelayer, TESTACCOUNT1_SPN).await, SIGN_IN_WORKS);
    for group in ["testgroup1", "extensible_group"] {
        assert_eq!(group_members(&cachelayer, group).await, ["testaccount1"]);
    }

    let mut current = "testaccount1";
    for taken in ["localaccount", "localgroup"] {
        let spn = rename(&cachelayer, &adminclient, current, taken).await;
        current = taken;
        assert_eq!(sign_in(&cachelayer, &spn).await, SIGN_IN_REFUSED);
        // Otherwise the local account would be a member.
        for group in ["testgroup1", "extensible_group"] {
            assert!(group_members(&cachelayer, group).await.is_empty());
        }
        // The own group of the account.
        assert!(cachelayer.get_nssgroup_gid(20000).await.unwrap().is_none());

        cachelayer.mark_offline().await;
        assert_eq!(sign_in(&cachelayer, &spn).await, SIGN_IN_REFUSED);
        cachelayer.mark_next_check_now(SystemTime::now()).await;
        assert!(cachelayer.test_connection().await);
    }

    let spn = rename(&cachelayer, &adminclient, current, "renamed").await;
    assert_eq!(sign_in(&cachelayer, &spn).await, SIGN_IN_WORKS);
    assert_eq!(group_members(&cachelayer, "testgroup1").await, ["renamed"]);

    // The local one can also be the newer one, and the account comes from the cache.
    cachelayer.mark_offline().await;
    let mut more_users = users.clone();
    more_users.push(local_user("renamed", 30003));
    let mut more_groups = groups.clone();
    more_groups.push(local_group("testgroup1", 30004));
    cachelayer
        .reload_system_identities(more_users, vec![], more_groups)
        .await;
    assert_eq!(sign_in(&cachelayer, &spn).await, SIGN_IN_REFUSED);
    assert!(cachelayer.get_nssgroup_gid(20001).await.unwrap().is_none());

    cachelayer
        .reload_system_identities(users, vec![], groups)
        .await;
    assert_eq!(sign_in(&cachelayer, &spn).await, SIGN_IN_WORKS);
    assert!(cachelayer.get_nssgroup_gid(20001).await.unwrap().is_some());
}

/// Each option only changes the names that it is for.
#[tokio::test]
async fn test_local_names_shown() {
    for (uid_attr_map, gid_attr_map, works) in [
        (UidAttr::Spn, UidAttr::Spn, true),
        (UidAttr::Name, UidAttr::Spn, false),
        (UidAttr::Spn, UidAttr::Name, false),
    ] {
        let (cachelayer, _async_refresh_rx, adminclient) = setup_test_with_attr_map(
            fixture(test_fixture),
            Vec::new(),
            uid_attr_map,
            gid_attr_map,
        )
        .await;
        setup_sign_in(&cachelayer, &adminclient).await;
        cachelayer
            .reload_system_identities(
                vec![local_user("root", 0)],
                vec![],
                vec![local_group("testaccount1", 30000)],
            )
            .await;
        assert_eq!(
            sign_in(&cachelayer, TESTACCOUNT1_SPN).await,
            if works {
                SIGN_IN_WORKS
            } else {
                SIGN_IN_REFUSED
            },
            "{uid_attr_map} {gid_attr_map}"
        );
    }
}

/// The same configuration as for the numbers allows it for a pair.
#[tokio::test]
async fn test_local_names_shared_on_purpose() {
    let (cachelayer, _async_refresh_rx, adminclient) = setup_test_with_attr_map(
        fixture(test_fixture),
        vec![SharedUid {
            local: "testaccount1".to_string(),
            with: TESTACCOUNT1_SPN.to_string(),
        }],
        UidAttr::Name,
        UidAttr::Name,
    )
    .await;
    setup_sign_in(&cachelayer, &adminclient).await;
    // The account and its group exist on both sides, with other numbers.
    cachelayer
        .reload_system_identities(
            vec![local_user("root", 0), local_user("testaccount1", 30000)],
            vec![],
            vec![
                local_group("root", 0),
                local_group("testaccount1", 30000),
                local_group("masked_group", 30003),
            ],
        )
        .await;
    assert_eq!(sign_in(&cachelayer, TESTACCOUNT1_SPN).await, SIGN_IN_WORKS);
    assert_eq!(
        group_members(&cachelayer, "testgroup1").await,
        ["testaccount1"]
    );

    // A mapped group.
    let group = cachelayer.get_nssgroup_gid(20003).await.unwrap().unwrap();
    assert_eq!(group.name, "masked_group");

    // It is only for this pair.
    cachelayer
        .reload_system_identities(
            vec![local_user("root", 0), local_user("Testaccount1", 30000)],
            vec![],
            vec![local_group("root", 0)],
        )
        .await;
    assert_eq!(
        sign_in(&cachelayer, TESTACCOUNT1_SPN).await,
        SIGN_IN_REFUSED
    );
}

/// Without the local accounts, a plain name may be the name of one.
#[tokio::test]
async fn test_local_names_not_known() {
    for (attr_map, spn_works) in [(UidAttr::Spn, true), (UidAttr::Name, false)] {
        let (cachelayer, _async_refresh_rx, adminclient) =
            setup_test_with_attr_map(fixture(test_fixture), Vec::new(), attr_map, attr_map).await;
        setup_sign_in(&cachelayer, &adminclient).await;
        adminclient
            .idm_person_account_unix_extend("testaccount1", Some(0x7000_0000), None)
            .await
            .unwrap();

        let by_spn = sign_in(&cachelayer, TESTACCOUNT1_SPN).await;
        assert_eq!(by_spn.password, Some(spn_works));
        assert_eq!(by_spn.resolves, spn_works);

        let by_name = sign_in(&cachelayer, "testaccount1").await;
        assert_eq!(by_name.password, Some(false));
        assert_eq!(by_name.allowed, Some(false));
        assert!(!by_name.keys);

        cachelayer
            .reload_system_identities(
                vec![local_user("root", 0)],
                vec![],
                vec![local_group("root", 0)],
            )
            .await;
        let by_name = sign_in(&cachelayer, "testaccount1").await;
        assert_eq!(by_name.password, Some(true));
        assert!(by_name.keys);
    }
}

async fn set_network(control: &NetworkControl, network: Network) {
    control.network_tx.send_replace(network);
    // Until both sides have seen that the old connections are gone.
    tokio::time::sleep(Duration::from_millis(100)).await;
    control.lost_connections.store(0, Ordering::Relaxed);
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
async fn setup_cached_password() -> (Resolver, KubidmClient, NetworkControl) {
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
    #[allow(clippy::disallowed_methods)]
    let current_time = OffsetDateTime::now_utc();
    cachelayer
        .pam_account_allowed("testaccount1", &PamServiceInfo::default(), current_time)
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

    for _ in 0..2 {
        assert!(!try_from("192.0.2.1", TESTACCOUNT1_PASSWORD_INC).await);
    }
    let begin = Instant::now();
    assert!(!try_from("192.0.2.1", TESTACCOUNT1_PASSWORD_INC).await);
    // Too soon, even with the right password, unless this machine is very slow. Nobody else has to
    // wait.
    let signed_in = try_from("192.0.2.1", TESTACCOUNT1_PASSWORD_A).await;
    assert!(!signed_in || begin.elapsed() >= Duration::from_secs(3));
    assert!(try_from("192.0.2.2", TESTACCOUNT1_PASSWORD_A).await);

    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert!(try_from("192.0.2.1", TESTACCOUNT1_PASSWORD_A).await);
}

/// Wrong passwords of somebody else lock the account on the server for a while. That says nothing
/// about the password of the owner.
#[tokio::test]
async fn test_locked_account_keeps_the_cached_password() {
    let (cachelayer, adminclient, network) = setup_cached_password().await;

    // Somebody else locks the account with a wrong password. The server does not check any password
    // then, and its answer is final. The lock is short, so a slow machine can need another try.
    let mut locked = false;
    for _ in 0..8 {
        assert!(adminclient
            .idm_account_unix_cred_verify("testaccount1", TESTACCOUNT1_PASSWORD_INC)
            .await
            .unwrap()
            .is_none());
        if sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await == Some(false) {
            locked = true;
            break;
        }
    }
    assert!(locked);

    set_network(&network, Network::Closed).await;
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(true)
    );

    // A password that the server has checked and refused is still forgotten.
    // After less than 9 wrong passwords, the lock lasts 3 seconds at most.
    tokio::time::sleep(Duration::from_millis(3100)).await;
    set_network(&network, Network::Up).await;
    is_online(&cachelayer).await;
    adminclient
        .idm_person_account_unix_cred_put("testaccount1", TESTACCOUNT1_PASSWORD_B)
        .await
        .unwrap();
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(false)
    );
    set_network(&network, Network::Closed).await;
    #[allow(clippy::disallowed_methods)]
    let current_time = OffsetDateTime::now_utc();
    let result = cachelayer
        .pam_account_authenticate("testaccount1", current_time, TESTACCOUNT1_PASSWORD_A)
        .await;
    assert!(!matches!(result, Ok(Some(true))));
}

/// The account is still valid in the cache, but nobody has asked the server since the start.
#[tokio::test]
async fn test_first_sign_in_after_the_start_asks_the_server() {
    let (cachelayer, adminclient, network) = setup_cached_password().await;
    let start = || cachelayer.mark_next_check_now(SystemTime::now());

    // Without a server the cache is used, and only the first sign-in waits for the server.
    for lost in [Network::Closed, Network::Silent] {
        set_network(&network, lost).await;
        start().await;
        let begin = Instant::now();
        for attempt in 1..=3 {
            assert_eq!(
                sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
                Some(true),
                "{lost:?} {attempt}"
            );
        }
        network.assert_asked_when_due(begin);
    }

    adminclient
        .idm_person_account_unix_cred_put("testaccount1", TESTACCOUNT1_PASSWORD_B)
        .await
        .unwrap();
    set_network(&network, Network::Up).await;
    start().await;
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(false)
    );
}

/// When a host boots, its first lookups can be made before the network is up.
#[tokio::test]
async fn test_sign_in_soon_after_the_start_checks_again() {
    let (cachelayer, adminclient, network) = setup_cached_password().await;

    adminclient
        .idm_person_account_unix_cred_put("testaccount1", TESTACCOUNT1_PASSWORD_B)
        .await
        .unwrap();
    set_network(&network, Network::Closed).await;
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    assert!(!cachelayer.test_connection().await);

    set_network(&network, Network::Up).await;
    tokio::time::sleep(CHECK_INTERVAL).await;
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(false)
    );
}

/// Anybody can try a name that does not exist. That must not keep the others waiting while the
/// server does not answer.
#[tokio::test]
async fn test_unknown_names_do_not_check_each_time() {
    let (cachelayer, adminclient, network) = setup_cached_password().await;

    // This account is known, but it has never signed in here.
    adminclient
        .idm_person_account_create("testaccount2", "Test Account 2")
        .await
        .unwrap();
    adminclient
        .idm_person_account_unix_extend("testaccount2", None, None)
        .await
        .unwrap();
    adminclient
        .idm_person_account_unix_cred_put("testaccount2", TESTACCOUNT1_PASSWORD_B)
        .await
        .unwrap();
    assert!(cachelayer
        .get_nssaccount_name("testaccount2")
        .await
        .unwrap()
        .is_some());

    let try_name = |name: String| {
        let cachelayer = &cachelayer;
        async move {
            #[allow(clippy::disallowed_methods)]
            let current_time = OffsetDateTime::now_utc();
            cachelayer
                .pam_account_authenticate(&name, current_time, TESTACCOUNT1_PASSWORD_B)
                .await
        }
    };

    set_network(&network, Network::Silent).await;
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    let begin = Instant::now();
    for attempt in 0..5 {
        for name in [format!("nobody{attempt}"), "testaccount2".to_string()] {
            assert!(!matches!(try_name(name).await, Ok(Some(true))));
        }
    }
    assert_eq!(
        sign_in_with(&cachelayer, TESTACCOUNT1_PASSWORD_A).await,
        Some(true)
    );
    network.assert_asked_when_due(begin);

    // An account that is new on the server can sign in soon after the server is back.
    adminclient
        .idm_person_account_create("testaccount3", "Test Account 3")
        .await
        .unwrap();
    adminclient
        .idm_person_account_unix_extend("testaccount3", None, None)
        .await
        .unwrap();
    adminclient
        .idm_person_account_unix_cred_put("testaccount3", TESTACCOUNT1_PASSWORD_B)
        .await
        .unwrap();
    set_network(&network, Network::Up).await;
    tokio::time::sleep(CHECK_INTERVAL).await;
    // The first one only finds out that the server is back.
    let _ = try_name("testaccount3".to_string()).await;
    assert!(matches!(
        try_name("testaccount3".to_string()).await,
        Ok(Some(true))
    ));
}

/// Local users can ask for the status as often as they like.
#[tokio::test]
async fn test_status_does_not_check_each_time() {
    let (cachelayer, _adminclient, network) = setup_cached_password().await;
    let online = |status: Vec<ProviderStatus>| status.iter().all(|provider| provider.online);

    set_network(&network, Network::Silent).await;
    cachelayer.mark_next_check_now(SystemTime::now()).await;
    let begin = Instant::now();
    for _ in 0..5 {
        assert!(!online(cachelayer.provider_status(false).await));
    }
    network.assert_asked_when_due(begin);

    // Root sees at once that the server is back, and that it is lost.
    set_network(&network, Network::Up).await;
    assert!(online(cachelayer.provider_status(true).await));
    assert!(online(cachelayer.provider_status(false).await));
    set_network(&network, Network::Closed).await;
    assert!(online(cachelayer.provider_status(false).await));
    assert!(!online(cachelayer.provider_status(true).await));
    assert!(!online(cachelayer.provider_status(false).await));
}

/// Many sessions can wait for a password when the server is lost.
#[tokio::test]
async fn test_waiting_sign_ins_ask_a_lost_server_once() {
    let (cachelayer, adminclient, network) = setup_cached_password().await;
    let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let pam_info = PamServiceInfo::default();
    #[allow(clippy::disallowed_methods)]
    let current_time = OffsetDateTime::now_utc();

    for lost in [true, false] {
        set_network(&network, Network::Up).await;
        is_online(&cachelayer).await;
        let mut sessions = Vec::new();
        for _ in 0..5 {
            let (session, _) = cachelayer
                .pam_account_authenticate_init(
                    "testaccount1",
                    &pam_info,
                    current_time,
                    shutdown_rx.resubscribe(),
                )
                .await
                .unwrap();
            assert!(matches!(session, AuthSession::Online { .. }));
            sessions.push(session);
        }

        if lost {
            set_network(&network, Network::Silent).await;
        } else {
            // The server is lost and back while they wait. It is asked again when a check is due.
            adminclient
                .idm_person_account_unix_cred_put("testaccount1", TESTACCOUNT1_PASSWORD_B)
                .await
                .unwrap();
            cachelayer.mark_next_check_now(SystemTime::now()).await;
        }

        let begin = Instant::now();
        for mut session in sessions {
            let response = cachelayer
                .pam_account_authenticate_step(
                    &mut session,
                    PamAuthRequest::Password {
                        cred: TESTACCOUNT1_PASSWORD_A.to_string(),
                    },
                )
                .await
                .unwrap();
            assert_eq!(matches!(response, PamAuthResponse::Success), lost);
        }
        if lost {
            network.assert_asked_when_due(begin);
        }
    }
}
