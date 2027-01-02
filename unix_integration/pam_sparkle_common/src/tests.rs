use crate::{
    constants::PamResultCode,
    core::{self, PamHandler, RequestOptions},
    module::PamResult,
    pam::ModuleOptions,
};
use sparkle_unix_common::{
    client_sync::UnixStream,
    unix_passwd::{CryptPw, EtcShadow, EtcUser},
    unix_proto::{ClientResponse, DeviceAuthorizationResponse, PamAuthResponse, PamServiceInfo},
};
use std::{
    collections::VecDeque,
    io::{Read, Write},
    str::FromStr,
    sync::Mutex,
};
use time::OffsetDateTime;

impl RequestOptions {
    fn fallback_fixture() -> Self {
        RequestOptions::Test {
            socket: None,
            users: vec![
                EtcUser {
                    name: "root".to_string(),
                    password: "x".to_string(),
                    uid: 0,
                    gid: 0,
                    gecos: "Root".to_string(),
                    homedir: "/root".to_string(),
                    shell: "/bin/bash".to_string(),
                },
                EtcUser {
                    name: "tobias".to_string(),
                    password: "x".to_string(),
                    uid: 1000,
                    gid: 1000,
                    gecos: "Tobias".to_string(),
                    homedir: "/home/tobias".to_string(),
                    shell: "/bin/zsh".to_string(),
                },
            ],
            // groups: vec![],
            shadow: vec![
                EtcShadow {
                    name: "root".to_string(),
                    // The very secure password, 'a'
                    password: CryptPw::from_str("$6$5.bXZTIXuVv.xI3.$sAubscCJPwnBWwaLt2JR33lo539UyiDku.aH5WVSX0Tct9nGL2ePMEmrqT3POEdBlgNQ12HJBwskewGu2dpF//").unwrap(),
                    ..Default::default()
                },
                EtcShadow {
                    name: "tobias".to_string(),
                    // The very secure password, 'a'
                    password: CryptPw::from_str("$6$5.bXZTIXuVv.xI3.$sAubscCJPwnBWwaLt2JR33lo539UyiDku.aH5WVSX0Tct9nGL2ePMEmrqT3POEdBlgNQ12HJBwskewGu2dpF//").unwrap(),
                    epoch_expire_seconds: Some(time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(10)),
                    ..Default::default()
                },
            ],
        }
    }
}

#[allow(dead_code)]
#[derive(Debug)]
enum Event {
    Account(&'static str),
    ServiceInfo(PamServiceInfo),
    PromptPassword(&'static str),
    StackedAuthtok(Option<&'static str>),
}

#[derive(Default)]
struct TestHandler {
    response_queue: Mutex<VecDeque<Event>>,
}

impl From<Vec<Event>> for TestHandler {
    fn from(v: Vec<Event>) -> Self {
        TestHandler {
            response_queue: Mutex::new(v.into_iter().collect()),
        }
    }
}

impl Drop for TestHandler {
    fn drop(&mut self) {
        let q = self.response_queue.lock().unwrap();
        assert!(q.is_empty());
    }
}

impl PamHandler for TestHandler {
    fn account_id(&self) -> PamResult<String> {
        let mut q = self.response_queue.lock().unwrap();
        match q.pop_front() {
            Some(Event::Account(name)) => Ok(name.to_string()),
            e => {
                eprintln!("{e:?}");
                panic!("Invalid event transition");
            }
        }
    }

    fn service_info(&self) -> PamResult<PamServiceInfo> {
        let mut q = self.response_queue.lock().unwrap();
        match q.pop_front() {
            Some(Event::ServiceInfo(info)) => Ok(info),
            e => {
                eprintln!("{e:?}");
                panic!("Invalid event transition");
            }
        }
    }

    fn envlist(&self) -> PamResult<Vec<String>> {
        Ok(Vec::default())
    }

    fn set_env(&self, _value: &str) -> PamResult<()> {
        Ok(())
    }

    fn authtok(&self) -> PamResult<Option<String>> {
        let mut q = self.response_queue.lock().unwrap();
        match q.pop_front() {
            Some(Event::StackedAuthtok(Some(v))) => Ok(Some(v.to_string())),
            Some(Event::StackedAuthtok(None)) => Ok(None),
            e => {
                eprintln!("{e:?}");
                panic!("Invalid event transition");
            }
        }
    }

    /// Display a message to the user.
    fn message(&self, _prompt: &str) -> PamResult<()> {
        let mut q = self.response_queue.lock().unwrap();
        let e = q.pop_front();
        eprintln!("{e:?}");
        panic!("Invalid event transition message");
    }

    /// Display a device grant request to the user.
    fn message_device_grant(&self, _data: &DeviceAuthorizationResponse) -> PamResult<()> {
        let mut q = self.response_queue.lock().unwrap();
        let e = q.pop_front();
        eprintln!("{e:?}");
        panic!("Invalid event transition message_device_grant");
    }

    /// Request a password from the user.
    fn prompt_for_password(&self) -> PamResult<Option<String>> {
        let mut q = self.response_queue.lock().unwrap();
        match q.pop_front() {
            Some(Event::PromptPassword(value)) => Ok(Some(value.to_string())),
            e => {
                eprintln!("{e:?}");
                panic!("Invalid event transition");
            }
        }
    }

    fn prompt_for_pin(&self, _msg: Option<&str>) -> PamResult<Option<String>> {
        let mut q = self.response_queue.lock().unwrap();
        let e = q.pop_front();
        eprintln!("{e:?}");
        panic!("Invalid event transition prompt_for_pin");
    }

    fn prompt_for_mfacode(&self) -> PamResult<Option<String>> {
        let mut q = self.response_queue.lock().expect("Failed to lock mutex");
        let e = q.pop_front();
        eprintln!("{e:?}");
        panic!("Invalid event transition prompt_for_mfacode");
    }
}

/// Show that a user can authenticate with the correct password
#[test]
fn pam_fallback_sm_authenticate_default() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();
    let test_time = OffsetDateTime::UNIX_EPOCH;

    let pamh = TestHandler::from(vec![Event::Account("tobias"), Event::PromptPassword("a")]);

    assert_eq!(
        core::sm_authenticate(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_SUCCESS
    );
}

/// Show that incorrect pw fails
#[test]
fn pam_fallback_sm_authenticate_incorrect_pw() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();
    let test_time = OffsetDateTime::UNIX_EPOCH;

    let pamh = TestHandler::from(vec![
        Event::Account("tobias"),
        Event::PromptPassword("wrong"),
    ]);

    assert_eq!(
        core::sm_authenticate(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_AUTH_ERR
    );
}

/// Show that root can authenticate with the correct password
#[test]
fn pam_fallback_sm_authenticate_root() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();
    let test_time = OffsetDateTime::UNIX_EPOCH;

    let pamh = TestHandler::from(vec![Event::Account("root"), Event::PromptPassword("a")]);

    assert_eq!(
        core::sm_authenticate(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_SUCCESS
    );
}

/// Show that incorrect root pw fails
#[test]
fn pam_fallback_sm_authenticate_root_incorrect_pw() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();
    let test_time = OffsetDateTime::UNIX_EPOCH;

    let pamh = TestHandler::from(vec![Event::Account("root"), Event::PromptPassword("wrong")]);

    assert_eq!(
        core::sm_authenticate(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_AUTH_ERR
    );
}

/// Show that an expired account does not prompt for pw at all.
#[test]
fn pam_fallback_sm_authenticate_expired() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();
    let test_time = OffsetDateTime::UNIX_EPOCH + time::Duration::days(16);

    let pamh = TestHandler::from(vec![Event::Account("tobias")]);

    assert_eq!(
        core::sm_authenticate(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_ACCT_EXPIRED
    );
}

/// Show that unknown users are denied
#[test]
fn pam_fallback_sm_authenticate_unknown_denied() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();
    let test_time = OffsetDateTime::UNIX_EPOCH;

    let pamh = TestHandler::from(vec![Event::Account("nonexist")]);

    assert_eq!(
        core::sm_authenticate(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_USER_UNKNOWN
    );
}

/// Show that unknown users are ignored when the setting is enabled.
#[test]
fn pam_fallback_sm_authenticate_unknown_ignore() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions {
        ignore_unknown_user: true,
        ..Default::default()
    };
    let test_time = OffsetDateTime::UNIX_EPOCH;

    let pamh = TestHandler::from(vec![Event::Account("nonexist")]);

    assert_eq!(
        core::sm_authenticate(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_IGNORE
    );
}

/// If there is a stacked cred and use_first_pass is set, it is consumed.
#[test]
fn pam_fallback_sm_authenticate_stacked_cred() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions {
        use_first_pass: true,
        ..Default::default()
    };
    let test_time = OffsetDateTime::UNIX_EPOCH;

    let pamh = TestHandler::from(vec![
        Event::Account("tobias"),
        Event::StackedAuthtok(Some("a")),
    ]);

    assert_eq!(
        core::sm_authenticate(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_SUCCESS
    );
}

/// If there is no stacked credential in pam, then one is prompted for
#[test]
fn pam_fallback_sm_authenticate_no_stacked_cred() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions {
        use_first_pass: true,
        ..Default::default()
    };
    let test_time = OffsetDateTime::UNIX_EPOCH;

    let pamh = TestHandler::from(vec![
        Event::Account("tobias"),
        Event::StackedAuthtok(None),
        Event::PromptPassword("a"),
    ]);

    assert_eq!(
        core::sm_authenticate(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_SUCCESS
    );
}

/// Show that by default, the account "tobias" can login during
/// fallback mode (matching the behaviour of the daemon)
#[test]
fn pam_fallback_acct_mgmt_default() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();
    let test_time = OffsetDateTime::UNIX_EPOCH;

    let pamh = TestHandler::from(vec![
        Event::ServiceInfo(PamServiceInfo::default()),
        Event::Account("tobias"),
    ]);

    assert_eq!(
        core::acct_mgmt(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_SUCCESS
    );
}

/// Test that root can always access the system
#[test]
fn pam_fallback_acct_mgmt_root() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();
    let test_time = OffsetDateTime::UNIX_EPOCH;

    let pamh = TestHandler::from(vec![
        Event::ServiceInfo(PamServiceInfo::default()),
        Event::Account("root"),
    ]);

    assert_eq!(
        core::acct_mgmt(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_SUCCESS
    );
}

/// Unknown accounts are denied access
#[test]
fn pam_fallback_acct_mgmt_deny_unknown() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();
    let test_time = OffsetDateTime::UNIX_EPOCH;

    let pamh = TestHandler::from(vec![
        Event::ServiceInfo(PamServiceInfo::default()),
        Event::Account("nonexist"),
    ]);

    assert_eq!(
        core::acct_mgmt(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_USER_UNKNOWN
    );
}

/// Unknown account returns 'ignore' when this option is set
#[test]
fn pam_fallback_acct_mgmt_ignore_unknown() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions {
        ignore_unknown_user: true,
        ..Default::default()
    };
    let test_time = OffsetDateTime::UNIX_EPOCH;

    let pamh = TestHandler::from(vec![
        Event::ServiceInfo(PamServiceInfo::default()),
        Event::Account("nonexist"),
    ]);

    assert_eq!(
        core::acct_mgmt(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_IGNORE
    );
}

/// Exipired accounts are denied
#[test]
fn pam_fallback_acct_mgmt_expired() {
    // Show that an expired account is unable to login.
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();
    let test_time = OffsetDateTime::UNIX_EPOCH + time::Duration::days(16);

    let pamh = TestHandler::from(vec![
        Event::ServiceInfo(PamServiceInfo::default()),
        Event::Account("tobias"),
    ]);

    assert_eq!(
        core::acct_mgmt(&pamh, &mod_opts, req_opt, test_time),
        PamResultCode::PAM_ACCT_EXPIRED
    );
}

/// The account phase follows the dates of the shadow entry, also when the password is locked.
#[test]
fn pam_fallback_acct_mgmt_aging() {
    let day = |day: i64| OffsetDateTime::UNIX_EPOCH + time::Duration::days(day);
    let locked = EtcShadow {
        name: "tobias".to_string(),
        password: CryptPw::Invalid,
        epoch_change_seconds: Some(day(100)),
        ..Default::default()
    };
    let aged = EtcShadow {
        days_max_password_age: Some(10),
        days_inactivity_period: Some(5),
        ..locked.clone()
    };

    for (shadow, test_time, expected) in [
        (locked.clone(), day(20000), PamResultCode::PAM_SUCCESS),
        (
            EtcShadow {
                epoch_expire_seconds: Some(day(200)),
                ..locked.clone()
            },
            day(200),
            PamResultCode::PAM_ACCT_EXPIRED,
        ),
        // The password must be changed, which this module can't do.
        (
            EtcShadow {
                epoch_change_seconds: Some(day(0)),
                ..locked
            },
            day(200),
            PamResultCode::PAM_SUCCESS,
        ),
        (aged.clone(), day(114), PamResultCode::PAM_SUCCESS),
        // It was not changed in time.
        (aged, day(115), PamResultCode::PAM_AUTHTOK_EXPIRED),
    ] {
        let case = format!("{shadow:?} at {test_time}");
        let mut req_opt = RequestOptions::fallback_fixture();
        if let RequestOptions::Test {
            shadow: entries, ..
        } = &mut req_opt
        {
            *entries = vec![shadow];
        }
        let pamh = TestHandler::from(vec![
            Event::ServiceInfo(PamServiceInfo::default()),
            Event::Account("tobias"),
        ]);

        assert_eq!(
            core::acct_mgmt(&pamh, &ModuleOptions::default(), req_opt, test_time),
            expected,
            "{case}"
        );
    }
}

#[test]
fn pam_fallback_sm_open_session() {
    let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();

    let pamh = TestHandler::from(vec![
        Event::ServiceInfo(PamServiceInfo::default()),
        Event::Account("tobias"),
    ]);

    assert_eq!(
        core::sm_open_session(&pamh, &mod_opts, req_opt),
        PamResultCode::PAM_SUCCESS
    );
}

#[test]
fn pam_fallback_sm_close_session() {
    // let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();

    let pamh = TestHandler::default();

    assert_eq!(
        core::sm_close_session(&pamh, &mod_opts),
        PamResultCode::PAM_SUCCESS
    );
}

#[test]
fn pam_fallback_sm_chauthtok() {
    // let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();

    let pamh = TestHandler::default();

    assert_eq!(
        core::sm_chauthtok(&pamh, &mod_opts),
        PamResultCode::PAM_IGNORE
    );
}

#[test]
fn pam_fallback_sm_setcred() {
    // let req_opt = RequestOptions::fallback_fixture();
    let mod_opts = ModuleOptions::default();

    let pamh = TestHandler::default();

    assert_eq!(
        core::sm_setcred(&pamh, &mod_opts),
        PamResultCode::PAM_SUCCESS
    );
}

/// A daemon that gives these answers, one for each request, and then none. The files are the ones of
/// the fallback fixture.
fn daemon_fixture(answers: Vec<ClientResponse>) -> RequestOptions {
    // The module keeps its connection for the next call in the same thread.
    core::CLIENT.set(None);

    let (socket, mut daemon) = UnixStream::pair().expect("socket pair");

    std::thread::spawn(move || {
        // Each message has its length in front.
        for answer in answers {
            let mut len = [0u8; 4];
            daemon.read_exact(&mut len).expect("request length");
            let mut request = vec![0; u32::from_be_bytes(len) as usize];
            daemon.read_exact(&mut request).expect("request");

            let answer = serde_json::to_vec(&answer).expect("serialise");
            let len = u32::try_from(answer.len()).expect("answer length");
            daemon
                .write_all(&[len.to_be_bytes().as_slice(), &answer].concat())
                .expect("answer");
        }
    });

    match RequestOptions::fallback_fixture() {
        RequestOptions::Test { users, shadow, .. } => RequestOptions::Test {
            socket: Some(socket),
            users,
            shadow,
        },
        other => other,
    }
}

fn step(response: PamAuthResponse) -> ClientResponse {
    ClientResponse::PamAuthenticateStepResponse {
        response,
        session_id: 1,
    }
}

fn authenticate(
    answers: Vec<ClientResponse>,
    mod_opts: &ModuleOptions,
    test_time: OffsetDateTime,
    events: Vec<Event>,
) -> PamResultCode {
    let pamh = TestHandler::from(
        [Event::ServiceInfo(PamServiceInfo::default())]
            .into_iter()
            .chain(events)
            .collect::<Vec<_>>(),
    );
    core::sm_authenticate(&pamh, mod_opts, daemon_fixture(answers), test_time)
}

/// The daemon doesn't know the current password of a local account, so the file decides. There is
/// one prompt.
#[test]
fn pam_connected_sm_authenticate_unknown_reads_the_file() {
    for account in ["root", "tobias"] {
        for (password, expected) in [
            ("a", PamResultCode::PAM_SUCCESS),
            ("wrong", PamResultCode::PAM_AUTH_ERR),
        ] {
            assert_eq!(
                authenticate(
                    vec![step(PamAuthResponse::Unknown)],
                    &ModuleOptions::default(),
                    OffsetDateTime::UNIX_EPOCH,
                    vec![Event::Account(account), Event::PromptPassword(password)],
                ),
                expected
            );
        }
    }
}

/// The password that another module has asked for is used.
#[test]
fn pam_connected_sm_authenticate_unknown_stacked_cred() {
    assert_eq!(
        authenticate(
            vec![step(PamAuthResponse::Unknown)],
            &ModuleOptions {
                use_first_pass: true,
                ignore_unknown_user: true,
                ..Default::default()
            },
            OffsetDateTime::UNIX_EPOCH,
            vec![Event::Account("tobias"), Event::StackedAuthtok(Some("a"))],
        ),
        PamResultCode::PAM_SUCCESS
    );
}

/// The file changes between the prompt and the check of the password. There is no second prompt.
#[test]
fn pam_connected_sm_authenticate_unknown_after_the_prompt() {
    for (password, expected) in [
        ("a", PamResultCode::PAM_SUCCESS),
        ("wrong", PamResultCode::PAM_AUTH_ERR),
    ] {
        assert_eq!(
            authenticate(
                vec![
                    step(PamAuthResponse::Password),
                    step(PamAuthResponse::Unknown)
                ],
                &ModuleOptions::default(),
                OffsetDateTime::UNIX_EPOCH,
                vec![Event::Account("tobias"), Event::PromptPassword(password)],
            ),
            expected
        );
    }
}

/// What the daemon decides is not checked again.
#[test]
fn pam_connected_sm_authenticate_denied() {
    assert_eq!(
        authenticate(
            vec![
                step(PamAuthResponse::Password),
                step(PamAuthResponse::Denied)
            ],
            &ModuleOptions::default(),
            OffsetDateTime::UNIX_EPOCH,
            vec![Event::Account("tobias"), Event::PromptPassword("a")],
        ),
        PamResultCode::PAM_AUTH_ERR
    );
}

#[test]
fn pam_connected_sm_authenticate_unknown_expired() {
    assert_eq!(
        authenticate(
            vec![step(PamAuthResponse::Unknown)],
            &ModuleOptions::default(),
            OffsetDateTime::UNIX_EPOCH + time::Duration::days(16),
            vec![Event::Account("tobias")],
        ),
        PamResultCode::PAM_ACCT_EXPIRED
    );
}

/// Accounts that we can't check are left to others, without a prompt.
#[test]
fn pam_connected_sm_authenticate_unknown_to_all() {
    for (ignore_unknown_user, expected) in [
        (true, PamResultCode::PAM_IGNORE),
        (false, PamResultCode::PAM_USER_UNKNOWN),
    ] {
        assert_eq!(
            authenticate(
                vec![step(PamAuthResponse::Unknown)],
                &ModuleOptions {
                    ignore_unknown_user,
                    ..Default::default()
                },
                OffsetDateTime::UNIX_EPOCH,
                vec![Event::Account("nonexist")],
            ),
            expected
        );
    }
}

/// The password is locked, or we may not read the file. Other modules can still know better.
#[test]
fn pam_connected_sm_authenticate_unknown_without_password() {
    for shadow in [
        vec![EtcShadow {
            name: "tobias".to_string(),
            password: CryptPw::Invalid,
            ..Default::default()
        }],
        vec![],
    ] {
        let mut req_opt = daemon_fixture(vec![step(PamAuthResponse::Unknown)]);
        if let RequestOptions::Test {
            shadow: entries, ..
        } = &mut req_opt
        {
            *entries = shadow;
        }
        let pamh = TestHandler::from(vec![
            Event::ServiceInfo(PamServiceInfo::default()),
            Event::Account("tobias"),
        ]);
        assert_eq!(
            core::sm_authenticate(
                &pamh,
                &ModuleOptions::default(),
                req_opt,
                OffsetDateTime::UNIX_EPOCH
            ),
            PamResultCode::PAM_USER_UNKNOWN
        );
    }
}

/// The daemon stops before it has answered.
#[test]
fn pam_connected_daemon_gone() {
    let daemon_gone = |answers| {
        authenticate(
            answers,
            &ModuleOptions::default(),
            OffsetDateTime::UNIX_EPOCH,
            vec![Event::Account("root"), Event::PromptPassword("a")],
        )
    };
    assert_eq!(daemon_gone(vec![]), PamResultCode::PAM_SUCCESS);
    assert_eq!(
        daemon_gone(vec![step(PamAuthResponse::Password)]),
        PamResultCode::PAM_SUCCESS
    );

    // Nobody else can sign in without it.
    assert_eq!(
        authenticate(
            vec![],
            &ModuleOptions::default(),
            OffsetDateTime::UNIX_EPOCH,
            vec![Event::Account("nonexist")],
        ),
        PamResultCode::PAM_AUTH_ERR
    );
}

/// The file decides about a local account. The daemon can have old dates or hang, so it is not asked.
#[test]
fn pam_connected_acct_mgmt_local_dates() {
    let after = |days| OffsetDateTime::UNIX_EPOCH + time::Duration::days(days);
    for (account, test_time, expected) in [
        ("root", after(16), PamResultCode::PAM_SUCCESS),
        ("tobias", after(1), PamResultCode::PAM_SUCCESS),
        ("tobias", after(16), PamResultCode::PAM_ACCT_EXPIRED),
    ] {
        let mut req_opt = daemon_fixture(vec![]);
        let (client, mut daemon) = UnixStream::pair().expect("socket pair");
        if let RequestOptions::Test { socket, .. } = &mut req_opt {
            *socket = Some(client);
        }
        assert_eq!(
            acct_mgmt(req_opt, account, test_time),
            expected,
            "{account}"
        );

        daemon.set_nonblocking(true).expect("nonblocking");
        assert_eq!(
            daemon.read(&mut [0]).map_err(|err| err.kind()),
            Err(std::io::ErrorKind::WouldBlock),
            "the daemon was asked about {account}"
        );
    }
}

fn acct_mgmt(
    req_opt: RequestOptions,
    account: &'static str,
    test_time: OffsetDateTime,
) -> PamResultCode {
    let pamh = TestHandler::from(vec![
        Event::ServiceInfo(PamServiceInfo::default()),
        Event::Account(account),
    ]);
    core::acct_mgmt(&pamh, &ModuleOptions::default(), req_opt, test_time)
}

/// The daemon decides about all others, and about local accounts if we may not read the file.
#[test]
fn pam_connected_acct_mgmt_daemon_decides() {
    for (status, expected) in [
        (Some(true), PamResultCode::PAM_SUCCESS),
        (Some(false), PamResultCode::PAM_AUTH_ERR),
        (None, PamResultCode::PAM_USER_UNKNOWN),
    ] {
        for account in ["nonexist", "tobias"] {
            let mut req_opt = daemon_fixture(vec![ClientResponse::PamStatus(status)]);
            if let RequestOptions::Test { shadow, .. } = &mut req_opt {
                shadow.retain(|entry| entry.name != account);
            }
            assert_eq!(
                acct_mgmt(
                    req_opt,
                    account,
                    OffsetDateTime::UNIX_EPOCH + time::Duration::days(16)
                ),
                expected,
                "{account}"
            );
        }
    }
}

#[test]
fn pam_connected_acct_mgmt_daemon_gone() {
    assert_eq!(
        acct_mgmt(
            daemon_fixture(vec![]),
            "nonexist",
            OffsetDateTime::UNIX_EPOCH
        ),
        PamResultCode::PAM_IGNORE
    );
}
