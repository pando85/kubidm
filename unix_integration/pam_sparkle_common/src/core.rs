use crate::{constants::PamResultCode, module::PamResult, pam::ModuleOptions};
use sparkle_unix_common::{
    client_sync::DaemonClientBlocking,
    constants::{SYSTEM_PASSWD_PATH, SYSTEM_SHADOW_PATH},
    unix_config::PamNssConfig,
    unix_passwd::{
        read_etc_passwd_file, read_etc_shadow_file, AccountAging, AccountValidity, EtcShadow,
        EtcUser,
    },
    unix_proto::{
        ClientRequest, ClientResponse, DeviceAuthorizationResponse, PamAuthRequest,
        PamAuthResponse, PamServiceInfo,
    },
};
use std::{cell::RefCell, time::Duration};
use time::OffsetDateTime;
use tracing::{debug, error};

#[cfg(test)]
use sparkle_unix_common::client_sync::UnixStream;

pub enum RequestOptions {
    Main {
        config_path: &'static str,
    },
    #[cfg(test)]
    Test {
        socket: Option<UnixStream>,
        users: Vec<EtcUser>,
        // groups: Vec<EtcGroup>,
        shadow: Vec<EtcShadow>,
    },
}

thread_local! {
    pub static CLIENT: RefCell<Option<DaemonClientBlocking>> = const { RefCell::new(None) };
}

enum Source {
    Daemon(DaemonClientBlocking),
    Fallback {
        users: Vec<EtcUser>,
        // groups: Vec<EtcGroup>,
        shadow: Vec<EtcShadow>,
    },
}

impl RequestOptions {
    fn connect_to_daemon(&mut self) -> Source {
        let maybe_blocking_client = CLIENT.with_borrow(|tls_value| tls_value.clone());

        if let Some(client) = maybe_blocking_client {
            // We already initialised the client in this thread, return it.
            return Source::Daemon(client);
        }

        match self {
            RequestOptions::Main { config_path } => {
                let maybe_client = PamNssConfig::new()
                    .read_options_from_optional_config(*config_path)
                    .ok()
                    .and_then(|cfg| {
                        DaemonClientBlocking::new(cfg.sock_path.as_str(), cfg.unix_sock_timeout)
                            .ok()
                    });

                if let Some(client) = maybe_client {
                    // Store a copy of the client in thread local storage.
                    let _ = CLIENT.replace(Some(client.clone()));
                    Source::Daemon(client)
                } else {
                    let (users, shadow) = self.local_files();
                    Source::Fallback {
                        users,
                        // groups,
                        shadow,
                    }
                }
            }
            #[cfg(test)]
            RequestOptions::Test { socket, .. } => {
                if let Some(socket) = socket.take() {
                    let client = DaemonClientBlocking::from(socket);
                    let _ = CLIENT.replace(Some(client.clone()));
                    Source::Daemon(client)
                } else {
                    let (users, shadow) = self.local_files();
                    Source::Fallback { users, shadow }
                }
            }
        }
    }

    /// The local accounts as they are now. Only root can read their passwords, so for others the
    /// second list is empty.
    fn local_files(&self) -> (Vec<EtcUser>, Vec<EtcShadow>) {
        match self {
            RequestOptions::Main { .. } => (
                read_etc_passwd_file(SYSTEM_PASSWD_PATH).unwrap_or_default(),
                // read_etc_group_file(SYSTEM_GROUP_PATH).unwrap_or_default(),
                read_etc_shadow_file(SYSTEM_SHADOW_PATH).unwrap_or_default(),
            ),
            #[cfg(test)]
            RequestOptions::Test { users, shadow, .. } => (users.clone(), shadow.clone()),
        }
    }
}

fn find_local_account(
    account_id: &str,
    (users, shadow): (Vec<EtcUser>, Vec<EtcShadow>),
) -> Option<EtcShadow> {
    if !users.iter().any(|etcuser| etcuser.name == account_id) {
        return None;
    }

    shadow
        .into_iter()
        .find(|etcshadow| etcshadow.name == account_id)
}

pub trait PamHandler {
    fn account_id(&self) -> PamResult<String>;

    fn service_info(&self) -> PamResult<PamServiceInfo>;

    fn envlist(&self) -> PamResult<Vec<String>>;

    #[allow(dead_code)]
    fn set_env(&self, value: &str) -> PamResult<()>;

    fn authtok(&self) -> PamResult<Option<String>>;

    /// Display a message to the user.
    fn message(&self, prompt: &str) -> PamResult<()>;

    /// Display a device grant request to the user.
    fn message_device_grant(&self, data: &DeviceAuthorizationResponse) -> PamResult<()>;

    /// Request a password from the user.
    fn prompt_for_password(&self) -> PamResult<Option<String>>;

    fn prompt_for_pin(&self, msg: Option<&str>) -> PamResult<Option<String>>;

    fn prompt_for_mfacode(&self) -> PamResult<Option<String>>;
}

fn sm_authenticate_connected<P: PamHandler>(
    pamh: &P,
    opts: &ModuleOptions,
    req_opt: &RequestOptions,
    current_time: OffsetDateTime,
    daemon_client: &DaemonClientBlocking,
) -> PamResultCode {
    let info = match pamh.service_info() {
        Ok(info) => info,
        Err(e) => {
            error!(err = ?e, "get_pam_info");
            return e;
        }
    };

    // We can use the env vars here to direct our authentication.
    for (key, value) in std::env::vars() {
        debug!("{key}: {value}");
    }

    let account_id = match pamh.account_id() {
        Ok(acc) => acc,
        Err(err) => return err,
    };

    let mut timeout: Option<u64> = None;
    let mut active_polling_interval = Duration::from_secs(1);

    let mut stacked_authtok = if opts.use_first_pass {
        match pamh.authtok() {
            Ok(authtok) => authtok,
            Err(err) => return err,
        }
    } else {
        None
    };

    // What was entered, in case that we have to check it ourselves.
    let mut entered: Option<String> = None;

    // The daemon can't check the password of a local account if it does not know it, or not as it is
    // now, and it can be stopped or busy. Our module can be the only one in the stack, so check it
    // here if we can. If not, this changes nothing, and nobody is asked for a password in vain.
    let without_daemon =
        |password: Option<String>, otherwise: PamResultCode| match find_local_account(
            &account_id,
            req_opt.local_files(),
        ) {
            Some(shadow) if shadow.password.is_valid() => {
                debug!("Checking the password of a local account without the daemon");
                check_local_password(pamh, current_time, &shadow, password)
            }
            _ => otherwise,
        };

    let mut req = ClientRequest::PamAuthenticateInit {
        account_id: account_id.clone(),
        info,
    };

    loop {
        let client_response = match daemon_client.call_and_wait(req, timeout) {
            Ok(r) => r,
            Err(err) => {
                // Something unrecoverable occurred, the daemon won't answer.
                error!(?err, "No answer from the daemon");
                return without_daemon(stacked_authtok.or(entered), PamResultCode::PAM_AUTH_ERR);
            }
        };

        match client_response {
            ClientResponse::PamAuthenticateStepResponse {
                response: PamAuthResponse::Success,
                session_id: _,
            } => {
                return PamResultCode::PAM_SUCCESS;
            }
            ClientResponse::PamAuthenticateStepResponse {
                response: PamAuthResponse::Denied,
                session_id: _,
            } => {
                return PamResultCode::PAM_AUTH_ERR;
            }
            ClientResponse::PamAuthenticateStepResponse {
                response: PamAuthResponse::Unknown,
                session_id: _,
            } => {
                let unknown = if opts.ignore_unknown_user {
                    PamResultCode::PAM_IGNORE
                } else {
                    PamResultCode::PAM_USER_UNKNOWN
                };
                return without_daemon(stacked_authtok.or(entered), unknown);
            }
            ClientResponse::PamAuthenticateStepResponse {
                response: PamAuthResponse::Password,
                session_id,
            } => {
                let mut authtok = None;
                std::mem::swap(&mut authtok, &mut stacked_authtok);

                let cred = if let Some(cred) = authtok {
                    cred
                } else {
                    match pamh.prompt_for_password() {
                        Ok(Some(cred)) => cred,
                        Ok(None) => return PamResultCode::PAM_CRED_INSUFFICIENT,
                        Err(err) => return err,
                    }
                };

                entered = Some(cred.clone());

                // Now setup the request for the next loop.
                timeout = None;
                req = ClientRequest::PamAuthenticateStep {
                    request: PamAuthRequest::Password { cred },
                    session_id,
                };
                continue;
            }
            ClientResponse::PamAuthenticateStepResponse {
                response: PamAuthResponse::DeviceAuthorizationGrant { data },
                session_id,
            } => {
                if let Err(err) = pamh.message_device_grant(&data) {
                    return err;
                };

                timeout = Some(u64::from(data.expires_in));
                req = ClientRequest::PamAuthenticateStep {
                    request: PamAuthRequest::DeviceAuthorizationGrant { data },
                    session_id,
                };
                continue;
            }
            ClientResponse::PamAuthenticateStepResponse {
                response: PamAuthResponse::MFACode { msg: _ },
                session_id,
            } => {
                let cred = match pamh.prompt_for_mfacode() {
                    Ok(Some(cred)) => cred,
                    Ok(None) => return PamResultCode::PAM_CRED_INSUFFICIENT,
                    Err(err) => return err,
                };

                // Now setup the request for the next loop.
                timeout = None;
                req = ClientRequest::PamAuthenticateStep {
                    request: PamAuthRequest::MFACode { cred },
                    session_id,
                };
                continue;
            }
            ClientResponse::PamAuthenticateStepResponse {
                response:
                    PamAuthResponse::MFAPoll {
                        msg,
                        polling_interval,
                    },
                session_id,
            } => {
                if let Err(err) = pamh.message(msg.as_str()) {
                    debug!("Message prompt failed");
                    return err;
                }

                active_polling_interval = Duration::from_secs(polling_interval.into());

                timeout = None;
                req = ClientRequest::PamAuthenticateStep {
                    request: PamAuthRequest::MFAPoll,
                    session_id,
                };
                // We don't need to actually sleep here as we immediately will poll and then go
                // into the MFAPollWait response below.
            }
            ClientResponse::PamAuthenticateStepResponse {
                response: PamAuthResponse::MFAPollWait,
                session_id,
            } => {
                // Counter intuitive, but we don't need a max poll attempts here because
                // if the resolver goes away, then this will error on the sock and
                // will shutdown. This allows the resolver to dynamically extend the
                // timeout if needed, and removes logic from the front end.

                #[allow(clippy::disallowed_methods)]
                // Allowed as this is a sleep to drive the polling loop from synchronous code.
                std::thread::sleep(active_polling_interval);
                timeout = None;
                req = ClientRequest::PamAuthenticateStep {
                    request: PamAuthRequest::MFAPoll,
                    session_id,
                };
            }

            ClientResponse::PamAuthenticateStepResponse {
                response: PamAuthResponse::SetupPin { msg },
                session_id,
            } => {
                if let Err(err) = pamh.message(msg.as_str()) {
                    return err;
                }

                let mut pin;
                let mut confirm;

                loop {
                    pin = match pamh.prompt_for_pin(Some("New PIN: ")) {
                        Ok(Some(p)) => p,
                        Ok(None) => {
                            debug!("no pin");
                            return PamResultCode::PAM_CRED_INSUFFICIENT;
                        }
                        Err(err) => {
                            debug!("unable to get pin");
                            return err;
                        }
                    };

                    confirm = match pamh.prompt_for_pin(Some("Confirm PIN: ")) {
                        Ok(Some(p)) => p,
                        Ok(None) => {
                            debug!("no pin");
                            return PamResultCode::PAM_CRED_INSUFFICIENT;
                        }
                        Err(err) => {
                            debug!("unable to get pin");
                            return err;
                        }
                    };

                    if pin == confirm {
                        break;
                    } else if let Err(err) = pamh.message("Inputs did not match. Try again.") {
                        return err;
                    }
                }

                // Now setup the request for the next loop.
                timeout = None;
                req = ClientRequest::PamAuthenticateStep {
                    request: PamAuthRequest::SetupPin { pin },
                    session_id,
                };
                continue;
            }
            ClientResponse::PamAuthenticateStepResponse {
                response: PamAuthResponse::Pin,
                session_id,
            } => {
                let mut authtok = None;
                std::mem::swap(&mut authtok, &mut stacked_authtok);

                let cred = if let Some(cred) = authtok {
                    cred
                } else {
                    match pamh.prompt_for_pin(None) {
                        Ok(Some(cred)) => cred,
                        Ok(None) => return PamResultCode::PAM_CRED_INSUFFICIENT,
                        Err(err) => return err,
                    }
                };

                // Now setup the request for the next loop.
                timeout = None;
                req = ClientRequest::PamAuthenticateStep {
                    request: PamAuthRequest::Pin { cred },
                    session_id,
                };
                continue;
            }

            ClientResponse::Error(err) => {
                error!("Error from kubidm-unixd: {}", err);
                return without_daemon(stacked_authtok.or(entered), PamResultCode::PAM_AUTH_ERR);
            }
            ClientResponse::Ok
            | ClientResponse::SshKeys(_)
            | ClientResponse::NssAccounts(_)
            | ClientResponse::NssAccount(_)
            | ClientResponse::NssGroups(_)
            | ClientResponse::PamStatus(_)
            | ClientResponse::ProviderStatus(_)
            | ClientResponse::NssGroup(_) => {
                debug!("PamResultCode::PAM_AUTH_ERR");
                return PamResultCode::PAM_AUTH_ERR;
            }
        }
    } // while true, continue calling PamAuthenticateStep until we get a decision.
}

fn sm_authenticate_fallback<P: PamHandler>(
    pamh: &P,
    opts: &ModuleOptions,
    current_time: OffsetDateTime,
    users: Vec<EtcUser>,
    shadow: Vec<EtcShadow>,
) -> PamResultCode {
    let account_id = match pamh.account_id() {
        Ok(acc) => acc,
        Err(err) => return err,
    };

    let Some(shadow) = find_local_account(&account_id, (users, shadow)) else {
        if opts.ignore_unknown_user {
            debug!("PamResultCode::PAM_IGNORE");
            return PamResultCode::PAM_IGNORE;
        } else {
            debug!("PamResultCode::PAM_USER_UNKNOWN");
            return PamResultCode::PAM_USER_UNKNOWN;
        }
    };

    let stacked_authtok = if opts.use_first_pass {
        match pamh.authtok() {
            Ok(authtok) => authtok,
            Err(err) => return err,
        }
    } else {
        None
    };

    check_local_password(pamh, current_time, &shadow, stacked_authtok)
}

/// Check the password of a local account, and ask for it if there is none yet.
fn check_local_password<P: PamHandler>(
    pamh: &P,
    current_time: OffsetDateTime,
    shadow: &EtcShadow,
    password: Option<String>,
) -> PamResultCode {
    if AccountAging::from(shadow).is_expired(current_time) {
        debug!("PamResultCode::PAM_ACCT_EXPIRED");
        return PamResultCode::PAM_ACCT_EXPIRED;
    };

    // All checks passed! We can now proceed to authenticate the account.
    let cred = if let Some(cred) = password {
        cred
    } else {
        match pamh.prompt_for_password() {
            Ok(Some(cred)) => cred,
            Ok(None) => return PamResultCode::PAM_CRED_INSUFFICIENT,
            Err(err) => return err,
        }
    };

    if shadow.password.check_pw(cred.as_str()) {
        PamResultCode::PAM_SUCCESS
    } else {
        PamResultCode::PAM_AUTH_ERR
    }
}

pub fn sm_authenticate<P: PamHandler>(
    pamh: &P,
    opts: &ModuleOptions,
    mut req_opt: RequestOptions,
    current_time: OffsetDateTime,
) -> PamResultCode {
    match req_opt.connect_to_daemon() {
        Source::Daemon(daemon_client) => {
            sm_authenticate_connected(pamh, opts, &req_opt, current_time, &daemon_client)
        }
        Source::Fallback { users, shadow } => {
            sm_authenticate_fallback(pamh, opts, current_time, users, shadow)
        }
    }
}

pub fn acct_mgmt<P: PamHandler>(
    pamh: &P,
    opts: &ModuleOptions,
    mut req_opt: RequestOptions,
    current_time: OffsetDateTime,
) -> PamResultCode {
    let info = match pamh.service_info() {
        Ok(info) => info,
        Err(e) => {
            error!(err = ?e, "get_pam_info");
            return e;
        }
    };

    /*
    // We can access values here within the calling context
    for (key, value) in std::env::vars() {
        debug!("{key}: {value}");
    }
    */

    let account_id = match pamh.account_id() {
        Ok(acc) => acc,
        Err(err) => return err,
    };

    match req_opt.connect_to_daemon() {
        Source::Daemon(daemon_client) => {
            let req = ClientRequest::PamAccountAllowed {
                account_id: account_id.clone(),
                info,
            };
            let response = daemon_client.call_and_wait(req, None);

            // For a local account, the dates as they are now count. The daemon can have old ones, it
            // can be stopped or busy, and our module can be the only one in the stack.
            if let Some(shadow) = find_local_account(&account_id, req_opt.local_files()) {
                debug!(
                    ?response,
                    "Checking the dates of a local account without the daemon"
                );
                return check_local_dates(current_time, &shadow);
            }

            match response {
                Ok(r) => match r {
                    ClientResponse::PamStatus(Some(true)) => {
                        debug!("PamResultCode::PAM_SUCCESS");
                        PamResultCode::PAM_SUCCESS
                    }
                    ClientResponse::PamStatus(Some(false)) => {
                        debug!("PamResultCode::PAM_AUTH_ERR");
                        PamResultCode::PAM_AUTH_ERR
                    }
                    ClientResponse::PamStatus(None) => {
                        if opts.ignore_unknown_user {
                            debug!("PamResultCode::PAM_IGNORE");
                            PamResultCode::PAM_IGNORE
                        } else {
                            debug!("PamResultCode::PAM_USER_UNKNOWN");
                            PamResultCode::PAM_USER_UNKNOWN
                        }
                    }
                    _ => {
                        // unexpected response.
                        error!(err = ?r, "PAM_IGNORE, unexpected resolver response");
                        PamResultCode::PAM_IGNORE
                    }
                },
                Err(e) => {
                    error!(err = ?e, "PamResultCode::PAM_IGNORE");
                    PamResultCode::PAM_IGNORE
                }
            }
        }
        Source::Fallback { users, shadow } => {
            let Some(shadow) = find_local_account(&account_id, (users, shadow)) else {
                if opts.ignore_unknown_user {
                    debug!("PamResultCode::PAM_IGNORE");
                    return PamResultCode::PAM_IGNORE;
                } else {
                    debug!("PamResultCode::PAM_USER_UNKNOWN");
                    return PamResultCode::PAM_USER_UNKNOWN;
                }
            };

            check_local_dates(current_time, &shadow)
        }
    }
}

/// Whether a local account may be used, apart from its password.
fn check_local_dates(current_time: OffsetDateTime, shadow: &EtcShadow) -> PamResultCode {
    match AccountAging::from(shadow).validity(current_time) {
        AccountValidity::Expired => {
            debug!("PamResultCode::PAM_ACCT_EXPIRED");
            PamResultCode::PAM_ACCT_EXPIRED
        }
        AccountValidity::PasswordInactive => {
            debug!("PamResultCode::PAM_AUTHTOK_EXPIRED");
            PamResultCode::PAM_AUTHTOK_EXPIRED
        }
        // As the daemon answers. We can't change a password, so asking for a new one would
        // lock the account out if no other module can.
        AccountValidity::PasswordChangeRequired | AccountValidity::Valid => {
            debug!("PAM_SUCCESS");
            PamResultCode::PAM_SUCCESS
        }
    }
}

pub fn sm_open_session<P: PamHandler>(
    pamh: &P,
    _opts: &ModuleOptions,
    mut req_opt: RequestOptions,
) -> PamResultCode {
    let info = match pamh.service_info() {
        Ok(info) => info,
        Err(e) => {
            error!(err = ?e, "get_pam_info");
            return e;
        }
    };

    let account_id = match pamh.account_id() {
        Ok(acc) => acc,
        Err(err) => return err,
    };

    match req_opt.connect_to_daemon() {
        Source::Daemon(daemon_client) => {
            let req = ClientRequest::PamAccountBeginSession { account_id, info };

            match daemon_client.call_and_wait(req, None) {
                Ok(ClientResponse::Ok) => {
                    debug!("PAM_SUCCESS");
                    PamResultCode::PAM_SUCCESS
                }
                other => {
                    debug!(err = ?other, "PAM_IGNORE");
                    PamResultCode::PAM_IGNORE
                }
            }
        }
        Source::Fallback {
            users: _,
            shadow: _,
        } => {
            debug!("PAM_SUCCESS");
            PamResultCode::PAM_SUCCESS
        }
    }
}

pub fn sm_close_session<P: PamHandler>(_pamh: &P, _opts: &ModuleOptions) -> PamResultCode {
    PamResultCode::PAM_SUCCESS
}

pub fn sm_chauthtok<P: PamHandler>(_pamh: &P, _opts: &ModuleOptions) -> PamResultCode {
    PamResultCode::PAM_IGNORE
}

pub fn sm_setcred<P: PamHandler>(pamh: &P, _opts: &ModuleOptions) -> PamResultCode {
    // We can set values here into the users session.
    /*
    if let Err(err) = pamh.set_env("KUBIDM_TEST_VAR=test") {
        error!(?err, "set_env");
    };
    */

    match pamh.envlist() {
        Ok(envlist) => debug!(?envlist),
        Err(err) => {
            error!(?err, "get_envlist");
        }
    };

    PamResultCode::PAM_SUCCESS
}
