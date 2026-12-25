use super::interface::{
    tpm::{
        provider::{BoxedDynTpm, TpmHmacS256},
        structures::{HmacS256Key, LoadableHmacS256Key, StorageKey},
    },
    unix_common::{
        constants::{DEFAULT_CACHE_TIMEOUT_JITTER_MS, DEFAULT_OFFLINE_PROVIDER_CHECK_TIME},
        unix_config::{GroupMap, KubidmConfig, SharedUid},
        unix_proto::PamAuthRequest,
    },
    AuthCredHandler, AuthRequest, AuthResult, GroupToken, GroupTokenState, Id, IdProvider,
    IdpError, ProviderOrigin, UserToken, UserTokenState,
};
use crate::db::KeyStoreTxn;
use async_trait::async_trait;
use hashbrown::HashMap;
use kubidm_client::{ClientError, KubidmClient, StatusCode, UnixCredCheck};
use kubidm_lib_crypto::{CryptoPolicy, DbPasswordV1, Password};
use kubidm_proto::{
    internal::OperationError,
    v1::{UnixGroupToken, UnixUserToken},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant, SystemTime},
};
use tokio::sync::{broadcast, Mutex};

const KUBIDM_HMAC_KEY: &str = "kubidm-hmac-key-v2";
const KUBIDM_PWV1_KEY: &str = "kubidm-pw-v1";
// Names used by upstream Kanidm. A cache created by upstream Kanidm's unixd is
// read with these when the Kubidm names are absent, so offline authentication
// keeps working after migrating. These are permanent.
const LEGACY_HMAC_KEY: &str = "kanidm-hmac-key-v2";
const LEGACY_PWV1_KEY: &str = "kanidm-pw-v1";

/// For this long after the start, a sign-in does not wait for the next regular check if the server
/// could not be reached. When a host boots, the first lookups are often made before its network is up.
const START_PERIOD: Duration = Duration::from_secs(DEFAULT_OFFLINE_PROVIDER_CHECK_TIME);
/// The least time between two of these checks. Without a network, each one can take a few seconds.
const START_CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// The same for a sign-in that needs the server, because nothing is cached for this name. Anybody can
/// cause this with a name that does not exist, and other sign-ins have to wait during the check.
const REQUIRED_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// How long after the server was lost a sign-in may check again, before the next regular check.
fn early_check_interval(since_start: Duration, can_proceed_offline: bool) -> Option<Duration> {
    if since_start < START_PERIOD {
        Some(START_CHECK_INTERVAL)
    } else if can_proceed_offline {
        None
    } else {
        Some(REQUIRED_CHECK_INTERVAL)
    }
}

fn next_offline_check(now: SystemTime) -> SystemTime {
    let jitter = rand::random_range(0..DEFAULT_CACHE_TIMEOUT_JITTER_MS);
    now + (Duration::from_secs(DEFAULT_OFFLINE_PROVIDER_CHECK_TIME) - Duration::from_millis(jitter))
}

#[derive(Debug, Clone)]
enum CacheState {
    Online,
    Offline,
    OfflineNextCheck(SystemTime),
}

struct KubidmProviderInternal {
    state: CacheState,
    started: Instant,
    /// When the server could not be reached for the last time.
    last_lost: Option<Instant>,
    request_timeout: Duration,
    client: KubidmClient,
    hmac_key: HmacS256Key,
    crypto_policy: CryptoPolicy,
    pam_allow_groups: BTreeSet<String>,
    bearer_token_set: bool,
}

pub struct KubidmProvider {
    inner: Mutex<KubidmProviderInternal>,
    map_group: HashMap<String, Id>,
    shared_uid: BTreeMap<String, BTreeSet<String>>,
}

impl KubidmProvider {
    pub async fn new<'a, 'b>(
        client: KubidmClient,
        config: &KubidmConfig,
        now: SystemTime,
        keystore: &mut KeyStoreTxn<'a, 'b>,
        tpm: &mut BoxedDynTpm,
        machine_key: &StorageKey,
    ) -> Result<Self, IdpError> {
        let tpm_ctx: &mut dyn TpmHmacS256 = &mut **tpm;

        // Initially retrieve our HMAC key.
        let loadable_hmac_key: Option<LoadableHmacS256Key> = keystore
            .get_tagged_hsm_key(KUBIDM_HMAC_KEY)
            .map_err(|ks_err| {
                error!(?ks_err);
                IdpError::KeyStore
            })?;

        let loadable_hmac_key = match loadable_hmac_key {
            Some(loadable_hmac_key) => Some(loadable_hmac_key),
            None => {
                // Fall back to the key of a cache created by upstream Kanidm, which
                // the cached offline passwords were derived with.
                let legacy_hmac_key: Option<LoadableHmacS256Key> = keystore
                    .get_tagged_hsm_key(LEGACY_HMAC_KEY)
                    .map_err(|ks_err| {
                        error!(?ks_err);
                        IdpError::KeyStore
                    })?;

                if let Some(legacy_hmac_key) = legacy_hmac_key {
                    info!("Using the HMAC key of an upstream Kanidm cache");
                    keystore
                        .insert_tagged_hsm_key(KUBIDM_HMAC_KEY, &legacy_hmac_key)
                        .map_err(|ks_err| {
                            error!(?ks_err);
                            IdpError::KeyStore
                        })?;
                    Some(legacy_hmac_key)
                } else {
                    None
                }
            }
        };

        let loadable_hmac_key = if let Some(loadable_hmac_key) = loadable_hmac_key {
            loadable_hmac_key
        } else {
            let loadable_hmac_key = tpm_ctx.hmac_s256_create(machine_key).map_err(|tpm_err| {
                error!(?tpm_err);
                IdpError::Tpm
            })?;

            keystore
                .insert_tagged_hsm_key(KUBIDM_HMAC_KEY, &loadable_hmac_key)
                .map_err(|ks_err| {
                    error!(?ks_err);
                    IdpError::KeyStore
                })?;

            loadable_hmac_key
        };

        let hmac_key = tpm_ctx
            .hmac_s256_load(machine_key, &loadable_hmac_key)
            .map_err(|tpm_err| {
                error!(?tpm_err);
                IdpError::Tpm
            })?;

        let crypto_policy = CryptoPolicy::minimum();

        let pam_allow_groups = config.pam_allowed_login_groups.iter().cloned().collect();

        let map_group = config
            .map_group
            .iter()
            .cloned()
            .map(|GroupMap { local, with }| (local, Id::Name(with)))
            .collect();

        let mut shared_uid: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for SharedUid { local, with } in config.allow_shared_uid.iter().cloned() {
            shared_uid.entry(local).or_default().insert(with);
        }

        // Set the api token if one is set
        if let Some(token) = config.service_account_token.clone() {
            client.set_token(token).await;
        };
        let bearer_token_set = config.service_account_token.is_some();

        Ok(KubidmProvider {
            inner: Mutex::new(KubidmProviderInternal {
                state: CacheState::OfflineNextCheck(now),
                started: Instant::now(),
                last_lost: None,
                request_timeout: Duration::from_secs(config.request_timeout),
                client,
                hmac_key,
                crypto_policy,
                pam_allow_groups,
                bearer_token_set,
            }),
            map_group,
            shared_uid,
        })
    }
}

impl From<UnixUserToken> for UserToken {
    fn from(value: UnixUserToken) -> UserToken {
        let UnixUserToken {
            name,
            spn,
            displayname,
            gidnumber,
            uuid,
            shell,
            groups,
            sshkeys,
            valid,
        } = value;

        let sshkeys = sshkeys.iter().map(|s| s.to_string()).collect();

        let groups = groups.into_iter().map(GroupToken::from).collect();

        UserToken {
            provider: ProviderOrigin::Kubidm,
            name,
            spn,
            uuid,
            gidnumber,
            displayname,
            shell,
            groups,
            sshkeys,
            valid,
            extra_keys: Default::default(),
        }
    }
}

impl From<UnixGroupToken> for GroupToken {
    fn from(value: UnixGroupToken) -> GroupToken {
        let UnixGroupToken {
            name,
            spn,
            uuid,
            gidnumber,
        } = value;

        GroupToken {
            provider: ProviderOrigin::Kubidm,
            name,
            spn,
            uuid,
            gidnumber,
            extra_keys: Default::default(),
        }
    }
}

impl UserToken {
    pub fn kubidm_update_cached_password(
        &mut self,
        crypto_policy: &CryptoPolicy,
        cred: &str,
        tpm: &mut BoxedDynTpm,
        hmac_key: &HmacS256Key,
    ) {
        let tpm_ctx: &mut dyn TpmHmacS256 = &mut **tpm;

        let pw = match Password::new_argon2id_hsm(crypto_policy, cred, tpm_ctx, hmac_key) {
            Ok(pw) => pw,
            Err(reason) => {
                // Clear cached pw.
                self.extra_keys.remove(KUBIDM_PWV1_KEY);
                self.extra_keys.remove(LEGACY_PWV1_KEY);
                warn!(
                    ?reason,
                    "unable to apply kdf to password, clearing cached password."
                );
                return;
            }
        };

        let pw_value = match serde_json::to_value(pw.to_dbpasswordv1()) {
            Ok(pw) => pw,
            Err(reason) => {
                // Clear cached pw.
                self.extra_keys.remove(KUBIDM_PWV1_KEY);
                self.extra_keys.remove(LEGACY_PWV1_KEY);
                warn!(
                    ?reason,
                    "unable to serialise credential, clearing cached password."
                );
                return;
            }
        };

        self.extra_keys.insert(KUBIDM_PWV1_KEY.into(), pw_value);
        // Superseded by the value above.
        self.extra_keys.remove(LEGACY_PWV1_KEY);
        debug!(spn = %self.spn, "Updated cached pw");
    }

    fn kubidm_forget_cached_password(&mut self) {
        self.extra_keys.remove(KUBIDM_PWV1_KEY);
        self.extra_keys.remove(LEGACY_PWV1_KEY);
    }

    /// Take the keys of the previous token of this account. Another account may have its name now.
    fn kubidm_keep_keys_of(&mut self, previous: &UserToken) {
        if self.uuid == previous.uuid {
            self.extra_keys = previous.extra_keys.clone();
        }
    }

    pub fn kubidm_has_offline_credentials(&self) -> bool {
        self.extra_keys.contains_key(KUBIDM_PWV1_KEY)
            || self.extra_keys.contains_key(LEGACY_PWV1_KEY)
    }

    pub fn kubidm_check_cached_password(
        &self,
        cred: &str,
        tpm: &mut BoxedDynTpm,
        hmac_key: &HmacS256Key,
    ) -> bool {
        let pw_value = match self
            .extra_keys
            .get(KUBIDM_PWV1_KEY)
            .or_else(|| self.extra_keys.get(LEGACY_PWV1_KEY))
        {
            Some(pw_value) => pw_value,
            None => {
                debug!(spn = %self.spn, "no cached pw available");
                return false;
            }
        };

        let dbpw = match serde_json::from_value::<DbPasswordV1>(pw_value.clone()) {
            Ok(dbpw) => dbpw,
            Err(reason) => {
                warn!(spn = %self.spn, ?reason, "unable to deserialise credential");
                return false;
            }
        };

        let pw = match Password::try_from(dbpw) {
            Ok(pw) => pw,
            Err(reason) => {
                warn!(spn = %self.spn, ?reason, "unable to process credential");
                return false;
            }
        };

        let tpm_ctx: &mut dyn TpmHmacS256 = &mut **tpm;

        pw.verify_ctx(cred, Some((tpm_ctx, hmac_key)))
            .unwrap_or_default()
    }
}

impl KubidmProviderInternal {
    #[instrument(level = "debug", skip_all)]
    async fn check_online(&mut self, tpm: &mut BoxedDynTpm, now: SystemTime) -> bool {
        match self.state {
            // Proceed
            CacheState::Online => true,
            CacheState::OfflineNextCheck(at_time) if now >= at_time => {
                self.attempt_online(tpm, now).await
            }
            CacheState::OfflineNextCheck(_) | CacheState::Offline => false,
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn check_online_right_meow(&mut self, tpm: &mut BoxedDynTpm, now: SystemTime) -> bool {
        match self.state {
            CacheState::Online => true,
            CacheState::OfflineNextCheck(_) => self.attempt_online(tpm, now).await,
            CacheState::Offline => false,
        }
    }

    /// Ask the server now if the next check is due. A valid token from the cache does not cause this
    /// check, so without it a sign-in after a restart would only use the cache.
    #[instrument(level = "debug", skip_all)]
    async fn check_online_for_sign_in(
        &mut self,
        can_proceed_offline: bool,
        tpm: &mut BoxedDynTpm,
        now: SystemTime,
    ) -> bool {
        let next_check = match self.state {
            CacheState::Online => return true,
            CacheState::Offline => return false,
            CacheState::OfflineNextCheck(at_time) => at_time,
        };

        let early_interval = early_check_interval(self.started.elapsed(), can_proceed_offline);
        let check_early = early_interval
            .is_some_and(|interval| self.last_lost.is_none_or(|at| at.elapsed() >= interval));

        if now < next_check && !check_early {
            return false;
        }

        // The check can be more than one request, but PAM does not wait much longer than for one.
        let request_timeout = self.request_timeout;
        match tokio::time::timeout(request_timeout, self.attempt_online(tpm, now)).await {
            Ok(online) => online,
            Err(_) => {
                warn!("The server is too slow, continuing without it");
                self.server_lost(now);
                false
            }
        }
    }

    /// The server can't be reached. Don't make everybody wait for it, and try again later.
    fn server_lost(&mut self, now: SystemTime) {
        self.last_lost = Some(Instant::now());
        self.state = CacheState::OfflineNextCheck(next_offline_check(now));
    }

    #[instrument(level = "debug", skip_all)]
    async fn attempt_online(&mut self, _tpm: &mut BoxedDynTpm, now: SystemTime) -> bool {
        let mut max_attempts = 3;
        while max_attempts > 0 {
            max_attempts -= 1;

            // If a bearer token is set, we don't want to do an auth flow and
            // remove that. Just do a whoami call, which will tell us the result.
            let check_online_result = if self.bearer_token_set {
                self.client.whoami().await.map(|_| ())
            } else {
                self.client.auth_anonymous().await
            };

            match check_online_result {
                Ok(_uat) => {
                    debug!("provider is now online");
                    self.state = CacheState::Online;
                    return true;
                }
                Err(ClientError::Http(StatusCode::UNAUTHORIZED, reason, opid)) => {
                    error!(?reason, ?opid, "Provider authentication returned unauthorized, {max_attempts} attempts remaining.");
                    // Provider needs to re-auth ASAP. We set this state value here
                    // so that if we exceed max attempts, the next caller knows to check
                    // online immediately.
                    self.state = CacheState::OfflineNextCheck(now);
                    // attempt again immediately!!!!
                    continue;
                }
                Err(err) => {
                    error!(?err, "Provider online failed");
                    self.server_lost(now);
                    return false;
                }
            }
        }
        warn!("Exceeded maximum number of attempts to bring provider online");
        return false;
    }
}

impl KubidmProviderInternal {
    /// The server has refused this password. Don't accept it offline later, and remember if the
    /// account has expired.
    ///
    /// Only a password that matches the cached one is forgotten. Otherwise anybody could take the
    /// offline access of somebody else away with a wrong password.
    async fn refused_by_server(
        &mut self,
        account_id: &str,
        token: &UserToken,
        cred: &str,
        tpm: &mut BoxedDynTpm,
    ) -> Result<AuthResult, IdpError> {
        let was_cached = token.kubidm_check_cached_password(cred, tpm, &self.hmac_key);

        let mut new_token = match self.client.idm_account_unix_token_get(account_id).await {
            Ok(server_token) => {
                let mut new_token = UserToken::from(server_token);
                new_token.kubidm_keep_keys_of(token);
                new_token
            }
            Err(err) => {
                // It has refused the password, that is all we know.
                debug!(?err, "unable to read the account after a refused password");
                token.clone()
            }
        };

        if was_cached {
            info!(spn = %token.spn, "The server has refused the cached password, forgetting it");
            new_token.kubidm_forget_cached_password();
        }

        if was_cached || new_token.valid != token.valid {
            Ok(AuthResult::DeniedUpdate { new_token })
        } else {
            Ok(AuthResult::Denied)
        }
    }
}

#[async_trait]
impl IdProvider for KubidmProvider {
    fn origin(&self) -> ProviderOrigin {
        ProviderOrigin::Kubidm
    }

    async fn attempt_online(&self, tpm: &mut BoxedDynTpm, now: SystemTime) -> bool {
        let mut inner = self.inner.lock().await;
        inner.check_online_right_meow(tpm, now).await
    }

    async fn check_online_for_sign_in(
        &self,
        can_proceed_offline: bool,
        tpm: &mut BoxedDynTpm,
        now: SystemTime,
    ) -> bool {
        let mut inner = self.inner.lock().await;
        inner
            .check_online_for_sign_in(can_proceed_offline, tpm, now)
            .await
    }

    async fn mark_next_check(&self, now: SystemTime) {
        let mut inner = self.inner.lock().await;
        inner.state = CacheState::OfflineNextCheck(now);
    }

    fn has_map_group(&self, local: &str) -> Option<&Id> {
        self.map_group.get(local)
    }

    fn has_shared_uid(&self, local: &str) -> Option<&BTreeSet<String>> {
        self.shared_uid.get(local)
    }

    async fn mark_offline(&self) {
        let mut inner = self.inner.lock().await;
        inner.state = CacheState::Offline;
    }

    #[instrument(level = "debug", skip_all, fields(id = ?id))]
    async fn unix_user_get(
        &self,
        id: &Id,
        token: Option<&UserToken>,
        tpm: &mut BoxedDynTpm,
        now: SystemTime,
    ) -> Result<UserTokenState, IdpError> {
        let mut inner = self.inner.lock().await;

        if !inner.check_online(tpm, now).await {
            // We are offline, return that we should use a cached token.
            return Ok(UserTokenState::UseCached);
        }

        // We are ONLINE, do the get.
        match inner
            .client
            .idm_account_unix_token_get(id.to_string().as_str())
            .await
        {
            Ok(tok) => {
                let mut ut = UserToken::from(tok);

                if let Some(previous_token) = token {
                    ut.kubidm_keep_keys_of(previous_token);
                }

                Ok(UserTokenState::Update(ut))
            }
            // Offline?
            Err(ClientError::Transport(err)) => {
                error!(?err, "transport error");
                inner.server_lost(now);
                Ok(UserTokenState::UseCached)
            }
            // Provider session error, need to re-auth
            Err(ClientError::Http(StatusCode::UNAUTHORIZED, reason, opid)) => {
                match reason {
                    Some(OperationError::NotAuthenticated) => warn!(
                        "session not authenticated - attempting reauthentication - eventid {}",
                        opid
                    ),
                    Some(OperationError::SessionExpired) => warn!(
                        "session expired - attempting reauthentication - eventid {}",
                        opid
                    ),
                    e => error!(
                        "authentication error {:?}, moving to offline - eventid {}",
                        e, opid
                    ),
                };
                // Provider needs to re-auth ASAP
                inner.state = CacheState::OfflineNextCheck(now);
                Ok(UserTokenState::UseCached)
            }
            // 404 / Removed.
            Err(ClientError::Http(
                StatusCode::BAD_REQUEST,
                Some(OperationError::NoMatchingEntries),
                opid,
            ))
            | Err(ClientError::Http(
                StatusCode::NOT_FOUND,
                Some(OperationError::NoMatchingEntries),
                opid,
            ))
            | Err(ClientError::Http(
                StatusCode::NOT_FOUND,
                Some(OperationError::MissingAttribute(_)),
                opid,
            ))
            | Err(ClientError::Http(
                StatusCode::NOT_FOUND,
                Some(OperationError::MissingClass(_)),
                opid,
            ))
            | Err(ClientError::Http(
                StatusCode::BAD_REQUEST,
                Some(OperationError::InvalidAccountState(_)),
                opid,
            )) => {
                debug!(
                    ?opid,
                    "entry has been removed or is no longer a valid posix account"
                );
                Ok(UserTokenState::NotFound)
            }
            // Something is really wrong? We did get a response though, so we are still online.
            Err(err) => {
                error!(?err, "client error");
                Err(IdpError::BadRequest)
            }
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn unix_user_online_auth_init(
        &self,
        _account_id: &str,
        _token: &UserToken,
        _tpm: &mut BoxedDynTpm,
        _shutdown_rx: &broadcast::Receiver<()>,
    ) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
        // Not sure that I need to do much here?
        Ok((AuthRequest::Password, AuthCredHandler::Password))
    }

    async fn unix_unknown_user_online_auth_init(
        &self,
        _account_id: &str,
        _tpm: &mut BoxedDynTpm,
        _shutdown_rx: &broadcast::Receiver<()>,
    ) -> Result<Option<(AuthRequest, AuthCredHandler)>, IdpError> {
        // We do not support unknown user auth.
        Ok(None)
    }

    #[instrument(level = "debug", skip_all)]
    async fn unix_user_online_auth_step(
        &self,
        account_id: &str,
        current_token: Option<&UserToken>,
        cred_handler: &mut AuthCredHandler,
        pam_next_req: PamAuthRequest,
        tpm: &mut BoxedDynTpm,
        _shutdown_rx: &broadcast::Receiver<()>,
    ) -> Result<AuthResult, IdpError> {
        match (cred_handler, pam_next_req) {
            (AuthCredHandler::Password, PamAuthRequest::Password { cred }) => {
                let mut inner = self.inner.lock().await;

                let auth_result = inner
                    .client
                    .idm_account_unix_cred_check(account_id, &cred)
                    .await;

                trace!(?auth_result);

                match auth_result {
                    Ok(UnixCredCheck::Success(n_tok)) => {
                        let mut new_token = UserToken::from(n_tok);

                        // Update any keys that may have been in the db in the current
                        // token.
                        if let Some(previous_token) = current_token {
                            new_token.kubidm_keep_keys_of(previous_token);
                        }

                        // Set any new keys that are relevant from this authentication
                        new_token.kubidm_update_cached_password(
                            &inner.crypto_policy,
                            cred.as_str(),
                            tpm,
                            &inner.hmac_key,
                        );

                        Ok(AuthResult::SuccessUpdate { new_token })
                    }
                    Ok(UnixCredCheck::Locked) => {
                        // Anybody can cause this with wrong passwords, and it can last until the
                        // end of the day. The password may be right, so keep what is cached.
                        warn!(%account_id, "The server did not check the password, because there were too many wrong ones for this account");
                        Ok(AuthResult::Denied)
                    }
                    Ok(UnixCredCheck::Refused) => {
                        // This can be a wrong password, no password or an expired account. The
                        // server does not say which. An older server also says this when it did not
                        // check the password, because there were too many wrong ones.
                        match current_token {
                            Some(token) => {
                                inner
                                    .refused_by_server(account_id, token, cred.as_str(), tpm)
                                    .await
                            }
                            None => Ok(AuthResult::Denied),
                        }
                    }
                    Err(ClientError::Transport(err)) => {
                        error!(?err, "A client transport error occurred.");
                        // The resolver can now continue with the cached credentials, and the next
                        // authentication does not wait for the server again.
                        inner.server_lost(SystemTime::now());
                        Err(IdpError::Transport)
                    }
                    Err(ClientError::Http(StatusCode::UNAUTHORIZED, reason, opid)) => {
                        match reason {
                            Some(OperationError::NotAuthenticated) => warn!(
                                "session not authenticated - attempting reauthentication - eventid {}",
                                opid
                            ),
                            Some(OperationError::SessionExpired) => warn!(
                                "session expired - attempting reauthentication - eventid {}",
                                opid
                            ),
                            e => error!(
                                "authentication error {:?}, moving to offline - eventid {}",
                                e, opid
                            ),
                        };
                        Err(IdpError::ProviderUnauthorised)
                    }
                    Err(ClientError::Http(
                        StatusCode::BAD_REQUEST,
                        Some(OperationError::NoMatchingEntries),
                        opid,
                    ))
                    | Err(ClientError::Http(
                        StatusCode::NOT_FOUND,
                        Some(OperationError::NoMatchingEntries),
                        opid,
                    ))
                    | Err(ClientError::Http(
                        StatusCode::NOT_FOUND,
                        Some(OperationError::MissingAttribute(_)),
                        opid,
                    ))
                    | Err(ClientError::Http(
                        StatusCode::NOT_FOUND,
                        Some(OperationError::MissingClass(_)),
                        opid,
                    ))
                    | Err(ClientError::Http(
                        StatusCode::BAD_REQUEST,
                        Some(OperationError::InvalidAccountState(_)),
                        opid,
                    )) => {
                        error!(
                            "unknown account or is not a valid posix account - eventid {}",
                            opid
                        );
                        Err(IdpError::NotFound)
                    }
                    Err(err) => {
                        error!(?err, "client error");
                        // Some other unknown processing error?
                        Err(IdpError::BadRequest)
                    }
                }
            }
            (
                AuthCredHandler::DeviceAuthorizationGrant,
                PamAuthRequest::DeviceAuthorizationGrant { .. },
            ) => {
                error!("DeviceAuthorizationGrant not implemented!");
                Err(IdpError::BadRequest)
            }
            _ => {
                error!("invalid authentication request state");
                Err(IdpError::BadRequest)
            }
        }
    }

    async fn unix_user_can_offline_auth(&self, token: &UserToken) -> bool {
        token.kubidm_has_offline_credentials()
    }

    async fn unix_user_offline_auth_init(
        &self,
        token: &UserToken,
    ) -> Result<(AuthRequest, AuthCredHandler), IdpError> {
        if token.kubidm_has_offline_credentials() {
            Ok((AuthRequest::Password, AuthCredHandler::Password))
        } else {
            Err(IdpError::NoOfflineCredentials)
        }
    }

    async fn unix_user_offline_auth_step(
        &self,
        current_token: Option<&UserToken>,
        session_token: &UserToken,
        cred_handler: &mut AuthCredHandler,
        pam_next_req: PamAuthRequest,
        tpm: &mut BoxedDynTpm,
    ) -> Result<AuthResult, IdpError> {
        match (cred_handler, pam_next_req) {
            (AuthCredHandler::Password, PamAuthRequest::Password { cred }) => {
                let inner = self.inner.lock().await;

                // Ensure we have either the latest token, or if none, at least the session token. The
                // server may have refused the password or the account since the session started.
                let token = current_token.unwrap_or(session_token);

                if !token.valid {
                    info!(spn = %token.spn, "The account was expired when the server was last seen");
                    Ok(AuthResult::Denied)
                } else if token.kubidm_check_cached_password(cred.as_str(), tpm, &inner.hmac_key) {
                    Ok(AuthResult::SuccessUpdate {
                        new_token: token.clone(),
                    })
                } else {
                    Ok(AuthResult::Denied)
                }
            }
            (
                AuthCredHandler::DeviceAuthorizationGrant,
                PamAuthRequest::DeviceAuthorizationGrant { .. },
            ) => {
                error!("DeviceAuthorizationGrant not implemented!");
                Err(IdpError::BadRequest)
            }
            _ => {
                error!("invalid authentication request state");
                Err(IdpError::BadRequest)
            }
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn unix_group_get(
        &self,
        id: &Id,
        tpm: &mut BoxedDynTpm,
        now: SystemTime,
    ) -> Result<GroupTokenState, IdpError> {
        let mut inner = self.inner.lock().await;

        if !inner.check_online(tpm, now).await {
            // We are offline, return that we should use a cached token.
            return Ok(GroupTokenState::UseCached);
        }

        match inner
            .client
            .idm_group_unix_token_get(id.to_string().as_str())
            .await
        {
            Ok(tok) => {
                let gt = GroupToken::from(tok);
                Ok(GroupTokenState::Update(gt))
            }
            // Offline?
            Err(ClientError::Transport(err)) => {
                error!(?err, "transport error");
                inner.server_lost(now);
                Ok(GroupTokenState::UseCached)
            }
            // Provider session error, need to re-auth
            Err(ClientError::Http(StatusCode::UNAUTHORIZED, reason, opid)) => {
                match reason {
                    Some(OperationError::NotAuthenticated) => warn!(
                        "session not authenticated - attempting reauthentication - eventid {}",
                        opid
                    ),
                    Some(OperationError::SessionExpired) => warn!(
                        "session expired - attempting reauthentication - eventid {}",
                        opid
                    ),
                    e => error!(
                        "authentication error {:?}, moving to offline - eventid {}",
                        e, opid
                    ),
                };
                inner.server_lost(now);
                Ok(GroupTokenState::UseCached)
            }
            // 404 / Removed.
            Err(ClientError::Http(
                StatusCode::BAD_REQUEST,
                Some(OperationError::NoMatchingEntries),
                opid,
            ))
            | Err(ClientError::Http(
                StatusCode::NOT_FOUND,
                Some(OperationError::NoMatchingEntries),
                opid,
            ))
            | Err(ClientError::Http(
                StatusCode::NOT_FOUND,
                Some(OperationError::MissingAttribute(_)),
                opid,
            ))
            | Err(ClientError::Http(
                StatusCode::NOT_FOUND,
                Some(OperationError::MissingClass(_)),
                opid,
            ))
            | Err(ClientError::Http(
                StatusCode::BAD_REQUEST,
                Some(OperationError::InvalidAccountState(_)),
                opid,
            )) => {
                debug!(
                    ?opid,
                    "entry has been removed or is no longer a valid posix account"
                );
                Ok(GroupTokenState::NotFound)
            }
            // Something is really wrong? We did get a response though, so we are still online.
            Err(err) => {
                error!(?err, "client error");
                Err(IdpError::BadRequest)
            }
        }
    }

    async fn unix_user_authorise(&self, token: &UserToken) -> Result<Option<bool>, IdpError> {
        let inner = self.inner.lock().await;

        if inner.pam_allow_groups.is_empty() {
            // can't allow anything if the group list is zero...
            warn!("NO USERS CAN LOGIN TO THIS SYSTEM! There are no `pam_allowed_login_groups` in configuration!");
            Ok(Some(false))
        } else {
            let user_set: BTreeSet<_> = token
                .groups
                .iter()
                .flat_map(|g| [g.name.clone(), g.uuid.hyphenated().to_string()])
                .collect();

            debug!(
                "Checking if user is in allowed groups ({:?}) -> {:?}",
                inner.pam_allow_groups, user_set,
            );
            let intersection_count = user_set.intersection(&inner.pam_allow_groups).count();
            debug!("Number of intersecting groups: {}", intersection_count);
            debug!("User token is valid: {}", token.valid);

            if intersection_count == 0 && token.valid {
                warn!("The user {} authenticated successfully but is NOT a member of a group defined in `pam_allowed_login_groups`. They have been denied access to this system.", token.spn);
            }

            Ok(Some(intersection_count > 0 && token.valid))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        early_check_interval, KubidmProvider, UserToken, KUBIDM_HMAC_KEY, KUBIDM_PWV1_KEY,
        LEGACY_HMAC_KEY, LEGACY_PWV1_KEY, REQUIRED_CHECK_INTERVAL, START_CHECK_INTERVAL,
        START_PERIOD,
    };
    use crate::{
        db::{Cache, CacheWriteTxn, Db, KeyStoreTxn},
        idprovider::interface::ProviderOrigin,
    };
    use kanidm_hsm_crypto::{
        provider::{BoxedDynTpm, SoftTpm, Tpm},
        structures::LoadableHmacS256Key,
        AuthValue,
    };
    use kubidm_client::KubidmClientBuilder;
    use kubidm_lib_crypto::CryptoPolicy;
    use sparkle_unix_common::unix_config::KubidmConfig;
    use std::time::{Duration, SystemTime};
    use uuid::Uuid;

    #[test]
    fn test_early_check_interval() {
        for can_proceed_offline in [true, false] {
            assert_eq!(
                early_check_interval(Duration::ZERO, can_proceed_offline),
                Some(START_CHECK_INTERVAL)
            );
        }
        assert_eq!(early_check_interval(START_PERIOD, true), None);
        assert_eq!(
            early_check_interval(START_PERIOD, false),
            Some(REQUIRED_CHECK_INTERVAL)
        );
    }

    fn test_token() -> UserToken {
        UserToken {
            provider: ProviderOrigin::Kubidm,
            name: "testaccount1".to_string(),
            spn: "testaccount1@example.com".to_string(),
            uuid: Uuid::new_v4(),
            gidnumber: 20000,
            displayname: "Test Account".to_string(),
            shell: None,
            groups: Vec::new(),
            sshkeys: Vec::new(),
            valid: true,
            extra_keys: Default::default(),
        }
    }

    #[test]
    fn test_cached_password_from_upstream_kanidm_cache() {
        let mut tpm = BoxedDynTpm::new(SoftTpm::default());
        let auth_value = AuthValue::ephemeral().expect("auth value");
        let loadable_machine_key = tpm
            .root_storage_key_create(&auth_value)
            .expect("machine key");
        let machine_key = tpm
            .root_storage_key_load(&auth_value, &loadable_machine_key)
            .expect("load machine key");
        let loadable_hmac_key = tpm.hmac_s256_create(&machine_key).expect("hmac key");
        let hmac_key = tpm
            .hmac_s256_load(&machine_key, &loadable_hmac_key)
            .expect("load hmac key");
        let crypto_policy = CryptoPolicy::minimum();

        // Simulate a token cached by upstream Kanidm: the password is stored under
        // the upstream key name.
        let mut token = test_token();
        token.kubidm_update_cached_password(&crypto_policy, "password", &mut tpm, &hmac_key);
        let pw = token
            .extra_keys
            .remove(KUBIDM_PWV1_KEY)
            .expect("cached password");
        token.extra_keys.insert(LEGACY_PWV1_KEY.into(), pw);

        assert!(token.kubidm_has_offline_credentials());
        assert!(token.kubidm_check_cached_password("password", &mut tpm, &hmac_key));
        assert!(!token.kubidm_check_cached_password("wrong", &mut tpm, &hmac_key));

        // Refreshing the cached password migrates it to the Kubidm key name.
        token.kubidm_update_cached_password(&crypto_policy, "password2", &mut tpm, &hmac_key);
        assert!(token.extra_keys.contains_key(KUBIDM_PWV1_KEY));
        assert!(!token.extra_keys.contains_key(LEGACY_PWV1_KEY));
        assert!(token.kubidm_check_cached_password("password2", &mut tpm, &hmac_key));
        assert!(!token.kubidm_check_cached_password("password", &mut tpm, &hmac_key));
    }

    #[tokio::test]
    async fn test_hmac_key_from_upstream_kanidm_cache() {
        let db = Db::new("").expect("in memory db");
        let mut dbtxn = db.write().await;
        dbtxn.migrate().expect("migrate");

        let mut tpm = BoxedDynTpm::new(SoftTpm::default());
        let auth_value = AuthValue::ephemeral().expect("auth value");
        let loadable_machine_key = tpm
            .root_storage_key_create(&auth_value)
            .expect("machine key");
        let machine_key = tpm
            .root_storage_key_load(&auth_value, &loadable_machine_key)
            .expect("load machine key");

        // The HMAC key an upstream Kanidm unixd stored in its cache.
        let legacy_hmac_key = tpm.hmac_s256_create(&machine_key).expect("hmac key");
        let mut keystore: KeyStoreTxn = (&mut dbtxn).into();
        keystore
            .insert_tagged_hsm_key(LEGACY_HMAC_KEY, &legacy_hmac_key)
            .expect("insert legacy key");

        let client = KubidmClientBuilder::new()
            .address("https://idm.example.com".to_string())
            .build()
            .expect("client");
        let config = KubidmConfig {
            conn_timeout: 1,
            request_timeout: 1,
            pam_allowed_login_groups: vec![],
            map_group: vec![],
            allow_shared_uid: vec![],
            service_account_token: None,
        };

        KubidmProvider::new(
            client,
            &config,
            SystemTime::now(),
            &mut keystore,
            &mut tpm,
            &machine_key,
        )
        .await
        .expect("provider");

        // The upstream key was adopted rather than replaced, so passwords cached by
        // upstream Kanidm still verify.
        let adopted: Option<LoadableHmacS256Key> = keystore
            .get_tagged_hsm_key(KUBIDM_HMAC_KEY)
            .expect("get key");
        let adopted = serde_json::to_value(adopted.expect("adopted key")).expect("serialise");
        assert_eq!(
            adopted,
            serde_json::to_value(&legacy_hmac_key).expect("serialise")
        );
    }

    #[test]
    fn test_upstream_kanidm_token_deserialises() {
        // A token as written by upstream Kanidm's unixd into its cache db.
        let upstream = serde_json::json!({
            "provider": "Kanidm",
            "name": "testaccount1",
            "spn": "testaccount1@example.com",
            "uuid": "00000000-0000-0000-0000-000000000001",
            "gidnumber": 20000,
            "displayname": "Test Account",
            "shell": "/bin/sh",
            "groups": [{
                "provider": "Kanidm",
                "name": "testgroup1",
                "spn": "testgroup1@example.com",
                "uuid": "00000000-0000-0000-0000-000000000002",
                "gidnumber": 20001
            }],
            "sshkeys": [],
            "valid": true,
            "kanidm-pw-v1": {"ARGON2ID": {"m": 1, "t": 1, "p": 1, "v": 19, "s": "", "k": ""}}
        });
        let token: UserToken = serde_json::from_value(upstream).expect("upstream token");
        assert_eq!(token.provider, ProviderOrigin::Kubidm);
        assert_eq!(token.groups[0].provider, ProviderOrigin::Kubidm);
        assert!(token.kubidm_has_offline_credentials());

        // Tokens written by earlier Kubidm releases are also accepted.
        let kubidm: ProviderOrigin =
            serde_json::from_value(serde_json::json!("Kubidm")).expect("kubidm origin");
        assert_eq!(kubidm, ProviderOrigin::Kubidm);

        // And the upstream format is what is written, so a cache stays readable by
        // upstream Kanidm too.
        let value = serde_json::to_value(&token).expect("serialise");
        assert_eq!(value["provider"], "Kanidm");
        assert!(value.get("kanidm-pw-v1").is_some());
    }
}
