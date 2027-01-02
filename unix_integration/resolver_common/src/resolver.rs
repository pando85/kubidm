// use async_trait::async_trait;
use crate::idprovider::interface::{
    AuthCredHandler,
    AuthRequest,
    AuthResult,
    GroupToken,
    GroupTokenState,
    Id,
    IdProvider,
    IdpError,
    ProviderOrigin,
    // KeyStore,
    UserToken,
    UserTokenState,
};
use crate::{
    db::{Cache, CacheReadTxn, CacheWriteTxn, Db},
    errors::Error,
    idprovider::system::{
        LocalGid, LocalNames, SystemAuthResult, SystemProvider, SystemProviderAuthInit,
        SystemProviderSession,
    },
    offline_limit::OfflineLimit,
};
use hashbrown::HashMap;
use kanidm_hsm_crypto::provider::BoxedDynTpm;
use kubidm_lib_file_permissions::diagnose_path;
use lru::LruCache;
use sparkle_unix_common::{
    constants::{
        DEFAULT_CACHE_TIMEOUT_JITTER_MS, DEFAULT_CACHE_TIMEOUT_MAXIMUM,
        DEFAULT_CACHE_TIMEOUT_MINIMUM, DEFAULT_SHELL_SEARCH_PATHS, SYSTEM_SHADOW_PATH,
    },
    unix_config::{HomeAttr, UidAttr},
    unix_passwd::{EtcDb, EtcGroup, EtcShadow, EtcUser},
    unix_proto::{
        HomeDirectoryInfo, NssGroup, NssUser, PamAuthRequest, PamAuthResponse, PamServiceInfo,
        ProviderStatus,
    },
};
use std::{
    fmt::Display,
    num::NonZeroUsize,
    ops::DerefMut,
    path::{Path, PathBuf},
    string::ToString,
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use time::OffsetDateTime;
use tokio::sync::{broadcast, mpsc, Mutex};
use uuid::Uuid;

const NXCACHE_SIZE: NonZeroUsize =
    NonZeroUsize::new(256).expect("Invalid NXCACHE constant at compile time");
// Can sometimes have duplicates, so it can be a bit longer.
const ASYNC_REFRESH_QUEUE: usize = 128;

/// The first uid and gid that the server gives to accounts and groups by itself. Nothing else uses this range, see
/// "GID Number Generation" in the book.
const AUTOMATIC_ID_MIN: u32 = 0x7000_0000;

// A refused account or group is looked up many times during one sign-in.
const REFUSED_WARN_SIZE: NonZeroUsize =
    NonZeroUsize::new(64).expect("Invalid REFUSED_WARN_SIZE constant at compile time");
const REFUSED_WARN_INTERVAL: Duration = Duration::from_secs(60);

pub enum AuthSession {
    Online {
        client: Arc<dyn IdProvider + Sync + Send>,
        account_id: String,
        id: Id,
        cred_handler: AuthCredHandler,
        /// Where the person signs in, to limit wrong passwords while offline.
        source: String,
        /// Some authentication operations may need to spawn background tasks. These tasks need
        /// to know when to stop as the caller has disconnected. This receiver allows that, so
        /// that tasks which .resubscribe() to this channel can then select! on it and be notified
        /// when they need to stop.
        shutdown_rx: broadcast::Receiver<()>,
    },
    Offline {
        account_id: String,
        id: Id,
        client: Arc<dyn IdProvider + Sync + Send>,
        session_token: Box<UserToken>,
        cred_handler: AuthCredHandler,
        source: String,
    },
    System {
        account_id: String,
        id: Id,
        cred_handler: AuthCredHandler,
    },
    Success,
    Denied,
}

impl AuthSession {
    pub fn is_complete(&self) -> bool {
        match &self {
            Self::Success | Self::Denied => true,
            Self::Online { .. } | Self::Offline { .. } | Self::System { .. } => false,
        }
    }
}

fn warn_shadow_missing(account_id: &str) {
    warn!(?account_id, "The password of this local account is left to pam_kubidm or pam_unix, because kubidm-unixd-tasks has not sent the current {SYSTEM_SHADOW_PATH}, or it can't be examined. If this stays, check that kubidm-unixd-tasks is running.");
}

#[derive(Debug, PartialEq)]
/// The expiration state of a cache item
enum ExpiryState {
    /// The item is valid
    Valid,
    /// The item is valid, but approaching it's expiry so a background/async refresh should be
    /// performed.
    ValidRefresh,
    /// The item is expired and needs refresh before we can proceed
    Expired,
}

pub struct Resolver {
    // Generic / modular types.
    db: Db,
    hsm: Mutex<BoxedDynTpm>,

    // A local passwd/shadow resolver.
    system_provider: Arc<SystemProvider>,

    // client: Box<dyn IdProvider + Sync + Send>,
    client_ids: HashMap<ProviderOrigin, Arc<dyn IdProvider + Sync + Send>>,

    // A set of remote resolvers, ordered by priority.
    clients: Vec<Arc<dyn IdProvider + Sync + Send>>,

    // The id of the primary-provider which may use name over spn.
    primary_origin: ProviderOrigin,

    timeout_seconds: u64,
    async_refresh_seconds: u64,
    default_shell: String,
    home_prefix: PathBuf,
    home_attr: HomeAttr,
    home_alias: Option<HomeAttr>,
    uid_attr_map: UidAttr,
    gid_attr_map: UidAttr,
    nxcache: Mutex<LruCache<Id, SystemTime>>,
    /// Until when the log does not say again that an account or a group is refused.
    refused_warned: Mutex<LruCache<(&'static str, Uuid), SystemTime>>,
    offline_limit: Mutex<OfflineLimit>,
    async_refresh_tx: mpsc::Sender<Id>,
}

impl Display for Id {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&match self {
            Id::Name(s) => s.to_string(),
            Id::Gid(g) => g.to_string(),
        })
    }
}

impl Resolver {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        db: Db,
        system_provider: Arc<SystemProvider>,
        clients: Vec<Arc<dyn IdProvider + Sync + Send>>,
        hsm: BoxedDynTpm,
        timeout_seconds: u64,
        default_shell: String,
        home_prefix: PathBuf,
        home_attr: HomeAttr,
        home_alias: Option<HomeAttr>,
        uid_attr_map: UidAttr,
        gid_attr_map: UidAttr,
    ) -> Result<(Self, mpsc::Receiver<Id>), Error> {
        let hsm = Mutex::new(hsm);

        let primary_origin = clients.first().map(|c| c.origin()).unwrap_or_default();

        let client_ids: HashMap<_, _> = clients
            .iter()
            .map(|provider| (provider.origin(), provider.clone()))
            .collect();

        let (async_refresh_tx, async_refresh_rx) = mpsc::channel(ASYNC_REFRESH_QUEUE);

        // How many seconds before expiry should we be refreshing an entry.
        // We want to balance this - we don't want too many refreshes, but we
        // also need to account for long cache times and ensuring that we are checking
        // account validity in the background.

        let timeout_seconds =
            timeout_seconds.clamp(DEFAULT_CACHE_TIMEOUT_MINIMUM, DEFAULT_CACHE_TIMEOUT_MAXIMUM);
        let async_refresh_seconds = (timeout_seconds / 3) * 2;

        // We assume we are offline at start up, and we mark the next "online check" as
        // being valid from "now".
        Ok((
            Resolver {
                db,
                hsm,
                system_provider,
                clients,
                primary_origin,
                client_ids,
                timeout_seconds,
                async_refresh_seconds,
                default_shell,
                home_prefix,
                home_attr,
                home_alias,
                uid_attr_map,
                gid_attr_map,
                nxcache: Mutex::new(LruCache::new(NXCACHE_SIZE)),
                refused_warned: Mutex::new(LruCache::new(REFUSED_WARN_SIZE)),
                offline_limit: Default::default(),
                async_refresh_tx,
            },
            async_refresh_rx,
        ))
    }

    async fn hsm_lock<T>(&self, _dbtxn: &mut T) -> tokio::sync::MutexGuard<'_, BoxedDynTpm>
    where
        T: CacheWriteTxn,
    {
        self.hsm.lock().await
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn mark_next_check_now(&self, now: SystemTime) {
        for c in self.clients.iter() {
            c.mark_next_check(now).await;
        }
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn mark_offline(&self) {
        for c in self.clients.iter() {
            c.mark_offline().await;
        }
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn clear_cache(&self) -> Result<(), Error> {
        let mut dbtxn = self.db.write().await;
        let mut nxcache_txn = self.nxcache.lock().await;
        nxcache_txn.clear();
        dbtxn.clear().and_then(|_| dbtxn.commit())
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn invalidate(&self) -> Result<(), Error> {
        let mut dbtxn = self.db.write().await;
        let mut nxcache_txn = self.nxcache.lock().await;
        nxcache_txn.clear();
        dbtxn.invalidate().and_then(|_| dbtxn.commit())
    }

    #[instrument(level = "debug", skip_all)]
    async fn get_cached_usertokens(&self) -> Result<Vec<UserToken>, Error> {
        let mut dbtxn = self.db.read().await;
        dbtxn.get_accounts()
    }

    #[instrument(level = "debug", skip_all)]
    async fn get_cached_grouptokens<T>(&self, dbtxn: &mut T) -> Result<Vec<GroupToken>, Error>
    where
        T: CacheReadTxn,
    {
        dbtxn.get_groups()
    }

    #[instrument(level = "debug", skip_all)]
    async fn set_nxcache(&self, id: &Id) {
        let mut nxcache_txn = self.nxcache.lock().await;
        // To try and prevent too many requests occuring all at the same time, we subtract a small
        // amount of "jitter" from expiry values so that we space out refreshes.
        let jitter = rand::random_range(0..DEFAULT_CACHE_TIMEOUT_JITTER_MS);
        let ex_time = SystemTime::now() + Duration::from_secs(self.timeout_seconds)
            - Duration::from_millis(jitter);
        nxcache_txn.put(id.clone(), ex_time);
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn check_nxcache(&self, id: &Id) -> Option<SystemTime> {
        let mut nxcache_txn = self.nxcache.lock().await;
        nxcache_txn.get(id).copied()
    }

    /// Load what the tasks daemon has read from the files of this host.
    #[instrument(level = "info", skip_all)]
    pub async fn reload_etc_db(&self, etc_db: EtcDb) {
        self.system_provider.reload(etc_db).await
    }

    /// Load local accounts that come from no file.
    pub async fn reload_system_identities(
        &self,
        users: Vec<EtcUser>,
        shadow: Vec<EtcShadow>,
        groups: Vec<EtcGroup>,
    ) {
        self.reload_etc_db(EtcDb {
            users,
            shadow,
            groups,
            shadow_stamp: None,
        })
        .await
    }

    #[instrument(level = "debug", skip_all)]
    async fn get_cached_usertoken<T>(
        &self,
        dbtxn: &mut T,
        account_id: &Id,
        current_time: SystemTime,
    ) -> Result<(ExpiryState, Option<UserToken>), Error>
    where
        T: CacheReadTxn,
    {
        // Is it in the nxcache?
        if let Some(ex_time) = self.check_nxcache(account_id).await {
            if current_time >= ex_time {
                // It's in the LRU, but we are past the expiry so
                // lets attempt a refresh.
                return Ok((ExpiryState::ValidRefresh, None));
            } else {
                // It's in the LRU and still valid, so return that
                // no check is needed.
                return Ok((ExpiryState::Valid, None));
            }
        }

        // Account_id could be:
        //  * gidnumber
        //  * name
        //  * spn
        //  * uuid
        //  Attempt to search these in the db.
        let r = dbtxn.get_account(account_id).inspect_err(|err| {
            debug!(?err, "get_cached_usertoken");
        })?;

        match r {
            Some((ut, ex)) => {
                // Are we expired?
                let ex_time = SystemTime::UNIX_EPOCH + Duration::from_secs(ex);

                // Should we async refresh?
                let async_ref_time = if ex > self.async_refresh_seconds {
                    SystemTime::UNIX_EPOCH + Duration::from_secs(ex - self.async_refresh_seconds)
                } else {
                    ex_time
                };

                if current_time >= ex_time {
                    Ok((ExpiryState::Expired, Some(ut)))
                } else if current_time >= async_ref_time {
                    Ok((ExpiryState::ValidRefresh, Some(ut)))
                } else {
                    Ok((ExpiryState::Valid, Some(ut)))
                }
            }
            None => {
                // it wasn't in the DB, and it wasn't in the nxcache.
                Ok((ExpiryState::Expired, None))
            }
        } // end match r
    }

    #[instrument(level = "debug", skip_all)]
    async fn get_cached_grouptoken<T>(
        &self,
        dbtxn: &mut T,
        grp_id: &Id,
    ) -> Result<(bool, Option<GroupToken>), Error>
    where
        T: CacheReadTxn,
    {
        let current_time = SystemTime::now();
        // Is it in the nxcache?
        if let Some(ex_time) = self.check_nxcache(grp_id).await {
            if current_time >= ex_time {
                // It's in the LRU, but we are past the expiry so
                // lets attempt a refresh.
                return Ok((true, None));
            } else {
                // It's in the LRU and still valid, so return that
                // no check is needed.
                return Ok((false, None));
            }
        }
        // grp_id could be:
        //  * gidnumber
        //  * name
        //  * spn
        //  * uuid
        //  Attempt to search these in the db.
        let r = dbtxn.get_group(grp_id).inspect_err(|err| {
            debug!(?err, "get_cached_grouptoken");
        })?;

        match r {
            Some((ut, ex)) => {
                // Are we expired?
                let offset = Duration::from_secs(ex);
                let ex_time = SystemTime::UNIX_EPOCH + offset;

                if current_time >= ex_time {
                    Ok((true, Some(ut)))
                } else {
                    Ok((false, Some(ut)))
                }
            }
            None => {
                // it wasn't in the DB, and it wasn't in the nxcache.
                Ok((true, None))
            }
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn set_cache_usertoken<T>(&self, mut dbtxn: T, token: &mut UserToken) -> Result<(), Error>
    where
        T: CacheWriteTxn,
    {
        // Set an expiry
        // To try and prevent too many requests occuring all at the same time, we subtract a small
        // amount of "jitter" from expiry values so that we space out refreshes.
        let jitter = rand::random_range(0..DEFAULT_CACHE_TIMEOUT_JITTER_MS);
        let ex_time = SystemTime::now() + Duration::from_secs(self.timeout_seconds)
            - Duration::from_millis(jitter);
        let offset = ex_time
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|err| {
                error!(
                    ?err,
                    "Time conversion error - cache expiry time became less than epoch?",
                );
                Error::TimeConversion
            })?;

        // Check if requested `shell` exists on the system, else use `default_shell`
        let maybe_shell = token.shell.as_ref().map(PathBuf::from);

        let requested_shell_exists = if let Some(shell_path) = maybe_shell.as_ref() {
            // Does the shell path as configured exist?
            //
            // Canonicalisation fails in two cases per https://doc.rust-lang.org/std/fs/fn.canonicalize.html#errors
            //
            // * Path does not exist
            // * An intermediate element of the path is a file (not a directory/link).
            //
            let mut exists = shell_path
                .canonicalize()
                .map_err(|err| {
                    warn!(
                        ?err,
                        path = ?shell_path.display(),
                        "Failed to canonicalise shell path",
                    );
                })
                .is_ok();

            if !exists {
                // Does the shell binary exist in a search path that is configured?
                if let Some(shell_binary_name) = shell_path.file_name() {
                    for search_path in DEFAULT_SHELL_SEARCH_PATHS {
                        //
                        let shell_path = Path::new(search_path).join(shell_binary_name);
                        if shell_path.exists() {
                            // Okay, the binary name exists but in an alternate path. This can
                            // commonly occur with freebsd where the shell may be installed
                            // in /usr/local/bin instead of /bin.
                            //
                            // This could also occur if the user configured the shell as "zsh"
                            // rather than an absolute path.
                            let Some(shell_path_utf8) = shell_path.to_str().map(String::from)
                            else {
                                warn!("Configured shell \"{}\" for {} was found but the complete path is not valid utf-8 and can not be used.",
                                        shell_binary_name.to_string_lossy(), token.name);
                                continue;
                            };

                            // Update the path
                            token.shell = Some(shell_path_utf8);
                            // We exist
                            exists = true;
                            // No need to loop any more
                            break;
                        }
                    }
                }
            }

            if !exists {
                warn!(
                        "Configured shell \"{}\" for {} is not present on this system. Check `/etc/shells` for valid shell options.",
                        shell_path.display(), token.name
                    );
                let diag = diagnose_path(shell_path.as_ref());
                info!(%diag);
            }

            exists
        } else {
            info!("User has not specified a shell, using default");
            false
        };

        if !requested_shell_exists {
            token.shell = Some(self.default_shell.clone())
        }

        token
            .groups
            .iter()
            // We need to add the groups first
            .try_for_each(|g| dbtxn.update_group(g, offset.as_secs()))
            .and_then(|_|
                // So that when we add the account it can make the relationships.
                dbtxn
                    .update_account(token, offset.as_secs()))
            .and_then(|_| dbtxn.commit())
    }

    #[instrument(level = "debug", skip_all)]
    async fn delete_cache_usertoken<T>(&self, mut dbtxn: T, a_uuid: Uuid) -> Result<(), Error>
    where
        T: CacheWriteTxn,
    {
        dbtxn.delete_account(a_uuid).and_then(|_| dbtxn.commit())
    }

    #[instrument(level = "debug", skip_all)]
    async fn set_cache_grouptoken<T>(&self, dbtxn: &mut T, token: &GroupToken) -> Result<(), Error>
    where
        T: CacheWriteTxn,
    {
        // Set an expiry
        let ex_time = SystemTime::now() + Duration::from_secs(self.timeout_seconds);
        let offset = ex_time
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|err| {
                error!(?err, "time conversion error - ex_time less than epoch?");
                Error::TimeConversion
            })?;

        dbtxn.update_group(token, offset.as_secs())
    }

    #[instrument(level = "debug", skip_all)]
    async fn delete_cache_grouptoken<T>(&self, dbtxn: &mut T, g_uuid: Uuid) -> Result<(), Error>
    where
        T: CacheWriteTxn,
    {
        dbtxn.delete_group(g_uuid)
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn refresh_usertoken(
        &self,
        account_id: &Id,
        current_time: SystemTime,
    ) -> Result<Option<UserToken>, Error> {
        let mut dbtxn = self.db.write().await;
        let mut hsm_lock = self.hsm_lock(&mut dbtxn).await;

        // We need to re-acquire the token now behind the hsmlock - this is so that
        // we know that as we write the updated token, we know that no one else has
        // written to this token, since we are now the only task that is allowed
        // to be in a write phase.
        let token = self
            .get_cached_usertoken(&mut dbtxn, account_id, current_time)
            .await
            .map(|(_expired, option_token)| option_token)
            .inspect_err(|err| {
                debug!(?err, "get_usertoken error");
            })?;

        let user_get_result = if let Some(tok) = token.as_ref() {
            // Re-use the provider that the token is from.
            match self.client_ids.get(&tok.provider) {
                Some(client) => {
                    client
                        .unix_user_get(
                            account_id,
                            token.as_ref(),
                            hsm_lock.deref_mut(),
                            current_time,
                        )
                        .await
                }
                None => {
                    error!(provider = ?tok.provider, "Token was resolved by a provider that no longer appears to be present.");

                    // We don't want to use a token from a former provider, we want it refreshed,
                    // so lets indicate that we didn't find the token. If we return useCcahed like
                    // we did previously, we'd never clear and reset this token since we'd never
                    // locate it's provider.
                    Ok(UserTokenState::NotFound)
                }
            }
        } else {
            // We've never seen it before, so iterate over the providers in priority order.
            'search: {
                for client in self.clients.iter() {
                    match client
                        .unix_user_get(
                            account_id,
                            token.as_ref(),
                            hsm_lock.deref_mut(),
                            current_time,
                        )
                        .await
                    {
                        // Ignore this one.
                        Ok(UserTokenState::NotFound) => {}
                        result => break 'search result,
                    }
                }
                break 'search Ok(UserTokenState::NotFound);
            }
        };

        match user_get_result {
            Ok(UserTokenState::Update(mut n_tok)) => {
                // We have the token!
                self.set_cache_usertoken(dbtxn, &mut n_tok).await?;
                Ok(Some(n_tok))
            }
            Ok(UserTokenState::NotFound) => {
                // It previously existed, so now purge it.
                if let Some(tok) = token {
                    self.delete_cache_usertoken(dbtxn, tok.uuid).await?;
                };
                // Cache the NX here.
                self.set_nxcache(account_id).await;
                Ok(None)
            }
            Ok(UserTokenState::UseCached) => Ok(token),
            Err(err) => {
                // Something went wrong, we don't know what, but lets return the token
                // anyway.
                error!(?err);
                Ok(token)
            }
        }
    }

    #[instrument(level = "debug", skip_all)]
    async fn refresh_grouptoken<T>(
        &self,
        dbtxn: &mut T,
        grp_id: &Id,
        token: Option<GroupToken>,
        current_time: SystemTime,
    ) -> Result<Option<GroupToken>, Error>
    where
        T: CacheWriteTxn,
    {
        let mut hsm_lock = self.hsm_lock(dbtxn).await;

        let group_get_result = if let Some(tok) = token.as_ref() {
            // Re-use the provider that the token is from.
            match self.client_ids.get(&tok.provider) {
                Some(client) => {
                    client
                        .unix_group_get(grp_id, hsm_lock.deref_mut(), current_time)
                        .await
                }
                None => {
                    error!(provider = ?tok.provider, "Token was resolved by a provider that no longer appears to be present.");
                    // We don't want to use a token from a former provider, we want it refreshed,
                    // so lets indicate that we didn't find the token. If we return useCcahed like
                    // we did previously, we'd never clear and reset this token since we'd never
                    // locate it's provider.
                    Ok(GroupTokenState::NotFound)
                }
            }
        } else {
            // We've never seen it before, so iterate over the providers in priority order.
            'search: {
                for client in self.clients.iter() {
                    match client
                        .unix_group_get(grp_id, hsm_lock.deref_mut(), current_time)
                        .await
                    {
                        // Ignore this one.
                        Ok(GroupTokenState::NotFound) => {}
                        result => break 'search result,
                    }
                }
                break 'search Ok(GroupTokenState::NotFound);
            }
        };

        drop(hsm_lock);

        match group_get_result {
            Ok(GroupTokenState::Update(n_tok)) => {
                self.set_cache_grouptoken(dbtxn, &n_tok).await?;
                Ok(Some(n_tok))
            }
            Ok(GroupTokenState::NotFound) => {
                if let Some(tok) = token {
                    self.delete_cache_grouptoken(dbtxn, tok.uuid).await?;
                };
                // Cache the NX here.
                self.set_nxcache(grp_id).await;
                Ok(None)
            }
            Ok(GroupTokenState::UseCached) => Ok(token),
            Err(err) => {
                // Some other transient error, continue with the token.
                error!(?err);
                Ok(token)
            }
        }
    }

    #[instrument(level = "trace", skip_all)]
    async fn get_usertoken(
        &self,
        account_id: &Id,
        current_time: SystemTime,
    ) -> Result<Option<UserToken>, Error> {
        let mut dbtxn = self.db.read().await;

        // get the item from the cache
        let (expiry_state, item) = self
            .get_cached_usertoken(&mut dbtxn, account_id, current_time)
            .await
            .inspect_err(|err| {
                debug!(?err, "get_usertoken error");
            })?;

        drop(dbtxn);

        // If the token isn't found, get_cached will set expired = true.
        if expiry_state == ExpiryState::Expired {
            self.refresh_usertoken(account_id, current_time).await
        } else {
            if expiry_state == ExpiryState::ValidRefresh {
                // We don't mind if the buffer is full.
                if self.async_refresh_tx.try_send(account_id.clone()).is_err() {
                    debug!(?account_id, "unable to queue async refresh");
                }
            }
            // Still valid, return the cached entry.
            Ok(item)
        }
        .map(|t| {
            trace!("token -> {:?}", t);
            t
        })
    }

    #[instrument(level = "trace", skip(self, dbtxn))]
    async fn get_grouptoken<T>(
        &self,
        dbtxn: &mut T,
        grp_id: Id,
        current_time: SystemTime,
    ) -> Result<Option<GroupToken>, Error>
    where
        T: CacheReadTxn + CacheWriteTxn,
    {
        let (expired, item) = self
            .get_cached_grouptoken(dbtxn, &grp_id)
            .await
            .inspect_err(|e| {
                debug!("get_grouptoken error -> {:?}", e);
            })?;

        if expired {
            self.refresh_grouptoken(dbtxn, &grp_id, item, current_time)
                .await
        } else {
            // Still valid, return the cached entry.
            Ok(item)
        }
        .inspect(|t| {
            trace!("token -> {:?}", t);
        })
    }

    async fn get_groupmembers<T>(&self, dbtxn: &mut T, g_uuid: Uuid) -> Vec<String>
    where
        T: CacheReadTxn,
    {
        let local_names = self.system_provider.local_names().await;
        dbtxn
            .get_group_members(g_uuid)
            .unwrap_or_else(|_| Vec::new())
            .into_iter()
            // Members are only names, so this would make the local account a member.
            .filter(|ut| self.account_name_reason(&local_names, ut).is_none())
            .map(|ut| self.token_uidattr(&ut))
            .collect()
    }

    /// Whether this account has the uid or the name of a local account, or the gid or the name of a
    /// local group.
    ///
    /// The kernel only knows the numbers, and programs like sudo look at the names, so the two can't
    /// be told apart. Such an account must not get a session, unless the configuration says that the
    /// two may be the same. The names are the ones that this host shows. They are compared each time,
    /// because an account can be renamed.
    async fn is_refused_account(&self, token: &UserToken) -> bool {
        let UserToken {
            provider,
            name,
            spn,
            uuid,
            gidnumber,
            ..
        } = token;
        let names = [name.as_str(), spn.as_str(), &uuid.hyphenated().to_string()];

        let reason = match self.local_uid_reason(provider, &names, *gidnumber).await {
            Some(reason) => reason,
            // The number is also the gid of the account.
            None => match self.local_gid_reason(provider, &names, *gidnumber).await {
                Some(reason) => reason,
                None => {
                    let local_names = self.system_provider.local_names().await;
                    match self.account_name_reason(&local_names, token) {
                        Some(reason) => reason,
                        None => return false,
                    }
                }
            },
        };

        self.warn_refused("account", spn, *uuid, &reason).await;
        true
    }

    /// Whether this account can't sign in with the name that was entered.
    async fn is_refused_sign_in(&self, token: &UserToken, account_id: &str) -> bool {
        if self.is_refused_account(token).await {
            return true;
        }

        // The session belongs to a local account if there is one with the name that was entered.
        let is_plain_name = !account_id.contains('@') && account_id.parse::<u32>().is_err();
        if is_plain_name && self.system_provider.local_names().await.accounts.is_none() {
            let reason = format!(
                "name {account_id} may belong to a local account, and the local accounts are not known"
            );
            self.warn_refused("account", &token.spn, token.uuid, &reason)
                .await;
            return true;
        }

        false
    }

    /// Whether this group has the gid or the name of a local group. Its members would be members of
    /// that one, or have its rights.
    async fn is_refused_group(&self, token: &GroupToken) -> bool {
        let GroupToken {
            provider,
            name,
            spn,
            uuid,
            gidnumber,
            ..
        } = token;
        let names = [name.as_str(), spn.as_str(), &uuid.hyphenated().to_string()];

        let reason = match self.local_gid_reason(provider, &names, *gidnumber).await {
            Some(reason) => reason,
            None => {
                let local_names = self.system_provider.local_names().await;
                let shown = self.token_gidattr(token);
                match self.local_group_name_reason(&local_names, provider, &names, &shown) {
                    Some(reason) => reason,
                    None => return false,
                }
            }
        };

        self.warn_refused("group", spn, *uuid, &reason).await;
        true
    }

    async fn warn_refused(&self, kind: &'static str, spn: &str, uuid: Uuid, reason: &str) {
        let now = SystemTime::now();
        let mut warned = self.refused_warned.lock().await;
        if warned.get(&(kind, uuid)).is_none_or(|until| now >= *until) {
            warned.put((kind, uuid), now + REFUSED_WARN_INTERVAL);
            warn!("Refusing the {kind} {spn} on this host: its {reason}.");
        }
    }

    /// Whether the configuration lets the entry with these names share the uid of a local account.
    fn may_share_uid(&self, provider: &ProviderOrigin, names: &[&str], local: &str) -> bool {
        self.client_ids
            .get(provider)
            .and_then(|client| client.has_shared_uid(local))
            .is_some_and(|with| names.iter().any(|name| with.contains(*name)))
    }

    /// Why an account with this uid is refused, if it is.
    async fn local_uid_reason(
        &self,
        provider: &ProviderOrigin,
        names: &[&str],
        uid: u32,
    ) -> Option<String> {
        match self.system_provider.local_names_of_uid(uid).await {
            Some(mut local_names) => {
                local_names.retain(|local| !self.may_share_uid(provider, names, local));
                (!local_names.is_empty()).then(|| {
                    format!(
                        "uid {uid} belongs to the local account {}. See `allow_shared_uid` in the unixd configuration",
                        local_names.join(", ")
                    )
                })
            }
            // No local account has an automatic uid, so most people can still sign in.
            None if uid >= AUTOMATIC_ID_MIN => None,
            None => Some(format!(
                "uid {uid} may belong to a local account, and the local accounts are not known"
            )),
        }
    }

    /// Why a group with this gid is refused, if it is.
    async fn local_gid_reason(
        &self,
        provider: &ProviderOrigin,
        names: &[&str],
        gid: u32,
    ) -> Option<String> {
        let Some(LocalGid { groups, accounts }) = self.system_provider.local_gid(gid).await else {
            return (gid < AUTOMATIC_ID_MIN).then(|| {
                format!("gid {gid} may belong to a local group, and the local groups are not known")
            });
        };

        // Whoever shares the uid of a local account also shares the group of that account.
        if accounts
            .iter()
            .any(|local| self.may_share_uid(provider, names, local))
        {
            return None;
        }

        if let Some(local) = groups
            .iter()
            .find(|local| !self.is_mapped(provider, names, local))
        {
            Some(format!(
                "gid {gid} belongs to the local group {local}. See `map_group` in the unixd configuration"
            ))
        } else if groups.is_empty() {
            // It is not in /etc/group, but files can belong to it.
            accounts
                .first()
                .map(|local| format!("gid {gid} is the group of the local account {local}"))
        } else {
            None
        }
    }

    /// Whether the members of the entry with these names are members of the local group anyway,
    /// because of `map_group`.
    fn is_mapped(&self, provider: &ProviderOrigin, names: &[&str], local: &str) -> bool {
        let with = self
            .client_ids
            .get(provider)
            .and_then(|client| client.has_map_group(local));
        matches!(with, Some(Id::Name(with)) if names.contains(&with.as_str()))
    }

    /// Why an account is refused for the names that this host shows for it, if it is.
    fn account_name_reason(&self, local_names: &LocalNames, token: &UserToken) -> Option<String> {
        let provider = &token.provider;
        let uuid = token.uuid.hyphenated().to_string();
        let names = [token.name.as_str(), token.spn.as_str(), uuid.as_str()];
        let shown = self.token_uidattr(token);
        let own_group = match self.gid_attr_map {
            UidAttr::Spn => token.spn.as_str(),
            UidAttr::Name => token.name.as_str(),
        };

        let Some(accounts) = local_names.accounts.as_ref() else {
            // No local account has the name of a domain in its name.
            return (!shown.contains('@')).then(|| {
                format!(
                    "name {shown} may belong to a local account, and the local accounts are not known"
                )
            });
        };

        accounts
            .get(&LocalNames::key(&shown))
            .and_then(|locals| {
                locals
                    .iter()
                    .find(|local| !self.may_share_uid(provider, &names, local))
            })
            .map(|local| {
                format!(
                    "name {shown} belongs to the local account {local}. See `allow_shared_uid` in the unixd configuration"
                )
            })
            // Some programs, such as pam_access, look for the name of an account in the groups too.
            .or_else(|| self.local_group_name_reason(local_names, provider, &names, &shown))
            .or_else(|| self.local_group_name_reason(local_names, provider, &names, own_group))
    }

    /// Why a group that this host shows with this name is refused, if it is.
    fn local_group_name_reason(
        &self,
        local_names: &LocalNames,
        provider: &ProviderOrigin,
        names: &[&str],
        shown: &str,
    ) -> Option<String> {
        let Some(groups) = local_names.groups.as_ref() else {
            return (!shown.contains('@')).then(|| {
                format!(
                    "name {shown} may belong to a local group, and the local groups are not known"
                )
            });
        };

        groups
            .get(&LocalNames::key(shown))?
            .iter()
            .find(|local| {
                // Whoever may be the same as a local account may also have the group of that account.
                !self.is_mapped(provider, names, &local.name)
                    && !local
                        .accounts
                        .iter()
                        .any(|account| self.may_share_uid(provider, names, account))
            })
            .map(|local| {
                format!(
                    "name {shown} belongs to the local group {}. See `map_group` in the unixd configuration",
                    local.name
                )
            })
    }

    // Get ssh keys for an account id
    #[instrument(level = "debug", skip(self))]
    pub async fn get_sshkeys(&self, account_id: &str) -> Result<Vec<String>, Error> {
        // sshd sends the uid (`%U`) or the name (`%u`).
        let uid: Option<u32> = account_id.parse().ok();
        let account_id = Id::Name(account_id.to_string());

        // Don't allow a user account to map to a system one.
        if self
            .system_provider
            .get_nssaccount(&account_id)
            .await
            .is_some()
        {
            debug!("system provider satisfied request");
            return Ok(Vec::default());
        }

        let local_names = match uid {
            Some(uid) => self
                .system_provider
                .local_names_of_uid(uid)
                .await
                .unwrap_or_default(),
            None => Vec::with_capacity(0),
        };
        let is_local = !local_names.is_empty();
        let entered = account_id.to_string();

        // Without a lookup, so that local accounts don't have to wait for the server.
        if is_local
            && !local_names.iter().any(|local| {
                self.clients
                    .iter()
                    .any(|client| client.has_shared_uid(local).is_some())
            })
        {
            debug!("system provider satisfied request");
            return Ok(Vec::default());
        }

        let current_time = SystemTime::now();
        let Some(token) = self.get_usertoken(&account_id, current_time).await? else {
            return Ok(Vec::default());
        };

        // Only return keys if the account is valid
        if !token.valid || self.is_refused_sign_in(&token, &entered).await {
            return Ok(Vec::default());
        }

        // These keys also open the local account that shares the uid. PAM then only sees the local
        // account, so check here that the Kubidm one may sign in.
        if is_local {
            let allowed = match self.client_ids.get(&token.provider) {
                Some(client) => client.unix_user_authorise(&token).await,
                None => Ok(None),
            };
            if !matches!(allowed, Ok(Some(true))) {
                debug!("account with a shared uid is not allowed to sign in");
                return Ok(Vec::default());
            }
        }

        Ok(token.sshkeys)
    }

    fn token_homedirectory_alias(&self, token: &UserToken) -> Option<String> {
        let is_primary_origin = token.provider == self.primary_origin;
        self.home_alias.map(|t| match t {
            // If we have an alias. use it.
            HomeAttr::Name if is_primary_origin => token.name.as_str().to_string(),
            HomeAttr::Uuid => token.uuid.hyphenated().to_string(),
            HomeAttr::Spn | HomeAttr::Name => token.spn.as_str().to_string(),
        })
    }

    fn token_homedirectory_attr(&self, token: &UserToken) -> String {
        let is_primary_origin = token.provider == self.primary_origin;
        match self.home_attr {
            HomeAttr::Name if is_primary_origin => token.name.as_str().to_string(),
            HomeAttr::Uuid => token.uuid.hyphenated().to_string(),
            HomeAttr::Spn | HomeAttr::Name => token.spn.as_str().to_string(),
        }
    }

    fn token_homedirectory(&self, token: &UserToken) -> String {
        self.token_homedirectory_alias(token)
            .unwrap_or_else(|| self.token_homedirectory_attr(token))
    }

    fn token_abs_homedirectory(&self, token: &UserToken) -> String {
        self.home_prefix
            .join(self.token_homedirectory(token))
            .to_string_lossy()
            .to_string()
    }

    fn token_uidattr(&self, token: &UserToken) -> String {
        let is_primary_origin = token.provider == self.primary_origin;
        match self.uid_attr_map {
            UidAttr::Name if is_primary_origin => token.name.as_str(),
            UidAttr::Spn | UidAttr::Name => token.spn.as_str(),
        }
        .to_string()
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn get_nssaccounts(&self) -> Result<Vec<NssUser>, Error> {
        let mut nss_users = self.system_provider.get_nssaccounts().await;

        for tok in self.get_cached_usertokens().await? {
            if !self.is_refused_account(&tok).await {
                nss_users.push(self.token_nssuser(tok));
            }
        }

        Ok(nss_users)
    }

    fn token_nssuser(&self, tok: UserToken) -> NssUser {
        NssUser {
            homedir: self.token_abs_homedirectory(&tok),
            name: self.token_uidattr(&tok),
            uid: tok.gidnumber,
            gid: tok.gidnumber,
            gecos: tok.displayname,
            shell: tok.shell.unwrap_or_else(|| self.default_shell.clone()),
        }
    }

    #[instrument(level = "trace", skip_all)]
    async fn get_nssaccount(
        &self,
        account_id: Id,
        current_time: SystemTime,
    ) -> Result<Option<NssUser>, Error> {
        if let Some(nss_user) = self.system_provider.get_nssaccount(&account_id).await {
            debug!("system provider satisfied request");
            return Ok(Some(nss_user));
        }

        match self.get_usertoken(&account_id, current_time).await? {
            Some(tok) if !self.is_refused_account(&tok).await => Ok(Some(self.token_nssuser(tok))),
            _ => Ok(None),
        }
    }

    #[instrument(level = "debug", skip(self))]
    pub async fn get_nssaccount_name_time(
        &self,
        account_id: &str,
        current_time: SystemTime,
    ) -> Result<Option<NssUser>, Error> {
        self.get_nssaccount(Id::Name(account_id.to_string()), current_time)
            .await
    }

    #[instrument(level = "debug", skip(self))]
    pub async fn get_nssaccount_name(&self, account_id: &str) -> Result<Option<NssUser>, Error> {
        let current_time = SystemTime::now();
        self.get_nssaccount(Id::Name(account_id.to_string()), current_time)
            .await
    }

    #[instrument(level = "debug", skip(self))]
    pub async fn get_nssaccount_gid(&self, gid: u32) -> Result<Option<NssUser>, Error> {
        let current_time = SystemTime::now();
        self.get_nssaccount(Id::Gid(gid), current_time).await
    }

    fn token_gidattr(&self, token: &GroupToken) -> String {
        match self.gid_attr_map {
            UidAttr::Spn => token.spn.as_str(),
            UidAttr::Name => token.name.as_str(),
        }
        .to_string()
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn get_nssgroups(&self) -> Result<Vec<NssGroup>, Error> {
        let mut dbtxn = self.db.read().await;

        let mut r = self.system_provider.get_nssgroups().await;

        // Extend all the local groups if maps exist.
        for nss_group in r.iter_mut() {
            for client in self.clients.iter() {
                if let Some(extend_group_id) = client.has_map_group(&nss_group.name) {
                    let (_, token) = self
                        .get_cached_grouptoken(&mut dbtxn, extend_group_id)
                        .await?;
                    if let Some(token) = token {
                        let members = self.get_groupmembers(&mut dbtxn, token.uuid).await;
                        nss_group.members.extend(members);
                        debug!(
                            "extended group {} with members from {}",
                            nss_group.name, token.name
                        );
                    }
                }
            }
        }

        let l = self.get_cached_grouptokens(&mut dbtxn).await?;
        r.reserve(l.len());
        for tok in l.into_iter() {
            if self.is_refused_group(&tok).await {
                continue;
            }
            let members = self.get_groupmembers(&mut dbtxn, tok.uuid).await;
            r.push(NssGroup {
                name: self.token_gidattr(&tok),
                gid: tok.gidnumber,
                members,
            })
        }
        Ok(r)
    }

    #[instrument(level = "trace", skip_all)]
    async fn get_nssgroup(&self, grp_id: Id) -> Result<Option<NssGroup>, Error> {
        let mut dbtxn = self.db.write().await;

        let result = self.get_nssgroup_txn(&mut dbtxn, grp_id).await?;

        dbtxn.commit().map(|_| result)
    }

    #[instrument(level = "trace", skip_all)]
    async fn get_nssgroup_txn<T>(
        &self,
        dbtxn: &mut T,
        grp_id: Id,
    ) -> Result<Option<NssGroup>, Error>
    where
        T: CacheWriteTxn + CacheReadTxn,
    {
        if let Some(mut nss_group) = self.system_provider.get_nssgroup(&grp_id).await {
            debug!("system provider satisfied request");

            for client in self.clients.iter() {
                if let Some(extend_group_id) = client.has_map_group(&nss_group.name) {
                    let token = self
                        .get_grouptoken(dbtxn, extend_group_id.clone(), SystemTime::now())
                        .await?;
                    if let Some(token) = token {
                        let members = self.get_groupmembers(dbtxn, token.uuid).await;
                        nss_group.members.extend(members);
                        debug!(
                            "extended group {} with members from {}",
                            nss_group.name, token.name
                        );
                    }
                }
            }

            nss_group.members.sort_unstable();
            nss_group.members.dedup();

            return Ok(Some(nss_group));
        }

        let token = self
            .get_grouptoken(dbtxn, grp_id, SystemTime::now())
            .await?;
        // Get members set.
        match token {
            Some(tok) if self.is_refused_group(&tok).await => Ok(None),
            Some(tok) => {
                let members = self.get_groupmembers(dbtxn, tok.uuid).await;
                Ok(Some(NssGroup {
                    name: self.token_gidattr(&tok),
                    gid: tok.gidnumber,
                    members,
                }))
            }
            None => Ok(None),
        }
    }

    #[instrument(level = "debug", skip(self))]
    pub async fn get_nssgroup_name(&self, grp_id: &str) -> Result<Option<NssGroup>, Error> {
        self.get_nssgroup(Id::Name(grp_id.to_string())).await
    }

    #[instrument(level = "debug", skip(self))]
    pub async fn get_nssgroup_gid(&self, gid: u32) -> Result<Option<NssGroup>, Error> {
        self.get_nssgroup(Id::Gid(gid)).await
    }

    #[instrument(level = "debug", skip(self, current_time))]
    pub async fn pam_account_allowed(
        &self,
        account_id: &str,
        pam_info: &PamServiceInfo,
        current_time: OffsetDateTime,
    ) -> Result<Option<bool>, Error> {
        let id = Id::Name(account_id.to_string());

        if let Some(answer) = self.system_provider.authorise(&id, current_time).await {
            return Ok(Some(answer));
        };

        let current_time = SystemTime::now();

        // Not a system account, handle with the provider.
        let token = self.get_usertoken(&id, current_time).await?;

        // If there is no token, return Ok(None) to trigger unknown-user path in pam.
        match token {
            Some(token) if self.is_refused_sign_in(&token, account_id).await => Ok(Some(false)),
            Some(token) => {
                let client = self.client_ids.get(&token.provider)
                    .cloned()
                    .ok_or_else(|| {
                        error!(provider = ?token.provider, "Token was resolved by a provider that no longer appears to be present.");
                        Error::Provider
                    })?;

                client.unix_user_authorise(&token).await.map_err(|err| {
                    error!(?err, "unable to authorise account");
                    Error::IdpError
                })
            }
            None => Ok(None),
        }
    }

    #[instrument(level = "debug", skip(self, shutdown_rx, current_time))]
    pub async fn pam_account_authenticate_init(
        &self,
        account_id: &str,
        pam_info: &PamServiceInfo,
        current_time: OffsetDateTime,
        shutdown_rx: broadcast::Receiver<()>,
    ) -> Result<(AuthSession, PamAuthResponse), Error> {
        // Setup an auth session. If possible bring the resolver online.
        // Further steps won't attempt to bring the cache online to prevent
        // weird interactions - they should assume online/offline only for
        // the duration of their operation. A failure of connectivity during
        // an online operation will take the cache offline however.
        let now = SystemTime::now();

        let id = Id::Name(account_id.to_string());
        let source = format!(
            "{} {}",
            pam_info.service,
            pam_info.rhost.as_deref().unwrap_or_default()
        );

        match self.system_provider.auth_init(&id, current_time).await {
            // The system provider will not take part in this authentication.
            SystemProviderAuthInit::Ignore => {
                debug!(?account_id, "account unknown to system provider, continue.");
            }
            // The provider knows the account, and is unable to proceed,
            // We return unknown here so that pam_kubidm reads the file itself, or leaves the
            // account to pam_unix.so.
            SystemProviderAuthInit::ShadowMissing => {
                warn_shadow_missing(account_id);
                return Ok((AuthSession::Denied, PamAuthResponse::Unknown));
            }
            // There are no credentials for this account
            SystemProviderAuthInit::CredentialsUnavailable => {
                warn!(
                    ?account_id,
                    "Denying auth request for system user with no valid credentials"
                );
                return Ok((AuthSession::Denied, PamAuthResponse::Denied));
            }
            // The account has expired
            SystemProviderAuthInit::Expired => {
                warn!(
                    ?account_id,
                    "Denying auth request for system user with expired credentials"
                );
                return Ok((AuthSession::Denied, PamAuthResponse::Denied));
            }
            // The provider knows the account and wants to proceed,
            SystemProviderAuthInit::Begin {
                next_request,
                cred_handler,
            } => {
                let auth_session = AuthSession::System {
                    account_id: account_id.to_string(),
                    id,
                    cred_handler,
                };

                return Ok((auth_session, next_request.into()));
            }
        }

        let token = self.get_usertoken(&id, now).await?;

        if let Some(token) = token.as_ref() {
            if self.is_refused_sign_in(token, account_id).await {
                return Ok((AuthSession::Denied, PamAuthResponse::Denied));
            }
        }

        // Get the provider associated to this token.

        let mut hsm_lock = self.hsm.lock().await;

        // We don't care if we are expired - we will always attempt to go
        // online and perform this operation online if possible.

        if let Some(token) = token {
            // We have a token, we know what provider is needed
            let client = self.client_ids.get(&token.provider)
                .cloned()
                .ok_or_else(|| {
                    error!(provider = ?token.provider, "Token was resolved by a provider that no longer appears to be present.");
                    Error::Provider
                })?;

            // The earlier get_usertoken call has not asked the server if the token in the cache is
            // still valid, for example after a restart. So check here if we are online, but only when
            // a check is due. This holds the lock that every authentication needs, so nobody may
            // cause a check each time while the server can't be reached.
            let online_at_init = client
                .check_online_when_due(hsm_lock.deref_mut(), now)
                .await;

            // We're online, go for it.
            if online_at_init {
                let (next_req, cred_handler) = client
                    .unix_user_online_auth_init(
                        account_id,
                        &token,
                        hsm_lock.deref_mut(),
                        &shutdown_rx,
                    )
                    .await
                    .map_err(|err| {
                        error!(?err, "Unable to start authentication");
                        Error::IdpError
                    })?;

                let auth_session = AuthSession::Online {
                    client,
                    account_id: account_id.to_string(),
                    id,
                    cred_handler,
                    source,
                    shutdown_rx,
                };
                Ok((auth_session, next_req.into()))
            } else {
                let (next_req, cred_handler) = client
                    .unix_user_offline_auth_init(&token)
                    .await
                    .map_err(|err| {
                        error!(?err, "Unable to start authentication");
                        Error::IdpError
                    })?;

                let auth_session = AuthSession::Offline {
                    account_id: account_id.to_string(),
                    id,
                    client,
                    session_token: Box::new(token),
                    cred_handler,
                    source,
                };
                Ok((auth_session, next_req.into()))
            }
        } else {
            // We don't know anything about this user. Can we try to auth them?

            // TODO: If any provider is offline should we fail the auth? I can imagine a possible
            // issue where if we had provides A, B, C stacked, and A was offline, then B could
            // service an auth that A *should* have serviced.

            for client in self.clients.iter() {
                // Anybody can send a name that does not exist, so this must not check each time either.
                let online_at_init = client
                    .check_online_when_due(hsm_lock.deref_mut(), now)
                    .await;
                debug!(?online_at_init);

                if !online_at_init {
                    warn!(?account_id, "Unable to proceed with authentication, all providers must be online for unknown user authentication.");
                    return Ok((AuthSession::Denied, PamAuthResponse::Unknown));
                }
            }

            for client in self.clients.iter() {
                let init_result = client
                    .unix_unknown_user_online_auth_init(
                        account_id,
                        hsm_lock.deref_mut(),
                        &shutdown_rx,
                    )
                    .await
                    .map_err(|err| {
                        error!(?err, "Unable to start authentication");
                        Error::IdpError
                    })?;

                match init_result {
                    Some((next_req, cred_handler)) => {
                        let auth_session = AuthSession::Online {
                            client: client.clone(),
                            account_id: account_id.to_string(),
                            id,
                            cred_handler,
                            source,
                            shutdown_rx,
                        };
                        return Ok((auth_session, next_req.into()));
                    }
                    None => {
                        // Not for us, check the next provider.
                    }
                }
            }

            // No module signaled that they want it, bail.
            warn!("No provider is willing to service authentication of unknown account.");
            Ok((AuthSession::Denied, PamAuthResponse::Unknown))
        }
    }

    /// Check a password with the cached credentials, unless there were too many wrong ones.
    #[allow(clippy::too_many_arguments)]
    async fn offline_auth_step(
        &self,
        client: &(dyn IdProvider + Sync + Send),
        current_token: Option<&UserToken>,
        session_token: &UserToken,
        cred_handler: &mut AuthCredHandler,
        pam_next_req: PamAuthRequest,
        source: &str,
        hsm: &mut BoxedDynTpm,
    ) -> Result<AuthResult, IdpError> {
        let account = session_token.uuid;
        let mut limit = self.offline_limit.lock().await;

        if limit.must_wait(account, source, Instant::now()) {
            warn!(spn = %session_token.spn, %source, "Too many wrong passwords while offline, denied without a check. Try again in a few seconds");
            return Ok(AuthResult::Denied);
        }

        let result = client
            .unix_user_offline_auth_step(
                current_token,
                session_token,
                cred_handler,
                pam_next_req,
                hsm,
            )
            .await;

        match result {
            Ok(AuthResult::Denied) => limit.wrong_password(account, source, Instant::now()),
            Ok(AuthResult::Success | AuthResult::SuccessUpdate { .. }) => {
                limit.right_password(account, source)
            }
            _ => {}
        }

        result
    }

    /// The server was lost after the authentication started. Check the password that the person has
    /// already entered with the cached credentials, as if we had known that we are offline. Returns
    /// None if this account can't authenticate offline in this way.
    async fn offline_auth_after_transport_error(
        &self,
        client: &(dyn IdProvider + Sync + Send),
        token: &UserToken,
        pam_next_req: PamAuthRequest,
        source: &str,
        hsm: &mut BoxedDynTpm,
    ) -> Option<Result<AuthResult, IdpError>> {
        if !client.unix_user_can_offline_auth(token).await {
            return None;
        }

        match (
            client.unix_user_offline_auth_init(token).await,
            &pam_next_req,
        ) {
            (Ok((AuthRequest::Password, mut cred_handler)), PamAuthRequest::Password { .. }) => {
                info!("The server can't be reached, using the cached credentials.");
                Some(
                    self.offline_auth_step(
                        client,
                        Some(token),
                        token,
                        &mut cred_handler,
                        pam_next_req,
                        source,
                        hsm,
                    )
                    .await,
                )
            }
            // It needs something that we have not asked for.
            _ => None,
        }
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn pam_account_authenticate_step(
        &self,
        auth_session: &mut AuthSession,
        pam_next_req: PamAuthRequest,
    ) -> Result<PamAuthResponse, Error> {
        let current_time = SystemTime::now();
        let mut dbtxn = self.db.write().await;
        let mut hsm_lock = self.hsm_lock(&mut dbtxn).await;

        let maybe_err = match &mut *auth_session {
            &mut AuthSession::Online {
                ref client,
                ref account_id,
                ref id,
                ref mut cred_handler,
                ref source,
                ref shutdown_rx,
            } => {
                // This is not used in the authentication, but is so that any new
                // extra keys or data on the token are updated correctly if the authentication
                // requests an update. Since we hold the hsm_lock, no other task can
                // update this token between now and completion of the fn.
                let current_token = self
                    .get_cached_usertoken(&mut dbtxn, id, current_time)
                    .await
                    .map(|(_expired, option_token)| option_token)
                    .inspect_err(|err| {
                        debug!(?err, "get_usertoken error");
                    })?;

                // The server may have been lost while we waited for the password. Then don't ask it
                // for each session that began before, because all others have to wait meanwhile.
                let still_online = client
                    .check_online_when_due(hsm_lock.deref_mut(), current_time)
                    .await;

                let mut result = if still_online {
                    client
                        .unix_user_online_auth_step(
                            account_id,
                            current_token.as_ref(),
                            cred_handler,
                            pam_next_req.clone(),
                            hsm_lock.deref_mut(),
                            shutdown_rx,
                        )
                        .await
                } else {
                    Err(IdpError::Transport)
                };

                // Only when the server did not answer. Any answer of the server is final, whatever
                // the cached credentials say.
                if matches!(result, Err(IdpError::Transport)) {
                    if let Some(token) = current_token.as_ref() {
                        if let Some(offline_result) = self
                            .offline_auth_after_transport_error(
                                client.as_ref(),
                                token,
                                pam_next_req,
                                source,
                                hsm_lock.deref_mut(),
                            )
                            .await
                        {
                            result = offline_result;
                        }
                    }
                }

                // The server says that the account is gone, so it can't be used offline either.
                if let (Err(IdpError::NotFound), Some(token)) = (&result, &current_token) {
                    info!(
                        ?account_id,
                        "Authentication Denied, the account does not exist"
                    );
                    self.delete_cache_usertoken(dbtxn, token.uuid).await?;
                    self.set_nxcache(id).await;
                    *auth_session = AuthSession::Denied;
                    return Ok(PamAuthResponse::Denied);
                }

                match result {
                    Ok(AuthResult::SuccessUpdate { .. } | AuthResult::Success) => {
                        info!(?account_id, "Authentication Success");
                    }
                    Ok(AuthResult::Denied | AuthResult::DeniedUpdate { .. }) => {
                        info!(?account_id, "Authentication Denied");
                    }
                    Ok(AuthResult::Next(_)) => {
                        info!(?account_id, "Authentication Continue");
                    }
                    _ => {}
                };

                result
            }
            &mut AuthSession::Offline {
                ref account_id,
                ref id,
                ref client,
                ref session_token,
                ref mut cred_handler,
                ref source,
            } => {
                // This is not used in the authentication, but is so that any new
                // extra keys or data on the token are updated correctly if the authentication
                // requests an update. Since we hold the hsm_lock, no other task can
                // update this token between now and completion of the fn.
                let current_token = self
                    .get_cached_usertoken(&mut dbtxn, id, current_time)
                    .await
                    .map(|(_expired, option_token)| option_token)
                    .inspect_err(|err| {
                        debug!(?err, "get_usertoken error");
                    })?;

                // We are offline, continue. Remember, authsession should have
                // *everything you need* to proceed here!
                let result = self
                    .offline_auth_step(
                        client.as_ref(),
                        current_token.as_ref(),
                        session_token,
                        cred_handler,
                        pam_next_req,
                        source,
                        hsm_lock.deref_mut(),
                    )
                    .await;

                match result {
                    Ok(AuthResult::SuccessUpdate { .. } | AuthResult::Success) => {
                        info!(?account_id, "Authentication Success");
                    }
                    Ok(AuthResult::Denied | AuthResult::DeniedUpdate { .. }) => {
                        info!(?account_id, "Authentication Denied");
                    }
                    Ok(AuthResult::Next(_)) => {
                        info!(?account_id, "Authentication Continue");
                    }
                    _ => {}
                };

                result
            }
            &mut AuthSession::System {
                ref account_id,
                ref id,
                ref mut cred_handler,
            } => {
                // I had a lot of thoughts here, but I think system auth is
                // not the same as provider, so I think we special case here and have a separate
                // return type.
                let system_auth_result = self
                    .system_provider
                    .auth_step(id, cred_handler, pam_next_req)
                    .await;

                let next = match system_auth_result {
                    SystemAuthResult::Denied => {
                        info!(?account_id, "Authentication Denied");

                        *auth_session = AuthSession::Denied;

                        Ok(PamAuthResponse::Denied)
                    }
                    SystemAuthResult::Success => {
                        info!(?account_id, "Authentication Success");

                        *auth_session = AuthSession::Success;

                        Ok(PamAuthResponse::Success)
                    }
                    // The file has changed since the authentication started.
                    SystemAuthResult::ShadowMissing => {
                        warn_shadow_missing(account_id);

                        *auth_session = AuthSession::Denied;

                        Ok(PamAuthResponse::Unknown)
                    }
                    SystemAuthResult::Next(req) => Ok(req.into()),
                };

                // We shortcut here
                return next;
            }
            &mut AuthSession::Success | &mut AuthSession::Denied => Err(IdpError::BadRequest),
        };

        match maybe_err {
            // What did the provider direct us to do next?
            Ok(AuthResult::Success) => {
                *auth_session = AuthSession::Success;
                Ok(PamAuthResponse::Success)
            }
            Ok(AuthResult::SuccessUpdate { mut new_token }) => {
                self.set_cache_usertoken(dbtxn, &mut new_token).await?;

                // The uid or the name may have changed since the authentication started.
                if self.is_refused_account(&new_token).await {
                    *auth_session = AuthSession::Denied;
                    return Ok(PamAuthResponse::Denied);
                }

                *auth_session = AuthSession::Success;

                Ok(PamAuthResponse::Success)
            }
            Ok(AuthResult::Denied) => {
                *auth_session = AuthSession::Denied;

                Ok(PamAuthResponse::Denied)
            }
            Ok(AuthResult::DeniedUpdate { mut new_token }) => {
                *auth_session = AuthSession::Denied;
                self.set_cache_usertoken(dbtxn, &mut new_token).await?;

                Ok(PamAuthResponse::Denied)
            }
            Ok(AuthResult::Next(req)) => Ok(req.into()),
            Err(err) => {
                *auth_session = AuthSession::Denied;

                error!(?err, "Unable to proceed, failing the session");
                Ok(PamAuthResponse::Denied)
            }
        }
    }

    // Can this be cfg debug/test?
    #[instrument(level = "debug", skip(self, password, current_time))]
    pub async fn pam_account_authenticate(
        &self,
        account_id: &str,
        current_time: OffsetDateTime,
        password: &str,
    ) -> Result<Option<bool>, Error> {
        let (_shutdown_tx, shutdown_rx) = broadcast::channel(1);

        let pam_info = PamServiceInfo {
            service: "kubidm-unix-test".to_string(),
            tty: Some("/dev/null".to_string()),
            rhost: None,
        };

        let mut auth_session = match self
            .pam_account_authenticate_init(account_id, &pam_info, current_time, shutdown_rx)
            .await?
        {
            (auth_session, PamAuthResponse::Password) => {
                // Can continue!
                auth_session
            }
            (auth_session, PamAuthResponse::DeviceAuthorizationGrant { .. }) => {
                // Can continue!
                auth_session
            }
            (auth_session, PamAuthResponse::MFACode { .. }) => {
                // Can continue!
                auth_session
            }
            (auth_session, PamAuthResponse::MFAPoll { .. }) => {
                // Can continue!
                auth_session
            }
            (auth_session, PamAuthResponse::MFAPollWait) => {
                // Can continue!
                auth_session
            }
            (auth_session, PamAuthResponse::SetupPin { .. }) => {
                // Can continue!
                auth_session
            }
            (auth_session, PamAuthResponse::Pin) => {
                // Can continue!
                auth_session
            }
            (_, PamAuthResponse::Unknown) => return Ok(None),
            (_, PamAuthResponse::Denied) => return Ok(Some(false)),
            (_, PamAuthResponse::Success) => {
                // Should never get here "off the rip".
                debug_assert!(false);
                return Ok(Some(true));
            }
        };

        // Now we can make the next step.
        let pam_next_req = PamAuthRequest::Password {
            cred: password.to_string(),
        };
        match self
            .pam_account_authenticate_step(&mut auth_session, pam_next_req)
            .await?
        {
            PamAuthResponse::Success => Ok(Some(true)),
            PamAuthResponse::Denied => Ok(Some(false)),
            _ => {
                // Should not be able to get here, if the user was unknown they should
                // be out. If it wants more mechanisms, we can't proceed here.
                // debug_assert!(false);
                Ok(None)
            }
        }
    }

    #[instrument(level = "debug", skip(self))]
    pub async fn pam_account_beginsession(
        &self,
        account_id: &str,
        pam_info: &PamServiceInfo,
    ) -> Result<Option<HomeDirectoryInfo>, Error> {
        let current_time = SystemTime::now();
        let id = Id::Name(account_id.to_string());

        match self.system_provider.begin_session(&id).await {
            SystemProviderSession::Start => {
                return Ok(None);
            }
            /*
            SystemProviderSession::StartCreateHome(
                info
            ) => {
                return Ok(Some(info));
            }
            */
            SystemProviderSession::Ignore => {}
        };

        // Not a system account, check based on the token and resolve.
        let token = self.get_usertoken(&id, current_time).await?;

        if let Some(token) = token.as_ref() {
            if self.is_refused_account(token).await {
                // The home directory would belong to the local account.
                return Ok(None);
            }
        }

        Ok(token.as_ref().map(|tok| HomeDirectoryInfo {
            uid: tok.gidnumber,
            gid: tok.gidnumber,
            name: self.token_homedirectory_attr(tok),
            alias: self.token_homedirectory_alias(tok),
        }))
    }

    #[instrument(level = "debug", skip_all)]
    /// The state of the providers. This always asks the server if `check_now` is set. Only root may do
    /// that, because every authentication waits for the answer.
    pub async fn provider_status(&self, check_now: bool) -> Vec<ProviderStatus> {
        let now = SystemTime::now();
        let mut hsm_lock = self.hsm.lock().await;

        let mut results = Vec::with_capacity(self.clients.len() + 1);

        results.push(ProviderStatus {
            name: "system".to_string(),
            online: true,
        });

        for client in self.clients.iter() {
            let online = if check_now {
                client.attempt_online(hsm_lock.deref_mut(), now).await
            } else {
                client
                    .check_online_when_due(hsm_lock.deref_mut(), now)
                    .await
            };

            let name = client.origin().to_string();

            results.push(ProviderStatus { name, online })
        }

        results
    }

    #[instrument(level = "debug", skip_all)]
    pub async fn test_connection(&self) -> bool {
        let now = SystemTime::now();
        let mut hsm_lock = self.hsm.lock().await;

        for client in self.clients.iter() {
            let status = client.attempt_online(hsm_lock.deref_mut(), now).await;

            if !status {
                return false;
            }
        }

        // All online
        true
    }
}
