//! A SCIM 2.0 service provider that turns the users and groups pushed by Kubidm's outbound
//! SCIM provisioning into OpenFGA relationship tuples:
//!
//! - `user:<uuid> member group:<uuid>` for a user that is a member of a group;
//! - `group:<child>#member member group:<parent>` for a nested group.
//!
//! The adapter only ever writes and deletes those tuples: the `member` relation on `group`
//! objects, held by a `user` or a `group#member`. When a user is deactivated or deleted, its
//! `member` tuples are deleted. When a group is deleted, the `member` tuples on it and those
//! its userset holds are deleted. Tuples written by applications, such as
//! `user:<uuid> viewer document:<id>`, are left alone. `POST /full-sync` makes the managed
//! tuples match the adapter (or a complete list of users and groups), idempotently.
#![deny(warnings)]
#![warn(unused_extern_crates)]
#![deny(clippy::todo)]
#![deny(clippy::unimplemented)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
#![deny(clippy::unreachable)]
#![deny(clippy::await_holding_lock)]
#![deny(clippy::needless_pass_by_value)]
#![deny(clippy::trivially_copy_pass_by_ref)]

pub mod openfga;
mod scim;
pub mod store;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use clap::Parser;
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use tracing::{info, warn};
use url::Url;

use crate::openfga::{OpenFgaClient, OpenFgaError, ReadFilter, TupleKey};
use crate::store::{group_userset, user_subject, Store};

/// Configuration, from the command line or the environment.
#[derive(Parser, Clone)]
#[command(name = "kubidm-scim-openfga", version, about)]
pub struct Config {
    /// The address to listen on. Kubidm only sends SCIM over plain HTTP to a loopback
    /// address: keep the default unless TLS is terminated in front of the adapter.
    #[arg(long, env = "SCIM_OPENFGA_LISTEN", default_value = "127.0.0.1:8080")]
    pub listen: String,
    /// The bearer token Kubidm sends (`kubidm system scim-target set-bearer-token`).
    #[arg(long, env = "SCIM_BEARER_TOKEN", hide_env_values = true)]
    pub scim_bearer_token: Option<String>,
    /// A file holding the bearer token, instead of `SCIM_BEARER_TOKEN`.
    #[arg(long, env = "SCIM_BEARER_TOKEN_FILE")]
    pub scim_bearer_token_file: Option<PathBuf>,
    /// The OpenFGA HTTP API, for example `http://openfga:8080`.
    #[arg(long, env = "OPENFGA_API_URL")]
    pub openfga_api_url: Url,
    #[arg(long, env = "OPENFGA_STORE_ID")]
    pub openfga_store_id: String,
    /// The authorization model to write with. The latest model of the store by default.
    #[arg(long, env = "OPENFGA_AUTHORIZATION_MODEL_ID")]
    pub openfga_authorization_model_id: Option<String>,
    /// The pre-shared key of the OpenFGA API, when it requires one.
    #[arg(long, env = "OPENFGA_API_TOKEN", hide_env_values = true)]
    pub openfga_api_token: Option<String>,
    /// Where the adapter keeps the users and groups it received. Without it they are kept
    /// in memory, and Kubidm's next full reconcile pushes them again after a restart.
    #[arg(long, env = "SCIM_OPENFGA_STATE_FILE")]
    pub state_file: Option<PathBuf>,
}

impl Config {
    pub fn bearer_token(&self) -> Result<String, String> {
        let token = match (&self.scim_bearer_token, &self.scim_bearer_token_file) {
            (Some(token), None) => token.clone(),
            (None, Some(path)) => std::fs::read_to_string(path)
                .map_err(|err| format!("Unable to read {}: {err}", path.display()))?
                .trim()
                .to_string(),
            (Some(_), Some(_)) => {
                return Err(
                    "Set only one of SCIM_BEARER_TOKEN and SCIM_BEARER_TOKEN_FILE".to_string(),
                )
            }
            (None, None) => {
                return Err("Set SCIM_BEARER_TOKEN or SCIM_BEARER_TOKEN_FILE".to_string())
            }
        };
        if token.len() < 16 {
            return Err("The SCIM bearer token must be at least 16 characters".to_string());
        }
        Ok(token)
    }
}

pub struct AppState {
    store: Mutex<Store>,
    fga: OpenFgaClient,
    token: String,
    state_file: Option<PathBuf>,
}

/// What a change does to OpenFGA, besides the `member` tuples of the affected groups.
#[derive(Default)]
pub(crate) struct Change {
    /// Groups whose `member` tuples may differ.
    pub affected: BTreeSet<String>,
    /// Users deactivated or deleted: every managed tuple they hold is deleted.
    pub wipe_users: BTreeSet<String>,
    /// Groups deleted: every managed tuple on them or held by their userset is deleted.
    pub wipe_groups: BTreeSet<String>,
}

#[derive(serde::Serialize, Debug, PartialEq, Eq)]
pub struct SyncSummary {
    pub written: usize,
    pub deleted: usize,
}

impl AppState {
    /// Build the state, loading the state file when there is one. Returns whether it held
    /// a previous state.
    pub fn new(config: &Config) -> Result<(Arc<Self>, bool), String> {
        let token = config.bearer_token()?;
        let fga = OpenFgaClient::new(
            &config.openfga_api_url,
            &config.openfga_store_id,
            config.openfga_authorization_model_id.clone(),
            config.openfga_api_token.clone(),
        )
        .map_err(|err| err.to_string())?;
        let loaded = match &config.state_file {
            Some(path) => Store::load(path)
                .map_err(|err| format!("Unable to load {}: {err}", path.display()))?,
            None => None,
        };
        let had_state = loaded.is_some();
        Ok((
            Arc::new(Self {
                store: Mutex::new(loaded.unwrap_or_default()),
                fga,
                token,
                state_file: config.state_file.clone(),
            }),
            had_state,
        ))
    }

    pub(crate) fn authorized(&self, header: Option<&str>) -> bool {
        let Some(presented) = header.and_then(|value| value.strip_prefix("Bearer ")) else {
            return false;
        };
        presented.as_bytes().ct_eq(self.token.as_bytes()).into()
    }

    async fn persist(&self, store: &Store) -> Result<(), String> {
        let Some(path) = self.state_file.clone() else {
            return Ok(());
        };
        let store = store.clone();
        tokio::task::spawn_blocking(move || store.save(&path))
            .await
            .map_err(|err| err.to_string())?
            .map_err(|err| format!("Unable to save the state: {err}"))
    }

    /// Managed tuples to delete for wiped users and groups, as they are in OpenFGA. Only
    /// `member` tuples on groups are read, so the tuples of applications are never deleted.
    async fn wiped_tuples(&self, change: &Change) -> Result<BTreeSet<TupleKey>, OpenFgaError> {
        let mut filters: Vec<ReadFilter> = change
            .wipe_users
            .iter()
            .map(|user| Store::managed_held_by(&user_subject(user)))
            .collect();
        for group in &change.wipe_groups {
            filters.push(Store::managed_on(group));
            filters.push(Store::managed_held_by(&group_userset(group)));
        }
        let mut deletes = BTreeSet::new();
        for filter in &filters {
            deletes.extend(
                self.fga
                    .read(Some(filter))
                    .await?
                    .into_iter()
                    .filter(Store::is_managed),
            );
        }
        Ok(deletes)
    }

    /// Apply `next` in place of `current`: write the tuple changes to OpenFGA first, and
    /// only then keep `next`, so that a failed write leaves the adapter unchanged and the
    /// request can be retried.
    pub(crate) async fn commit(
        &self,
        current: &mut Store,
        next: Store,
        change: &Change,
    ) -> Result<(), String> {
        let before = current.tuples_of(&change.affected);
        let after = next.tuples_of(&change.affected);
        let mut deletes: BTreeSet<TupleKey> = before.difference(&after).cloned().collect();
        deletes.extend(
            self.wiped_tuples(change)
                .await
                .map_err(|err| err.to_string())?,
        );
        let writes: Vec<TupleKey> = after.difference(&before).cloned().collect();
        let deletes: Vec<TupleKey> = deletes
            .into_iter()
            .filter(|tuple| !after.contains(tuple))
            .collect();
        self.fga
            .write(&writes, &deletes)
            .await
            .map_err(|err| err.to_string())?;
        if !writes.is_empty() || !deletes.is_empty() {
            info!(
                written = writes.len(),
                deleted = deletes.len(),
                "Updated OpenFGA tuples"
            );
        }
        *current = next;
        self.persist(current).await
    }

    /// Make the managed tuples in OpenFGA match `next` (or the current store): write the
    /// missing `member` tuples and delete the managed ones that are not wanted, which
    /// covers the users that are inactive or gone and the groups that are gone. Tuples the
    /// adapter does not manage are never deleted.
    pub async fn full_sync(&self, next: Option<Store>) -> Result<SyncSummary, String> {
        let mut current = self.store.lock().await;
        let next = next.unwrap_or_else(|| current.clone());
        // OpenFGA can not read a relation across every object of a type without a user,
        // so the whole store is read and only the managed tuples are compared.
        let existing: BTreeSet<TupleKey> = self
            .fga
            .read(None)
            .await
            .map_err(|err| err.to_string())?
            .into_iter()
            .filter(Store::is_managed)
            .collect();
        let (writes, deletes) = Store::reconcile(&existing, &next.all_tuples());
        self.fga
            .write(&writes, &deletes)
            .await
            .map_err(|err| err.to_string())?;
        info!(
            written = writes.len(),
            deleted = deletes.len(),
            "Full sync to OpenFGA done"
        );
        *current = next;
        self.persist(&current).await?;
        Ok(SyncSummary {
            written: writes.len(),
            deleted: deletes.len(),
        })
    }
}

pub fn router(state: Arc<AppState>) -> Router {
    scim::router(state)
}

/// Run the adapter until `shutdown` completes.
pub async fn serve(
    config: Config,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    let (state, had_state) = AppState::new(&config)?;
    let listener = tokio::net::TcpListener::bind(&config.listen)
        .await
        .map_err(|err| format!("Unable to listen on {}: {err}", config.listen))?;
    info!(address = %config.listen, "SCIM to OpenFGA adapter listening");
    if had_state {
        // Catch up with changes to the OpenFGA store made while the adapter was down.
        let sync_state = state.clone();
        tokio::spawn(async move {
            if let Err(err) = sync_state.full_sync(None).await {
                warn!(%err, "Startup full sync to OpenFGA failed");
            }
        });
    }
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|err| err.to_string())
}
