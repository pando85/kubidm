//! This is configuration definitions and parser for the various unix integration
//! tools and services. This needs to support a number of use cases like pam/nss
//! modules parsing the config quickly and the unix daemon which has to connect to
//! various backend sources.
//!
//! To achieve this the configuration has two main sections - the configuration
//! specification which will be parsed by the tools, then the configuration as
//! relevant to that tool.

#[cfg(all(target_family = "unix", feature = "selinux"))]
use crate::selinux_util;
use crate::{constants::*, legacy, unix_passwd::UnixIntegrationError};
use kubidm_utils::read_secrets_file;
use serde::Deserialize;
use std::{
    fmt::{Display, Formatter},
    fs::File,
    io::{ErrorKind, Read},
    path::{Path, PathBuf},
};

#[derive(Debug, Copy, Clone)]
pub enum HomeAttr {
    Uuid,
    Spn,
    Name,
}

impl Display for HomeAttr {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                HomeAttr::Uuid => "UUID",
                HomeAttr::Spn => "SPN",
                HomeAttr::Name => "Name",
            }
        )
    }
}

#[derive(Debug, Copy, Clone)]
pub enum UidAttr {
    Name,
    Spn,
}

impl Display for UidAttr {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                UidAttr::Name => "Name",
                UidAttr::Spn => "SPN",
            }
        )
    }
}

#[derive(Debug, Clone, Default)]
pub enum HsmType {
    #[cfg_attr(not(feature = "tpm"), default)]
    Soft,
    #[cfg_attr(feature = "tpm", default)]
    TpmIfPossible,
    Tpm,
}

impl Display for HsmType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            HsmType::Soft => write!(f, "Soft"),
            HsmType::TpmIfPossible => write!(f, "Tpm if possible"),
            HsmType::Tpm => write!(f, "Tpm"),
        }
    }
}

// Allowed as the large enum is only short lived at startup to the true config
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum ConfigUntagged {
    Versioned(ConfigVersion),
    Legacy(ConfigInt),
}

/// Top level keys understood by the version 2 configuration. Used to warn about
/// keys that are ignored (for example a misspelt provider section).
const CONFIG_V2_KEYS: &[&str] = &[
    "version",
    "cache_db_path",
    "db_path",
    "sock_path",
    "task_sock_path",
    "cache_timeout",
    "default_shell",
    "home_prefix",
    "home_mount_prefix",
    "home_attr",
    "home_alias",
    "home_strategy",
    "use_etc_skel",
    "uid_attr_map",
    "gid_attr_map",
    "selinux",
    "hsm_pin_path",
    "hsm_type",
    "tpm_tcti_name",
    "kubidm",
    "kanidm",
];

impl ConfigUntagged {
    /// Parse the configuration, selecting the parser from the `version` key.
    ///
    /// A configuration that declares a version is only ever parsed as that version.
    /// Falling back to the legacy (v1) parser would silently discard the provider
    /// section, and with it `pam_allowed_login_groups`, locking every user out.
    fn parse(contents: &str, config_path: &Path) -> Result<Self, UnixIntegrationError> {
        let table: toml::Table = toml::from_str(contents).map_err(|err| {
            error!("Unable to parse {} as TOML: {}", config_path.display(), err);
            UnixIntegrationError
        })?;

        match table.get("version") {
            None => toml::from_str::<ConfigInt>(contents)
                .map(ConfigUntagged::Legacy)
                .map_err(|err| {
                    error!(
                        "Unable to parse {} as a legacy (version 1) configuration: {}",
                        config_path.display(),
                        err
                    );
                    UnixIntegrationError
                }),
            Some(toml::Value::String(version)) if version == "2" => {
                let unknown_keys: Vec<&str> = table
                    .keys()
                    .map(String::as_str)
                    .filter(|key| !CONFIG_V2_KEYS.contains(key))
                    .collect();
                if !unknown_keys.is_empty() {
                    warn!(
                        ?unknown_keys,
                        "{} contains unknown options that will be ignored",
                        config_path.display()
                    );
                }

                toml::from_str::<ConfigVersion>(contents)
                    .map(ConfigUntagged::Versioned)
                    .map_err(|err| {
                        error!(
                            "Unable to parse {} as a version 2 configuration: {}",
                            config_path.display(),
                            err
                        );
                        error!("Refusing to continue with a partially parsed configuration, fix the errors above.");
                        UnixIntegrationError
                    })
            }
            Some(version) => {
                error!(
                    "{} declares an unsupported configuration version {}, expected version = '2'",
                    config_path.display(),
                    version
                );
                Err(UnixIntegrationError)
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "version")]
enum ConfigVersion {
    #[serde(rename = "2")]
    V2 {
        #[serde(flatten)]
        values: ConfigV2,
    },
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
enum HomeStrategyV2 {
    #[default]
    Symlink,
    #[serde(alias = "bind_mount")]
    BindMount,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
/// This is the version 2 of the JSON configuration specification for the unixd suite.
struct ConfigV2 {
    cache_db_path: Option<String>,
    db_path: Option<String>,
    sock_path: Option<String>,
    task_sock_path: Option<String>,

    cache_timeout: Option<u64>,

    default_shell: Option<String>,
    home_prefix: Option<String>,
    home_mount_prefix: Option<String>,
    home_attr: Option<String>,
    home_alias: Option<String>,
    #[serde(default)]
    home_strategy: HomeStrategyV2,
    use_etc_skel: Option<bool>,
    uid_attr_map: Option<String>,
    gid_attr_map: Option<String>,
    selinux: Option<bool>,

    hsm_pin_path: Option<PathBuf>,
    hsm_type: Option<String>,
    tpm_tcti_name: Option<String>,

    /// Upstream Kanidm configurations name this section `[kanidm]`.
    #[serde(alias = "kanidm")]
    kubidm: Option<KubidmConfigV2>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct GroupMap {
    pub local: String,
    pub with: String,
}

/// A Kubidm account that may sign in although its uid belongs to a local account.
#[derive(Clone, Debug, Deserialize)]
pub struct SharedUid {
    /// The name of the local account.
    pub local: String,
    /// The name, SPN or UUID of the Kubidm account.
    pub with: String,
}

#[derive(Debug, Deserialize)]
struct KubidmConfigV2 {
    conn_timeout: Option<u64>,
    request_timeout: Option<u64>,
    pam_allowed_login_groups: Option<Vec<String>>,
    #[serde(default)]
    map_group: Vec<GroupMap>,
    #[serde(default)]
    allow_shared_uid: Vec<SharedUid>,
    service_account_token_path: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
/// This is the version 1 of the JSON configuration specification for the unixd suite.
struct ConfigInt {
    db_path: Option<String>,
    sock_path: Option<String>,
    task_sock_path: Option<String>,
    conn_timeout: Option<u64>,
    request_timeout: Option<u64>,
    cache_timeout: Option<u64>,
    pam_allowed_login_groups: Option<Vec<String>>,
    default_shell: Option<String>,
    home_prefix: Option<String>,
    home_mount_prefix: Option<String>,
    home_attr: Option<String>,
    home_alias: Option<String>,
    use_etc_skel: Option<bool>,
    uid_attr_map: Option<String>,
    gid_attr_map: Option<String>,
    selinux: Option<bool>,
    #[serde(default)]
    allow_local_account_override: Vec<String>,

    hsm_pin_path: Option<PathBuf>,
    hsm_type: Option<String>,
    tpm_tcti_name: Option<String>,

    // Detect and warn on values in these places - this is to catch
    // when someone is using a v2 value on a v1 config.
    #[serde(default)]
    cache_db_path: Option<toml::value::Value>,
    #[serde(default, alias = "kanidm")]
    kubidm: Option<toml::value::Value>,
}

// ========================================================================

#[derive(Debug)]
/// This is the parsed Kubidm provider configuration that the Unixd resolver
/// will use to connect to Kubidm.
pub struct KubidmConfig {
    pub conn_timeout: u64,
    pub request_timeout: u64,
    pub pam_allowed_login_groups: Vec<String>,
    pub map_group: Vec<GroupMap>,
    pub allow_shared_uid: Vec<SharedUid>,
    pub service_account_token: Option<String>,
}

#[derive(Debug, Default)]
pub enum HomeStrategy {
    #[default]
    Symlink,
    #[cfg(target_os = "linux")]
    BindMount,
}

#[derive(Debug)]
/// This is the parsed configuration for the Unixd resolver.
pub struct UnixdConfig {
    pub cache_db_path: String,
    pub db_path: String,
    pub sock_path: String,
    pub task_sock_path: String,
    pub cache_timeout: u64,
    pub unix_sock_timeout: u64,
    pub default_shell: String,
    pub home_prefix: PathBuf,
    pub home_mount_prefix: Option<PathBuf>,
    pub home_attr: HomeAttr,
    pub home_alias: Option<HomeAttr>,
    pub home_strategy: HomeStrategy,
    pub use_etc_skel: bool,
    pub uid_attr_map: UidAttr,
    pub gid_attr_map: UidAttr,
    pub selinux: bool,
    pub hsm_type: HsmType,
    pub hsm_pin_path: PathBuf,
    pub tpm_tcti_name: String,
    pub kubidm_config: Option<KubidmConfig>,
}

impl Default for UnixdConfig {
    fn default() -> Self {
        UnixdConfig::new()
    }
}

/// How long the PAM and NSS modules and the tools wait for the resolver, in seconds.
///
/// When the server does not answer, the resolver waits for the whole request timeout before it uses
/// what it has cached. Whoever asked must still be there then.
fn unix_sock_timeout(conn_timeout: Option<u64>, request_timeout: Option<u64>) -> u64 {
    const MARGIN: u64 = 2;

    let conn_timeout = conn_timeout.unwrap_or(DEFAULT_CONN_TIMEOUT);
    let request_timeout = request_timeout.unwrap_or(DEFAULT_CONN_TIMEOUT * 2);

    conn_timeout
        .saturating_mul(2)
        .max(request_timeout)
        .saturating_add(MARGIN)
}

impl Display for UnixdConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "cache_db_path: {}", self.cache_db_path)?;
        writeln!(f, "sock_path: {}", self.sock_path)?;
        writeln!(f, "task_sock_path: {}", self.task_sock_path)?;
        writeln!(f, "unix_sock_timeout: {}", self.unix_sock_timeout)?;
        writeln!(f, "cache_timeout: {}", self.cache_timeout)?;
        writeln!(f, "default_shell: {}", self.default_shell)?;
        writeln!(f, "home_strategy: {:?}", self.home_strategy)?;
        writeln!(f, "home_prefix: {:?}", self.home_prefix)?;
        match self.home_mount_prefix.as_deref() {
            Some(val) => writeln!(f, "home_mount_prefix: {val:?}")?,
            None => writeln!(f, "home_mount_prefix: unset")?,
        }
        writeln!(f, "home_attr: {}", self.home_attr)?;
        match self.home_alias {
            Some(val) => writeln!(f, "home_alias: {val}")?,
            None => writeln!(f, "home_alias: unset")?,
        }

        writeln!(f, "uid_attr_map: {}", self.uid_attr_map)?;
        writeln!(f, "gid_attr_map: {}", self.gid_attr_map)?;

        writeln!(f, "hsm_type: {}", self.hsm_type)?;
        writeln!(f, "tpm_tcti_name: {}", self.tpm_tcti_name)?;

        writeln!(f, "selinux: {}", self.selinux)?;

        if let Some(kconfig) = &self.kubidm_config {
            writeln!(f, "kubidm: enabled")?;
            writeln!(
                f,
                "kubidm pam_allowed_login_groups: {:#?}",
                kconfig.pam_allowed_login_groups
            )?;
            for SharedUid { local, with } in &kconfig.allow_shared_uid {
                writeln!(f, "kubidm allow_shared_uid: {with} as local {local}")?;
            }
            writeln!(f, "kubidm conn_timeout: {}", kconfig.conn_timeout)?;
            writeln!(f, "kubidm request_timeout: {}", kconfig.request_timeout)?;
        } else {
            writeln!(f, "kubidm: disabled")?;
        };

        Ok(())
    }
}

impl UnixdConfig {
    pub fn new() -> Self {
        let cache_db_path = match kubidm_legacy_env::var("KUBIDM_CACHE_DB_PATH").ok_or(()) {
            Ok(val) => val,
            Err(_) => DEFAULT_CACHE_DB_PATH.into(),
        };
        let db_path = match kubidm_legacy_env::var("KUBIDM_DB_PATH").ok_or(()) {
            Ok(val) => val,
            Err(_) => DEFAULT_PERSISTENT_DB_PATH.into(),
        };
        let hsm_pin_path = match kubidm_legacy_env::var("KUBIDM_HSM_PIN_PATH").ok_or(()) {
            Ok(val) => val,
            Err(_) => DEFAULT_HSM_PIN_PATH.into(),
        };

        let hsm_pin_path = PathBuf::from(hsm_pin_path);

        UnixdConfig {
            cache_db_path,
            db_path,
            sock_path: DEFAULT_SOCK_PATH.to_string(),
            task_sock_path: DEFAULT_TASK_SOCK_PATH.to_string(),
            unix_sock_timeout: unix_sock_timeout(None, None),
            cache_timeout: DEFAULT_CACHE_TIMEOUT,
            default_shell: DEFAULT_SHELL.to_string(),
            home_prefix: DEFAULT_HOME_PREFIX.into(),
            home_mount_prefix: None,
            home_attr: DEFAULT_HOME_ATTR,
            home_alias: DEFAULT_HOME_ALIAS,
            home_strategy: HomeStrategy::default(),
            use_etc_skel: DEFAULT_USE_ETC_SKEL,
            uid_attr_map: DEFAULT_UID_ATTR_MAP,
            gid_attr_map: DEFAULT_GID_ATTR_MAP,
            selinux: DEFAULT_SELINUX,
            hsm_pin_path,
            hsm_type: HsmType::default(),
            tpm_tcti_name: DEFAULT_TPM_TCTI_NAME.to_string(),

            kubidm_config: None,
        }
    }

    pub fn read_options_from_optional_config<P: AsRef<Path> + std::fmt::Debug>(
        self,
        config_path: P,
    ) -> Result<Self, UnixIntegrationError> {
        let config_path = legacy::resolve_config_path(config_path.as_ref());
        debug!("Attempting to load configuration from {:#?}", &config_path);
        let mut f = match File::open(&config_path) {
            Ok(f) => {
                debug!("Successfully opened configuration file {:#?}", &config_path);
                f
            }
            Err(e) => {
                match e.kind() {
                    ErrorKind::NotFound => {
                        debug!(
                            "Configuration file {:#?} not found, skipping.",
                            &config_path
                        );
                    }
                    ErrorKind::PermissionDenied => {
                        warn!(
                            "Permission denied loading configuration file {:#?}, skipping.",
                            &config_path
                        );
                    }
                    _ => {
                        debug!(
                            "Unable to open config file {:#?} [{:?}], skipping ...",
                            &config_path, e
                        );
                    }
                };
                return Ok(self);
            }
        };

        let mut contents = String::new();
        f.read_to_string(&mut contents).map_err(|e| {
            error!("{:?}", e);
            UnixIntegrationError
        })?;

        let config = ConfigUntagged::parse(contents.as_str(), &config_path)?;

        match config {
            ConfigUntagged::Legacy(config) => self.apply_from_config_legacy(config),
            ConfigUntagged::Versioned(ConfigVersion::V2 { values }) => {
                self.apply_from_config_v2(values)
            }
        }
    }

    /// When the cache database is at its default location and does not exist yet,
    /// continue with an existing upstream Kanidm cache database (and its HSM pin)
    /// so that cached credentials and machine keys keep working.
    pub fn apply_legacy_state_paths(self) -> Self {
        let (cache_db_path, hsm_pin_path) = legacy::select_default_state_paths(
            &self.cache_db_path,
            self.hsm_pin_path.to_str().unwrap_or_default(),
        );
        UnixdConfig {
            cache_db_path,
            hsm_pin_path: PathBuf::from(hsm_pin_path),
            ..self
        }
    }

    fn apply_from_config_legacy(self, config: ConfigInt) -> Result<Self, UnixIntegrationError> {
        if config.kubidm.is_some() || config.cache_db_path.is_some() {
            error!("You are using version=\"2\" options in a legacy config. THESE WILL NOT WORK.");
            return Err(UnixIntegrationError);
        }

        let map_group = config
            .allow_local_account_override
            .iter()
            .map(|name| GroupMap {
                local: name.clone(),
                with: name.clone(),
            })
            .collect();

        let kubidm_config = Some(KubidmConfig {
            conn_timeout: config.conn_timeout.unwrap_or(DEFAULT_CONN_TIMEOUT),
            request_timeout: config.request_timeout.unwrap_or(DEFAULT_CONN_TIMEOUT * 2),
            pam_allowed_login_groups: config.pam_allowed_login_groups.unwrap_or_default(),
            map_group,
            allow_shared_uid: Vec::new(),
            service_account_token: None,
        });

        // Now map the values into our config.
        Ok(UnixdConfig {
            db_path: self.db_path,
            cache_db_path: config.db_path.unwrap_or(self.cache_db_path),
            sock_path: config.sock_path.unwrap_or(self.sock_path),
            task_sock_path: config.task_sock_path.unwrap_or(self.task_sock_path),
            unix_sock_timeout: unix_sock_timeout(None, None),
            cache_timeout: config.cache_timeout.unwrap_or(self.cache_timeout),
            default_shell: config.default_shell.unwrap_or(self.default_shell),
            home_prefix: config
                .home_prefix
                .map(|p| p.into())
                .unwrap_or(self.home_prefix.clone()),
            home_mount_prefix: config.home_mount_prefix.map(|p| p.into()),
            home_attr: config
                .home_attr
                .and_then(|v| match v.as_str() {
                    "uuid" => Some(HomeAttr::Uuid),
                    "spn" => Some(HomeAttr::Spn),
                    "name" => Some(HomeAttr::Name),
                    _ => {
                        warn!("Invalid home_attr configured, using default ...");
                        None
                    }
                })
                .unwrap_or(self.home_attr),
            home_alias: config
                .home_alias
                .and_then(|v| match v.as_str() {
                    "none" => Some(None),
                    "uuid" => Some(Some(HomeAttr::Uuid)),
                    "spn" => Some(Some(HomeAttr::Spn)),
                    "name" => Some(Some(HomeAttr::Name)),
                    _ => {
                        warn!("Invalid home_alias configured, using default ...");
                        None
                    }
                })
                .unwrap_or(self.home_alias),
            home_strategy: HomeStrategy::default(),
            use_etc_skel: config.use_etc_skel.unwrap_or(self.use_etc_skel),
            uid_attr_map: config
                .uid_attr_map
                .and_then(|v| match v.as_str() {
                    "spn" => Some(UidAttr::Spn),
                    "name" => Some(UidAttr::Name),
                    _ => {
                        warn!("Invalid uid_attr_map configured, using default ...");
                        None
                    }
                })
                .unwrap_or(self.uid_attr_map),
            gid_attr_map: config
                .gid_attr_map
                .and_then(|v| match v.as_str() {
                    "spn" => Some(UidAttr::Spn),
                    "name" => Some(UidAttr::Name),
                    _ => {
                        warn!("Invalid gid_attr_map configured, using default ...");
                        None
                    }
                })
                .unwrap_or(self.gid_attr_map),
            selinux: match config.selinux.unwrap_or(self.selinux) {
                #[cfg(all(target_family = "unix", feature = "selinux"))]
                true => selinux_util::supported(),
                _ => false,
            },
            hsm_pin_path: config.hsm_pin_path.unwrap_or(self.hsm_pin_path),
            hsm_type: config
                .hsm_type
                .and_then(|v| match v.as_str() {
                    "soft" => Some(HsmType::Soft),
                    "tpm_if_possible" => Some(HsmType::TpmIfPossible),
                    "tpm" => Some(HsmType::Tpm),
                    _ => {
                        warn!("Invalid hsm_type configured, using default ...");
                        None
                    }
                })
                .unwrap_or(self.hsm_type),
            tpm_tcti_name: config
                .tpm_tcti_name
                .unwrap_or(DEFAULT_TPM_TCTI_NAME.to_string()),
            kubidm_config,
        })
    }

    fn apply_from_config_v2(self, config: ConfigV2) -> Result<Self, UnixIntegrationError> {
        let kubidm_config = if let Some(kconfig) = config.kubidm {
            let service_account_token_path_env =
                match kubidm_legacy_env::var("KUBIDM_SERVICE_ACCOUNT_TOKEN_PATH").ok_or(()) {
                    Ok(val) => val.into(),
                    Err(_) => DEFAULT_KUBIDM_SERVICE_ACCOUNT_TOKEN_PATH.into(),
                };

            let service_account_token_path: PathBuf = kconfig
                .service_account_token_path
                .unwrap_or(service_account_token_path_env);

            let service_account_token = if service_account_token_path.exists() {
                let token_string =
                    read_secrets_file(&service_account_token_path).map_err(|err| {
                        error!(
                            ?err,
                            "Unable to open and read service account token file '{}'",
                            service_account_token_path.display()
                        );
                        UnixIntegrationError
                    })?;

                Some(token_string)
            } else {
                // The file does not exist, there is no token to use.
                None
            };

            Some(KubidmConfig {
                conn_timeout: kconfig.conn_timeout.unwrap_or(DEFAULT_CONN_TIMEOUT),
                request_timeout: kconfig.request_timeout.unwrap_or(DEFAULT_CONN_TIMEOUT * 2),
                pam_allowed_login_groups: kconfig.pam_allowed_login_groups.unwrap_or_default(),
                map_group: kconfig.map_group,
                allow_shared_uid: kconfig.allow_shared_uid,
                service_account_token,
            })
        } else {
            error!(
                "You are using a version 2 config without a 'kubidm' section. USERS CANNOT AUTH."
            );
            None
        };

        // Now map the values into our config.
        Ok(UnixdConfig {
            cache_db_path: config.cache_db_path.unwrap_or(self.cache_db_path),
            db_path: config.db_path.unwrap_or(self.db_path),
            sock_path: config.sock_path.unwrap_or(self.sock_path),
            task_sock_path: config.task_sock_path.unwrap_or(self.task_sock_path),
            unix_sock_timeout: unix_sock_timeout(None, None),
            cache_timeout: config.cache_timeout.unwrap_or(self.cache_timeout),
            default_shell: config.default_shell.unwrap_or(self.default_shell),
            home_prefix: config
                .home_prefix
                .map(|p| p.into())
                .unwrap_or(self.home_prefix.clone()),
            home_mount_prefix: config.home_mount_prefix.map(|p| p.into()),
            home_attr: config
                .home_attr
                .and_then(|v| match v.as_str() {
                    "uuid" => Some(HomeAttr::Uuid),
                    "spn" => Some(HomeAttr::Spn),
                    "name" => Some(HomeAttr::Name),
                    _ => {
                        warn!("Invalid home_attr configured, using default ...");
                        None
                    }
                })
                .unwrap_or(self.home_attr),
            home_alias: config
                .home_alias
                .and_then(|v| match v.as_str() {
                    "none" => Some(None),
                    "uuid" => Some(Some(HomeAttr::Uuid)),
                    "spn" => Some(Some(HomeAttr::Spn)),
                    "name" => Some(Some(HomeAttr::Name)),
                    _ => {
                        warn!("Invalid home_alias configured, using default ...");
                        None
                    }
                })
                .unwrap_or(self.home_alias),
            home_strategy: match config.home_strategy {
                HomeStrategyV2::Symlink => HomeStrategy::Symlink,
                #[cfg(target_os = "linux")]
                HomeStrategyV2::BindMount => HomeStrategy::BindMount,
                #[cfg(not(target_os = "linux"))]
                HomeStrategyV2::BindMount => {
                    warn!("Bind mounts not supported on this operating system - falling back to symlink for home directories");
                    HomeStrategy::Symlink
                }
            },
            use_etc_skel: config.use_etc_skel.unwrap_or(self.use_etc_skel),
            uid_attr_map: config
                .uid_attr_map
                .and_then(|v| match v.as_str() {
                    "spn" => Some(UidAttr::Spn),
                    "name" => Some(UidAttr::Name),
                    _ => {
                        warn!("Invalid uid_attr_map configured, using default ...");
                        None
                    }
                })
                .unwrap_or(self.uid_attr_map),
            gid_attr_map: config
                .gid_attr_map
                .and_then(|v| match v.as_str() {
                    "spn" => Some(UidAttr::Spn),
                    "name" => Some(UidAttr::Name),
                    _ => {
                        warn!("Invalid gid_attr_map configured, using default ...");
                        None
                    }
                })
                .unwrap_or(self.gid_attr_map),
            selinux: match config.selinux.unwrap_or(self.selinux) {
                #[cfg(all(target_family = "unix", feature = "selinux"))]
                true => selinux_util::supported(),
                _ => false,
            },
            hsm_pin_path: config.hsm_pin_path.unwrap_or(self.hsm_pin_path),
            hsm_type: config
                .hsm_type
                .and_then(|v| match v.as_str() {
                    "soft" => Some(HsmType::Soft),
                    "tpm_if_possible" => Some(HsmType::TpmIfPossible),
                    "tpm" => Some(HsmType::Tpm),
                    _ => {
                        warn!("Invalid hsm_type configured, using default ...");
                        None
                    }
                })
                .unwrap_or(self.hsm_type),
            tpm_tcti_name: config
                .tpm_tcti_name
                .unwrap_or(DEFAULT_TPM_TCTI_NAME.to_string()),
            kubidm_config,
        })
    }
}

#[derive(Debug)]
/// This is the parsed configuration that will be used by pam/nss tools that need fast access to
/// only the socket and timeout information related to the resolver.
pub struct PamNssConfig {
    pub sock_path: String,
    // pub conn_timeout: u64,
    pub unix_sock_timeout: u64,
}

impl Default for PamNssConfig {
    fn default() -> Self {
        PamNssConfig::new()
    }
}

impl Display for PamNssConfig {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "sock_path: {}", self.sock_path)?;
        writeln!(f, "unix_sock_timeout: {}", self.unix_sock_timeout)
    }
}

impl PamNssConfig {
    pub fn new() -> Self {
        PamNssConfig {
            sock_path: DEFAULT_SOCK_PATH.to_string(),
            unix_sock_timeout: unix_sock_timeout(None, None),
        }
    }

    pub fn read_options_from_optional_config<P: AsRef<Path> + std::fmt::Debug>(
        self,
        config_path: P,
    ) -> Result<Self, UnixIntegrationError> {
        let config_path = legacy::resolve_config_path(config_path.as_ref());
        debug!("Attempting to load configuration from {:#?}", &config_path);
        let mut f = match File::open(&config_path) {
            Ok(f) => {
                debug!("Successfully opened configuration file {:#?}", &config_path);
                f
            }
            Err(e) => {
                match e.kind() {
                    ErrorKind::NotFound => {
                        debug!(
                            "Configuration file {:#?} not found, skipping.",
                            &config_path
                        );
                    }
                    ErrorKind::PermissionDenied => {
                        warn!(
                            "Permission denied loading configuration file {:#?}, skipping.",
                            &config_path
                        );
                    }
                    _ => {
                        debug!(
                            "Unable to open config file {:#?} [{:?}], skipping ...",
                            &config_path, e
                        );
                    }
                };
                return Ok(self);
            }
        };

        let mut contents = String::new();
        f.read_to_string(&mut contents).map_err(|e| {
            error!("{:?}", e);
            UnixIntegrationError
        })?;

        let config = ConfigUntagged::parse(contents.as_str(), &config_path)?;

        match config {
            ConfigUntagged::Legacy(config) => self.apply_from_config_legacy(config),
            ConfigUntagged::Versioned(ConfigVersion::V2 { values }) => {
                self.apply_from_config_v2(values)
            }
        }
    }

    fn apply_from_config_legacy(self, config: ConfigInt) -> Result<Self, UnixIntegrationError> {
        // Now map the values into our config.
        Ok(PamNssConfig {
            sock_path: config.sock_path.unwrap_or(self.sock_path),
            unix_sock_timeout: unix_sock_timeout(config.conn_timeout, config.request_timeout),
        })
    }

    fn apply_from_config_v2(self, config: ConfigV2) -> Result<Self, UnixIntegrationError> {
        let kubidm = config.kubidm.as_ref();
        let unix_sock_timeout = unix_sock_timeout(
            kubidm.and_then(|kconfig| kconfig.conn_timeout),
            kubidm.and_then(|kconfig| kconfig.request_timeout),
        );

        // Now map the values into our config.
        Ok(PamNssConfig {
            sock_path: config.sock_path.unwrap_or(self.sock_path),
            unix_sock_timeout,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    const UPSTREAM_FIXTURES: &str =
        concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/kanidm-v1.12.4/");

    #[test]
    fn test_upstream_v2_config_with_kanidm_section() {
        // An unmodified upstream /etc/kanidm/unixd uses a `[kanidm]` section. This
        // must be honoured, never silently reparsed as a v1 config (which drops the
        // section and with it pam_allowed_login_groups, locking every user out).
        let cfg = UnixdConfig::new()
            .read_options_from_optional_config(format!("{UPSTREAM_FIXTURES}unixd"))
            .expect("upstream v1.12.4 unixd example must parse");

        let kconfig = cfg
            .kubidm_config
            .expect("the [kanidm] provider section must be enabled");
        assert_eq!(kconfig.pam_allowed_login_groups, vec!["posix_group"]);
    }

    #[test]
    fn test_upstream_example_configs_parse() {
        // Every upstream unixd example parses, for both the daemon and pam/nss.
        for name in ["unixd", "unixd-safe-default", "unixd.macos"] {
            let path = format!("{UPSTREAM_FIXTURES}{name}");
            UnixdConfig::new()
                .read_options_from_optional_config(&path)
                .unwrap_or_else(|_| panic!("upstream {name} must parse"));
            PamNssConfig::new()
                .read_options_from_optional_config(&path)
                .unwrap_or_else(|_| panic!("upstream {name} must parse for pam/nss"));
        }

        // The upstream v1 (legacy) example keeps its allowed groups.
        let cfg = UnixdConfig::new()
            .read_options_from_optional_config(format!("{UPSTREAM_FIXTURES}unixd.macos"))
            .expect("upstream legacy example must parse");
        let kconfig = cfg
            .kubidm_config
            .expect("legacy configs enable the provider");
        assert_eq!(kconfig.pam_allowed_login_groups, vec!["posix_group"]);
        assert_eq!(cfg.sock_path, "/tmp/kanidm_unixd.sock");
    }

    fn parse_str(contents: &str) -> Result<UnixdConfig, UnixIntegrationError> {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("unixd");
        std::fs::write(&path, contents).expect("write config");
        UnixdConfig::new().read_options_from_optional_config(&path)
    }

    #[test]
    fn test_v2_config_never_falls_back_to_v1() {
        // A v2 config with a broken provider section previously fell through to the
        // v1 parser, which ignored the section and produced an empty
        // pam_allowed_login_groups. It must now fail loudly instead.
        for contents in [
            "version = '2'\n[kanidm]\npam_allowed_login_groups = \"posix_group\"\n",
            "version = '2'\n[kubidm]\npam_allowed_login_groups = \"posix_group\"\n",
            "version = '2'\ncache_timeout = \"soon\"\n[kanidm]\npam_allowed_login_groups = [\"g\"]\n",
            "version = '3'\n[kanidm]\npam_allowed_login_groups = [\"g\"]\n",
            "version = 2\n[kanidm]\npam_allowed_login_groups = [\"g\"]\n",
        ] {
            assert!(
                parse_str(contents).is_err(),
                "config must be rejected: {contents}"
            );
        }
    }

    #[test]
    fn test_v2_provider_section_names() {
        for section in ["kanidm", "kubidm"] {
            let cfg = parse_str(&format!(
                "version = '2'\n[{section}]\npam_allowed_login_groups = [\"g\"]\n[[{section}.map_group]]\nlocal = \"a\"\nwith = \"b\"\n[[{section}.allow_shared_uid]]\nlocal = \"c\"\nwith = \"d\"\n"
            ))
            .expect("must parse");
            let kconfig = cfg.kubidm_config.expect("provider enabled");
            assert_eq!(kconfig.pam_allowed_login_groups, vec!["g"]);
            assert_eq!(kconfig.map_group.len(), 1);
            assert_eq!(kconfig.allow_shared_uid.len(), 1);
            assert_eq!(kconfig.allow_shared_uid[0].local, "c");
            assert_eq!(kconfig.allow_shared_uid[0].with, "d");
        }

        // Both names at once is ambiguous and must be rejected.
        assert!(parse_str(
            "version = '2'\n[kanidm]\npam_allowed_login_groups = [\"a\"]\n[kubidm]\npam_allowed_login_groups = [\"b\"]\n"
        )
        .is_err());

        // v2 options in a legacy config are still rejected, whatever the name.
        assert!(parse_str("[kanidm]\npam_allowed_login_groups = [\"a\"]\n").is_err());
    }

    #[test]
    fn test_pam_nss_config_kanidm_section() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("unixd");
        std::fs::write(
            &path,
            "version = '2'\nsock_path = \"/run/x/sock\"\n[kanidm]\nconn_timeout = 7\n",
        )
        .expect("write config");
        let cfg = PamNssConfig::new()
            .read_options_from_optional_config(&path)
            .expect("must parse");
        assert_eq!(cfg.sock_path, "/run/x/sock");
        assert_eq!(cfg.unix_sock_timeout, 16);
    }

    #[test]
    fn test_unix_sock_timeout_is_longer_than_a_request() {
        let default_request_timeout = DEFAULT_CONN_TIMEOUT * 2;
        for (conn, request) in [
            (None, None),
            (Some(1), None),
            (Some(1), Some(30)),
            (None, Some(1)),
        ] {
            assert!(
                unix_sock_timeout(conn, request) > request.unwrap_or(default_request_timeout),
                "{conn:?} {request:?}"
            );
        }
        assert!(unix_sock_timeout(Some(u64::MAX), None) > 0);
    }

    #[test]
    fn test_load_example_configs() {
        // Test the various included configs

        let examples_dir = env!("CARGO_MANIFEST_DIR").to_string() + "/../../examples/";

        for file in PathBuf::from(&examples_dir)
            .canonicalize()
            .unwrap_or_else(|_| panic!("Can't find examples dir at {examples_dir}"))
            .read_dir()
            .expect("Can't read examples dir!")
        {
            let file = file.unwrap();
            let filename = file.file_name().into_string().unwrap();
            if filename.starts_with("unixd") {
                print!("Checking that {filename} parses as a valid config...");

                UnixdConfig::new()
                    .read_options_from_optional_config(file.path())
                    .inspect_err(|e| {
                        println!("Failed to parse: {e:?}");
                    })
                    .expect("Failed to parse!");
                println!("OK");
            }
        }
    }
}
