use kubidm_proto::{compat::resolve_with_legacy_fallback, constants::DEFAULT_CLIENT_CONFIG_PATH};
/// Falls back to the legacy Kanidm path (`/etc/kanidm/...`) when this does not exist.
pub const DEFAULT_LDAP_CONFIG_PATH: &str = "/etc/kubidm/ldap-sync";

#[derive(Debug, clap::Parser, Clone)]
#[clap(about = "Kubidm LDAP Sync Driver")]
pub struct Opt {
    /// Enable debugging of the sync driver
    #[clap(short, long, env = "KUBIDM_DEBUG")]
    pub debug: bool,
    /// Path to the client config file.
    #[clap(short, long, value_parser, default_value_os_t = resolve_with_legacy_fallback(DEFAULT_CLIENT_CONFIG_PATH).into())]
    pub client_config: PathBuf,

    /// Path to the ldap-sync config file.
    #[clap(short, long, value_parser, default_value_os_t = resolve_with_legacy_fallback(DEFAULT_LDAP_CONFIG_PATH).into())]
    pub ldap_sync_config: PathBuf,

    /// Dump the ldap protocol inputs, as well as the scim outputs. This can be used
    /// to create test cases for testing the parser.
    ///
    /// No actions are taken on the kubidm instance, this is purely a dump of the
    /// state in/out.
    #[clap(short, long, hide = true)]
    pub proto_dump: bool,

    /// Read entries from ldap, and check the connection to kubidm, but take no actions against
    /// kubidm that would change state.
    #[clap(short = 'n')]
    pub dry_run: bool,

    /// Run in scheduled mode, where the sync tool will periodically attempt to sync between
    /// LDAP and Kubidm.
    #[clap(long = "schedule")]
    pub schedule: bool,

    /// Skip the root user permission check.
    #[clap(short, long, hide = true)]
    pub skip_root_check: bool,
}
