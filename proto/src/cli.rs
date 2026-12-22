use crate::branding::BrandingSetting;
use crate::internal::FsType;
use clap::Parser;

#[derive(Debug, Parser, Clone)]
pub struct KubidmdCli {
    #[clap(
        env = "KUBIDM_LOG_LEVEL",
        global = true,
        help = "Specify the log level (info, debug, trace)"
    )]
    pub log_level: Option<sketching::LogLevel>,

    #[clap(
        env = "KUBIDM_OTEL_GRPC_ENDPOINT",
        global = true,
        help = "Specify the OpenTelemetry gRPC endpoint (ip/hostname:port)"
    )]
    pub otel_grpc_endpoint: Option<String>,

    #[clap(env = "KUBIDM_DOMAIN", global = true, help = "Specify the domain")]
    pub domain: Option<String>,

    #[clap(env = "KUBIDM_ORIGIN", global = true, help = "Specify the origin URL")]
    pub origin: Option<url::Url>,

    #[clap(env = "KUBIDM_ROLE", global = true, help = "Specify the server role")]
    pub role: Option<crate::config::ServerRole>,

    #[clap(
        env = "KUBIDM_DB_PATH",
        global = true,
        help = "Specify the database path"
    )]
    pub db_path: Option<std::path::PathBuf>,

    #[clap(
        env = "KUBIDM_DB_FS_TYPE",
        global = true,
        help = "Specify the database filesystem type, either zfs or generic"
    )]
    pub db_fs_type: Option<FsType>,

    #[clap(
        env = "KUBIDM_DB_ARC_SIZE",
        global = true,
        help = "Specify the database ARC size in bytes"
    )]
    pub db_arc_size: Option<usize>,

    #[clap(
        env = "KUBIDM_ADMIN_BIND_PATH",
        global = true,
        help = "Specify the admin bind path"
    )]
    pub admin_bind_path: Option<String>,

    // TLS
    #[clap(
        env = "KUBIDM_TLS_CHAIN",
        global = true,
        help = "Specify the TLS chain file path"
    )]
    pub tls_chain: Option<std::path::PathBuf>,
    #[clap(
        env = "KUBIDM_TLS_KEY",
        global = true,
        help = "Specify the TLS key file path"
    )]
    pub tls_key: Option<std::path::PathBuf>,

    #[clap(
        env = "KUBIDM_TLS_CLIENT_CA",
        global = true,
        help = "Specify the TLS client CA file path"
    )]
    pub tls_client_ca: Option<std::path::PathBuf>,

    // networking
    #[clap(
        env = "KUBIDM_BINDADDRESS",
        global = true,
        help = "Specify the HTTPS server bind address(es)"
    )]
    pub bindaddress: Option<String>,

    #[clap(
        env = "KUBIDM_LDAPBINDADDRESS",
        global = true,
        help = "Specify the LDAP bind address(es)"
    )]
    pub ldapbindaddress: Option<String>,

    #[clap(
        global = true,
        hide = true,
        env = "KUBIDM_TRUST_X_FORWARDED_FOR",
        help = "Whether to blindly trust the X-Forwarded-For header, regardless of source IP"
    )]
    pub trust_all_x_forwarded_for: Option<bool>,

    // replication
    #[clap(
        env = "KUBIDM_REPLICATION_ORIGIN",
        global = true,
        help = "Specify the replication origin URL"
    )]
    pub replication_origin: Option<url::Url>,

    #[clap(
        env = "KUBIDM_REPLICATION_BINDADDRESS",
        global = true,
        help = "Specify the replication bind address"
    )]
    pub replication_bindaddress: Option<std::net::SocketAddr>,

    #[clap(
        env = "KUBIDM_REPLICATION_TASK_POLL_INTERVAL",
        global = true,
        help = "Specify the replication task poll interval in seconds"
    )]
    pub replication_task_poll_interval: Option<u64>,

    // Kubidm: audit event sinks, overriding the [audit] section of server.toml.
    #[clap(
        env = "KUBIDM_AUDIT_LOG",
        global = true,
        help = "Write the audit events to the server log (true or false)"
    )]
    pub audit_log: Option<bool>,

    #[clap(
        env = "KUBIDM_AUDIT_JSON_PATH",
        global = true,
        help = "Write the audit events as JSON lines to this file, or to stdout with -"
    )]
    pub audit_json_path: Option<std::path::PathBuf>,

    #[clap(
        env = "KUBIDM_AUDIT_OTLP",
        global = true,
        help = "Export the audit events as OpenTelemetry logs (true or false)"
    )]
    pub audit_otlp: Option<bool>,

    #[clap(
        env = "KUBIDM_AUDIT_WEBHOOK_URL",
        global = true,
        help = "POST batches of audit events to this URL"
    )]
    pub audit_webhook_url: Option<url::Url>,

    #[clap(
        env = "KUBIDM_AUDIT_WEBHOOK_FORMAT",
        global = true,
        help = "The audit webhook body: ndjson, json_array, splunk_hec, loki or elastic_bulk"
    )]
    pub audit_webhook_format: Option<String>,

    #[clap(
        env = "KUBIDM_AUDIT_WEBHOOK_AUTHORIZATION_FILE",
        global = true,
        help = "A file holding the Authorization header value of the audit webhook"
    )]
    pub audit_webhook_authorization_file: Option<std::path::PathBuf>,

    // Kubidm: branding defaults, overriding the [branding] section of server.toml.
    #[clap(flatten)]
    pub branding: BrandingCli,

    // backup things
    #[clap(
        env = "KUBIDM_ONLINE_BACKUP_PATH",
        global = true,
        help = "Specify the online backup path"
    )]
    pub online_backup_path: Option<std::path::PathBuf>,

    #[clap(
        global = true,
        env = "KUBIDM_ONLINE_BACKUP_VERSIONS",
        help = "Number of online backup versions to keep"
    )]
    pub online_backup_versions: Option<usize>,

    // Kubidm: outbound SCIM provisioning
    #[clap(
        global = true,
        env = "KUBIDM_SCIM_PROVISIONING_NODE",
        help = "Whether this server pushes users and groups to the outbound SCIM provisioning targets"
    )]
    pub scim_provisioning_node: Option<bool>,

    #[clap(
        global = true,
        env = "KUBIDM_ONLINE_BACKUP_SCHEDULE",
        help = "Cron schedule for online backups",
        last = true
    )]
    pub online_backup_schedule: Option<String>,
}

/// Kubidm: the defaults of the branding settings, overriding the `[branding]` section of
/// `server.toml`.
#[derive(Debug, clap::Args, Clone, Default)]
pub struct BrandingCli {
    #[clap(
        env = "KUBIDM_BRANDING_DISPLAY_NAME",
        global = true,
        help = "The default product name"
    )]
    pub branding_display_name: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_PRIMARY_COLOR",
        global = true,
        help = "The default primary colour of the web UI (#rrggbb)"
    )]
    pub branding_primary_color: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_PRIMARY_COLOR_DARK",
        global = true,
        help = "The default primary colour of the web UI in dark mode (#rrggbb)"
    )]
    pub branding_primary_color_dark: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_ACCENT_COLOR",
        global = true,
        help = "The default accent colour of the web UI (#rrggbb)"
    )]
    pub branding_accent_color: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_ACCENT_COLOR_DARK",
        global = true,
        help = "The default accent colour of the web UI in dark mode (#rrggbb)"
    )]
    pub branding_accent_color_dark: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_NAVBAR_COLOR",
        global = true,
        help = "The default navbar colour of the web UI (#rrggbb)"
    )]
    pub branding_navbar_color: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_NAVBAR_COLOR_DARK",
        global = true,
        help = "The default navbar colour of the web UI in dark mode (#rrggbb)"
    )]
    pub branding_navbar_color_dark: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_LINK_COLOR",
        global = true,
        help = "The default link colour of the web UI (#rrggbb)"
    )]
    pub branding_link_color: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_LINK_COLOR_DARK",
        global = true,
        help = "The default link colour of the web UI in dark mode (#rrggbb)"
    )]
    pub branding_link_color_dark: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_COLOR_MODE",
        global = true,
        help = "The default colour mode of the web UI: light, dark or auto"
    )]
    pub branding_color_mode: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_LOGIN_HEADING",
        global = true,
        help = "The default heading of the login page"
    )]
    pub branding_login_heading: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_LOGIN_NOTICE",
        global = true,
        help = "The default notice of the login page"
    )]
    pub branding_login_notice: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_SUPPORT_URL",
        global = true,
        help = "The default support link (https)"
    )]
    pub branding_support_url: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_PRIVACY_URL",
        global = true,
        help = "The default privacy policy link (https)"
    )]
    pub branding_privacy_url: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_TERMS_URL",
        global = true,
        help = "The default terms of service link (https)"
    )]
    pub branding_terms_url: Option<String>,

    #[clap(
        env = "KUBIDM_BRANDING_LOGO",
        global = true,
        help = "The image file of the default logo"
    )]
    pub branding_logo: Option<std::path::PathBuf>,

    #[clap(
        env = "KUBIDM_BRANDING_LOGO_DARK",
        global = true,
        help = "The image file of the default logo in dark mode"
    )]
    pub branding_logo_dark: Option<std::path::PathBuf>,

    #[clap(
        env = "KUBIDM_BRANDING_FAVICON",
        global = true,
        help = "The image file of the default favicon"
    )]
    pub branding_favicon: Option<std::path::PathBuf>,
}

impl BrandingCli {
    /// The text settings that are set.
    pub fn settings(&self) -> impl Iterator<Item = (BrandingSetting, &str)> {
        [
            (BrandingSetting::DisplayName, &self.branding_display_name),
            (BrandingSetting::PrimaryColor, &self.branding_primary_color),
            (
                BrandingSetting::PrimaryColorDark,
                &self.branding_primary_color_dark,
            ),
            (BrandingSetting::AccentColor, &self.branding_accent_color),
            (
                BrandingSetting::AccentColorDark,
                &self.branding_accent_color_dark,
            ),
            (BrandingSetting::NavbarColor, &self.branding_navbar_color),
            (
                BrandingSetting::NavbarColorDark,
                &self.branding_navbar_color_dark,
            ),
            (BrandingSetting::LinkColor, &self.branding_link_color),
            (
                BrandingSetting::LinkColorDark,
                &self.branding_link_color_dark,
            ),
            (BrandingSetting::ColorMode, &self.branding_color_mode),
            (BrandingSetting::LoginHeading, &self.branding_login_heading),
            (BrandingSetting::LoginNotice, &self.branding_login_notice),
            (BrandingSetting::SupportUrl, &self.branding_support_url),
            (BrandingSetting::PrivacyUrl, &self.branding_privacy_url),
            (BrandingSetting::TermsUrl, &self.branding_terms_url),
        ]
        .into_iter()
        .filter_map(|(setting, value)| value.as_deref().map(|value| (setting, value)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerRole;
    use std::str::FromStr;

    fn empty_cli() -> KubidmdCli {
        KubidmdCli {
            log_level: None,
            otel_grpc_endpoint: None,
            domain: None,
            origin: None,
            role: None,
            db_path: None,
            db_fs_type: None,
            db_arc_size: None,
            admin_bind_path: None,
            tls_chain: None,
            tls_key: None,
            tls_client_ca: None,
            bindaddress: None,
            ldapbindaddress: None,
            trust_all_x_forwarded_for: None,
            replication_origin: None,
            replication_bindaddress: None,
            replication_task_poll_interval: None,
            branding: BrandingCli::default(),
            audit_log: None,
            audit_json_path: None,
            audit_otlp: None,
            audit_webhook_url: None,
            audit_webhook_format: None,
            audit_webhook_authorization_file: None,
            online_backup_path: None,
            online_backup_versions: None,
            online_backup_schedule: None,
            scim_provisioning_node: None,
        }
    }

    #[test]
    fn test_kubidmd_cli_default_fields() {
        let cli = empty_cli();
        assert!(cli.log_level.is_none());
        assert!(cli.otel_grpc_endpoint.is_none());
        assert!(cli.domain.is_none());
        assert!(cli.origin.is_none());
        assert!(cli.role.is_none());
        assert!(cli.db_path.is_none());
        assert!(cli.db_fs_type.is_none());
        assert!(cli.db_arc_size.is_none());
        assert!(cli.admin_bind_path.is_none());
        assert!(cli.tls_chain.is_none());
        assert!(cli.tls_key.is_none());
        assert!(cli.tls_client_ca.is_none());
        assert!(cli.bindaddress.is_none());
        assert!(cli.ldapbindaddress.is_none());
        assert!(cli.trust_all_x_forwarded_for.is_none());
        assert!(cli.replication_origin.is_none());
        assert!(cli.replication_bindaddress.is_none());
        assert!(cli.replication_task_poll_interval.is_none());
        assert!(cli.online_backup_path.is_none());
        assert!(cli.online_backup_versions.is_none());
        assert!(cli.online_backup_schedule.is_none());
    }

    #[test]
    fn test_kubidmd_cli_debug() {
        let cli = empty_cli();
        let debug = format!("{:?}", cli);
        assert!(debug.contains("KubidmdCli"));
        assert!(debug.contains("log_level"));
        assert!(debug.contains("domain"));
        assert!(debug.contains("role"));
        assert!(debug.contains("bindaddress"));
    }

    #[test]
    fn test_kubidmd_cli_clone() {
        let cli = empty_cli();
        let cloned = cli.clone();
        assert!(cloned.log_level.is_none());
        assert!(cloned.domain.is_none());
        assert!(cloned.role.is_none());
    }

    #[test]
    fn test_kubidmd_cli_with_fields() {
        let cli = KubidmdCli {
            domain: Some("example.com".to_string()),
            role: Some(ServerRole::WriteReplicaNoUI),
            bindaddress: Some("127.0.0.1:8443".to_string()),
            db_arc_size: Some(2048),
            trust_all_x_forwarded_for: Some(true),
            ..empty_cli()
        };
        assert_eq!(cli.domain.as_deref(), Some("example.com"));
        assert_eq!(cli.role, Some(ServerRole::WriteReplicaNoUI));
        assert_eq!(cli.bindaddress.as_deref(), Some("127.0.0.1:8443"));
        assert_eq!(cli.db_arc_size, Some(2048));
        assert_eq!(cli.trust_all_x_forwarded_for, Some(true));
    }

    #[test]
    fn test_kubidmd_cli_field_types_serde() {
        let role: ServerRole = serde_json::from_str("\"WriteReplicaNoUI\"").unwrap();
        assert_eq!(role, ServerRole::WriteReplicaNoUI);
        let serialized = serde_json::to_string(&role).unwrap();
        assert_eq!(serialized, "\"WriteReplicaNoUI\"");

        let fs_type: FsType = serde_json::from_str("\"zfs\"").unwrap();
        assert_eq!(fs_type, FsType::Zfs);

        let fs_type: FsType = serde_json::from_str("\"generic\"").unwrap();
        assert_eq!(fs_type, FsType::Generic);
    }

    #[test]
    fn test_kubidmd_cli_role_field_from_str() {
        assert_eq!(
            ServerRole::from_str("write_replica").unwrap(),
            ServerRole::WriteReplica
        );
        assert_eq!(
            ServerRole::from_str("read_only_replica").unwrap(),
            ServerRole::ReadOnlyReplica
        );
    }
}
