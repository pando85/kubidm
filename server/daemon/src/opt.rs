#[derive(Debug, Args)]
struct BackupOpt {
    #[clap(value_parser)]
    /// Output path for the backup content.
    path: PathBuf,

    /// Compression method
    #[clap(short = 'C', long, env = "KUBIDM_BACKUP_COMPRESSION")]
    compression: Option<String>,
}

#[derive(Debug, Args)]
struct RestoreOpt {
    #[clap(value_parser)]
    /// Restore from this path. Should be created with "backup".
    path: PathBuf,

    /// With backup encryption enabled, restore a backup that is not encrypted, such as one
    /// taken before encryption was enabled. Such a backup is not authenticated by the
    /// encryption key, so only use this for a backup you trust.
    #[clap(long)]
    allow_unencrypted: bool,
}

#[derive(Debug, Default, Clone, Copy, clap::ValueEnum)]
enum VerifyBackupLevel {
    /// Check the backup format, entry count and server version only. Fast, but can not
    /// prove the backup is restorable.
    Structural,
    /// Restore the backup into a temporary database through the production restore path
    /// and run the full database consistency verification on the result.
    #[default]
    Full,
}

#[derive(Debug, Args)]
struct VerifyBackupOpt {
    #[clap(value_parser)]
    /// Path to the backup to verify. Should be created with "backup".
    path: PathBuf,

    /// How deeply to verify the backup.
    #[clap(short, long, value_enum, default_value_t = VerifyBackupLevel::Full)]
    level: VerifyBackupLevel,
}

#[derive(Debug, Args)]
struct RestoreS3Opt {
    /// Key of the backup to restore, relative to the configured path prefix, for example
    /// "backup-2024-01-01T22:00:00Z.json.gz". Use "list-backups" to see the available keys.
    #[clap(long)]
    key: String,

    /// Override the bucket of the selected S3 location. Required when the configuration
    /// has no [online_backup.s3] section.
    #[clap(long)]
    bucket: Option<String>,

    /// Restore from the replication region of this name, as configured under
    /// [[online_backup.s3.replication.regions]], instead of the primary bucket. The
    /// region's bucket, endpoint, path prefix and credentials are used.
    #[clap(long, value_name = "NAME")]
    region: Option<String>,

    /// Override the endpoint of the selected S3 location, for S3-compatible services.
    #[clap(long)]
    endpoint: Option<String>,

    /// With backup encryption enabled, restore a backup that is not encrypted, such as one
    /// taken before encryption was enabled. Such a backup is not authenticated by the
    /// encryption key, so only use this for a backup you trust.
    #[clap(long)]
    allow_unencrypted: bool,
}

#[derive(Debug, Args)]
struct VerifyS3Opt {
    /// Key of the backup to verify, relative to the configured path prefix, for example
    /// "backup-2024-01-01T22:00:00Z.json.gz". Use "list-backups" to see the available keys.
    #[clap(long)]
    key: String,

    /// Override the bucket of the selected S3 location. Required when the configuration
    /// has no [online_backup.s3] section.
    #[clap(long)]
    bucket: Option<String>,

    /// Verify the copy held by the replication region of this name, as configured under
    /// [[online_backup.s3.replication.regions]], instead of the primary bucket. The
    /// region's bucket, endpoint, path prefix and credentials are used.
    #[clap(long, value_name = "NAME")]
    region: Option<String>,

    /// Override the endpoint of the selected S3 location, for S3-compatible services.
    #[clap(long)]
    endpoint: Option<String>,

    /// How deeply to verify the backup once its checksum has been confirmed.
    #[clap(short, long, value_enum, default_value_t = VerifyBackupLevel::Full)]
    level: VerifyBackupLevel,
}

/// Check that `cid` is a CID as the server prints it, `<nanoseconds>-<server uuid>`, so that
/// a malformed `--target-cid` is a usage error refused before anything runs. The recovery
/// parses it again, into the CID it resolves against the archive.
fn parse_target_cid(cid: &str) -> Result<String, String> {
    let (nanos, server_uuid) = cid
        .split_once('-')
        .ok_or_else(|| "expected <nanoseconds>-<server uuid>".to_string())?;
    nanos
        .parse::<u64>()
        .map_err(|_| format!("invalid nanoseconds {nanos:?}"))?;
    uuid::Uuid::parse_str(server_uuid)
        .map_err(|_| format!("invalid server uuid {server_uuid:?}"))?;
    Ok(cid.to_string())
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct PitrRecoverTarget {
    /// Recover the state as of this time (RFC3339, for example "2024-01-15T10:30:00Z").
    #[clap(long)]
    target_time: Option<String>,

    /// Recover the state right after the transaction with this CID
    /// (`<nanoseconds>-<server uuid>`, as `--dry-run` prints it in `Result CID`).
    #[clap(long, value_parser = parse_target_cid)]
    target_cid: Option<String>,

    /// Recover the latest state the archive holds.
    #[clap(long)]
    latest: bool,
}

#[derive(Debug, Args)]
struct PitrRecoverOpt {
    #[command(flatten)]
    target: PitrRecoverTarget,

    /// Print the base backup, the segments and the number of records the recovery would
    /// use, and change nothing.
    #[clap(long)]
    dry_run: bool,

    /// Recover from the copy of the WAL archive (and of the S3 base backups) held by the
    /// replication region of this name, as configured under
    /// [[online_backup.s3.replication.regions]] (or the regions of
    /// [online_backup.wal_archive.s3.replication]), instead of the primary bucket.
    #[clap(long, value_name = "NAME")]
    region: Option<String>,

    /// With backup encryption enabled, use a base backup or WAL segments that are not
    /// encrypted, such as ones written before encryption was enabled, and an archive
    /// manifest that is not sealed with the encryption key. They are not authenticated by
    /// that key, so only use this for an archive you trust.
    #[clap(long)]
    allow_unencrypted: bool,

    /// Use a base backup that only a key of previous_keys opens and that the archive manifest
    /// has no checksum of, such as one indexed by a release up to 1.13.0-rc.7. Whoever has
    /// that key could have replaced it. The manifest and the other artifacts are still checked.
    #[clap(long)]
    allow_previous_key_base: bool,
}

#[derive(Debug, Args)]
struct PitrListOpt {
    /// List the copy of the WAL archive held by the replication region of this name
    /// instead of the primary bucket.
    #[clap(long, value_name = "NAME")]
    region: Option<String>,
}

#[derive(Debug, Subcommand)]
enum DomainSettingsCmds {
    /// Show the current domain
    #[clap(name = "show")]
    Show,
    /// Change the IDM domain name based on the values in the configuration
    #[clap(name = "rename")]
    Change,
    /// Perform a pre-upgrade-check of this domains content. This will report possible
    /// incompatibilities that can block a successful upgrade to the next version of
    /// Kubidm. This is a safe read only operation.
    #[clap(name = "upgrade-check")]
    UpgradeCheck,
    /// Do not use this command unless directed by a project member.
    /// - Raise the functional level of this domain to the maximum available.
    #[clap(name = "raise")]
    Raise,
    /// Do not use this command unless directed by a project member.
    /// - Rerun migrations of this domains database, optionally nominating the level
    ///   to start from.
    #[clap(name = "remigrate")]
    Remigrate { level: Option<u32> },
}

#[derive(Debug, Subcommand)]
enum ApprovalPolicyCmds {
    /// Break-glass: disable an approval policy (or every enabled one with --all) through the
    /// admin socket of the running server, as the server itself. Use this when no approval
    /// admin is left to disable a policy, for example because the approval gate on high
    /// privilege group membership prevents adding one back. Re-enable the policy afterwards
    /// with `kubidm system approval policy enable <name>`.
    #[clap(name = "disable")]
    Disable {
        /// The name of the policy to disable.
        #[clap(required_unless_present = "all", conflicts_with = "all")]
        name: Option<String>,
        /// Disable every enabled approval policy.
        #[clap(long)]
        all: bool,
    },
}

/// How `kubidmd maintenance` prints the response of the server.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum MaintenanceOutput {
    /// Human readable lines.
    #[default]
    Human,
    /// One JSON object on stdout, for an orchestrator.
    Json,
}

/// The native maintenance operations the server can run while the node is fenced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum MaintenanceRunOperation {
    /// Rebuild the indexes of the database.
    Reindex,
    /// Verify the database and entry consistency.
    Verify,
}

#[derive(Debug, Args)]
struct MaintenanceOperationOpt {
    /// The ID of the maintenance operation this step belongs to, chosen by the caller. Every
    /// step of one operation uses the same ID. Use `maintenance status` to read the ID of
    /// the active operation.
    #[clap(long, value_name = "UUID")]
    operation_id: Uuid,
}

#[derive(Debug, Args)]
struct MaintenanceRunOpt {
    #[command(flatten)]
    operation_id: MaintenanceOperationOpt,

    /// The maintenance operation to run. The node must be drained (fenced) first.
    #[clap(value_enum)]
    operation: MaintenanceRunOperation,
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct MaintenanceFenceSource {
    /// The replication fence to wait for, as JSON. This is the `fence` that `maintenance
    /// drain` or `maintenance fence` printed on the node to wait for.
    #[clap(long, value_name = "JSON")]
    fence: Option<String>,

    /// Read the replication fence to wait for from this file, containing the same JSON as
    /// --fence.
    #[clap(long, value_name = "PATH")]
    fence_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct MaintenanceSyncUntilOpt {
    #[command(flatten)]
    operation_id: MaintenanceOperationOpt,

    #[command(flatten)]
    fence: MaintenanceFenceSource,

    /// How long this request waits for the fence to be satisfied. The server uses 60 seconds
    /// when this is omitted and bounds the value between 1 second and 1 hour. Repeat the
    /// command to wait longer.
    #[clap(long, value_name = "SECONDS")]
    timeout_seconds: Option<u64>,
}

/// The maintenance control plane of a running server, driven over its admin socket.
///
/// A `busy` error means another step of the operation is still executing. It never changes
/// any state and is always safe to retry with the same operation ID.
#[derive(Debug, Subcommand)]
enum MaintenanceCmds {
    /// Show the maintenance capabilities of this server.
    #[clap(name = "capabilities")]
    Capabilities,
    /// Show the maintenance state, the active operation ID and the last error.
    #[clap(name = "status")]
    Status,
    /// Drain this node: stop it serving, wait for in-flight writes and fence replication
    ///
    /// Repeating a completed drain with the same operation ID returns the same fence.
    #[clap(name = "drain")]
    Drain(MaintenanceOperationOpt),
    /// Run a maintenance operation on this drained node.
    #[clap(name = "run")]
    Run(MaintenanceRunOpt),
    /// Capture a fresh replication fence of this node.
    #[clap(name = "fence")]
    Fence,
    /// Wait until this node has received the replication state of a fence captured on a peer
    ///
    /// Exits non-zero when the fence is not satisfied, which includes a timeout (retryable).
    #[clap(name = "sync-until")]
    SyncUntil(MaintenanceSyncUntilOpt),
    /// Make this node serve again and end the operation.
    #[clap(name = "resume")]
    Resume(MaintenanceOperationOpt),
}

#[derive(Debug, Args)]
struct MaintenanceOpt {
    /// How to print the response.
    #[clap(short, long, global = true, value_enum, default_value_t = MaintenanceOutput::Human)]
    output: MaintenanceOutput,

    #[clap(subcommand)]
    commands: MaintenanceCmds,
}

#[derive(Debug, Subcommand)]
enum DbCommands {
    #[clap(name = "vacuum")]
    /// Vacuum the database to reclaim space or change db_fs_type/page_size (offline)
    Vacuum,
    #[clap(name = "backup")]
    /// Backup the database content (offline)
    Backup(BackupOpt),
    #[clap(name = "restore")]
    /// Restore the database content (offline)
    Restore(RestoreOpt),
    #[clap(name = "verify")]
    /// Verify database and entity consistency.
    Verify,
    #[clap(name = "verify-backup")]
    /// Verify a backup artifact for restorability and consistency.
    VerifyBackup(VerifyBackupOpt),
    #[clap(name = "restore-s3")]
    /// Restore the database from a backup stored in S3 (offline)
    ///
    /// Uses the [online_backup.s3] section of the configuration, overridable by the flags.
    RestoreS3(RestoreS3Opt),
    #[clap(name = "verify-s3")]
    /// Verify the checksum, restorability and consistency of a backup stored in S3
    ///
    /// Uses the [online_backup.s3] section of the configuration, overridable by the flags.
    VerifyS3(VerifyS3Opt),
    #[clap(name = "list-backups")]
    /// List the backups in the local online backup directory and in S3.
    ListBackups {
        /// Only list the local online backup directory.
        #[clap(long, conflicts_with_all = ["s3_only", "region"])]
        local_only: bool,
        /// Only list the S3 backups.
        #[clap(long)]
        s3_only: bool,
        /// List the backups held by the replication region of this name, as configured
        /// under [[online_backup.s3.replication.regions]], instead of the primary bucket.
        /// Implies --s3-only.
        #[clap(long, value_name = "NAME")]
        region: Option<String>,
    },
    #[clap(name = "reindex")]
    /// Reindex the database (offline)
    Reindex,
    #[clap(name = "recover")]
    /// Point-in-time recovery: restore the newest base backup at or before the target and
    /// replay the WAL archive up to it (offline)
    ///
    /// Requires [online_backup.wal_archive] to be enabled, which locates the archive.
    Recover(PitrRecoverOpt),
    #[clap(name = "pitr-list")]
    /// List the base backups, WAL segments and the recoverable window of the WAL archive
    PitrList(PitrListOpt),
    #[clap(name = "replicate-status")]
    /// Report the state of cross-region backup replication.
    ///
    /// For every region of [online_backup.s3.replication], shows which of the primary's
    /// backups it holds intact, its newest backup and how far it lags behind the primary.
    /// Exits non-zero when replication is not configured or when any region is unhealthy.
    /// Does not open the database.
    ReplicateStatus {
        /// Also print the lag metrics of every region.
        #[clap(long)]
        detailed: bool,
        /// Also compare the sidecar of every WAL archive segment with the region's copy,
        /// which reads two objects per segment and region. By default the listings are
        /// compared, which catches missing and resized copies.
        #[clap(long)]
        deep: bool,
    },
}

#[derive(Debug, Args)]
struct DbScanListIndex {
    /// The name of the index to list
    index_name: String,
}

#[derive(Debug, Args)]
struct DbScanGetId2Entry {
    /// The id of the entry to display
    id: u64,
}

#[derive(Debug, Subcommand)]
enum DbScanOpt {
    #[clap(name = "list-all-indexes")]
    /// List all index tables that exist on the system.
    ListIndexes,
    #[clap(name = "list-index")]
    /// List all content of a named index
    ListIndex(DbScanListIndex),
    // #[structopt(name = "get_index")]
    // /// Display the content of a single index key
    // GetIndex(DbScanGetIndex),
    #[clap(name = "list-id2entry")]
    /// List all id2entry values with reduced entry content
    ListId2Entry,
    #[clap(name = "get-id2entry")]
    /// View the data of a specific entry from id2entry
    GetId2Entry(DbScanGetId2Entry),
    #[clap(name = "list-index-analysis")]
    /// List all content of index analysis
    ListIndexAnalysis,
    #[clap(name = "quarantine-id2entry")]
    /// Given an entry id, quarantine the entry in a hidden db partition
    QuarantineId2Entry {
        /// The id of the entry to display
        id: u64,
    },
    #[clap(name = "list-quarantined")]
    /// List the entries in quarantine
    ListQuarantined,
    #[clap(name = "restore-quarantined")]
    /// Given an entry id, restore the entry from the hidden db partition
    RestoreQuarantined {
        /// The id of the entry to display
        id: u64,
    },
}

/// Kubidm: the server settings of `KubidmdCli` have no `long` name, so clap takes them as
/// positional arguments. Command lines that give them by position must keep working, as they are
/// part of the drop-in contract. Only the help differs: it leaves them out, and lists their
/// environment variables instead.
fn is_server_setting(arg: &clap::Arg) -> bool {
    arg.is_positional() && arg.get_env().is_some()
}

fn hide_server_setting(arg: clap::Arg) -> clap::Arg {
    if is_server_setting(&arg) {
        arg.hide(true)
    } else {
        arg
    }
}

/// The list at the end of `kubidmd --help`.
fn server_settings_help() -> String {
    let command = <kubidm_proto::cli::KubidmdCli as clap::Args>::augment_args(clap::Command::new(
        "kubidmd",
    ));
    let settings: Vec<(String, String)> = command
        .get_arguments()
        .filter(|arg| is_server_setting(arg) && !arg.is_hide_set())
        .filter_map(|arg| {
            let name = arg.get_env()?.to_string_lossy().into_owned();
            Some((name, arg.get_help()?.to_string()))
        })
        .collect();
    let width = settings.iter().map(|(name, _)| name.len()).max();
    let width = width.unwrap_or_default();

    let mut help = String::from(
        "Server settings, as environment variables. They override the configuration file:",
    );
    for (name, description) in settings {
        help.push_str(&format!("\n  {name:width$}  {description}"));
    }
    help
}

/// The help of every subcommand points to that list.
fn point_to_server_settings(command: clap::Command) -> clap::Command {
    command
        .after_help(
            "Server settings can be given as KUBIDM_* environment variables: `kubidmd --help` \
             lists them.",
        )
        .mut_subcommands(point_to_server_settings)
}

#[derive(Debug, Parser)]
#[command(
    name = "kubidmd",
    mut_args = hide_server_setting,
    mut_subcommands = point_to_server_settings,
    after_help = server_settings_help()
)]
struct KubidmdParser {
    #[command(subcommand)]
    commands: KubidmdOpt,

    #[clap(short, long, env = "KUBIDM_CONFIG", global = true)]
    config_path: Option<PathBuf>,

    #[clap(flatten)]
    kubidmd_options: kubidm_proto::cli::KubidmdCli,
}

#[derive(Debug, Subcommand)]
enum ScriptingCommand {
    /// Recover an account's password
    RecoverAccount {
        #[clap(value_parser)]
        /// The account name to recover credentials for.
        name: String,
    },
    /// Backup
    Backup {
        /// The path to backup to. If not set, defaults to stdout.
        path: Option<PathBuf>,
        /// With stdout: the name the backup will be stored under, such as
        /// `backup-<timestamp>.json.gz.enc`. It is checked against the configured
        /// compression and encryption, and an encrypted backup records its timestamp, so
        /// that it opens under that name.
        #[clap(long, conflicts_with = "path")]
        name: Option<String>,
    },
    /// Initiate a server reload.
    Reload,
    /// Load the server config and check services are listening
    #[clap(name = "healthcheck")]
    HealthCheck {
        /// Verify the TLS certificate and host name. Without this they are not checked
        #[clap(short, long, action)]
        verify_tls: bool,
        /// Check the 'origin' URL from the server configuration file, instead of the 'address'
        #[clap(short = 'O', long, action)]
        check_origin: bool,
    },
}

#[derive(Debug, Subcommand)]
enum KubidmdOpt {
    #[clap(name = "server")]
    /// Start the IDM Server
    Server,
    #[clap(name = "configtest")]
    /// Test the IDM Server configuration, without starting network listeners.
    ConfigTest,
    #[clap(name = "cert-generate")]
    /// Create a self-signed ca and tls certificate in the locations listed from the
    /// configuration. These certificates should *not* be used in production, they
    /// are for testing and evaluation only!
    CertGenerate,
    #[clap(name = "recover-account")]
    /// Recover an account's password
    RecoverAccount {
        #[clap(value_parser)]
        /// The account name to recover credentials for.
        name: String,
    },
    #[clap(name = "disable-account")]
    /// Disable an account so that it can not be used. This can be reset with `recover-account`.
    DisableAccount {
        #[clap(value_parser)]
        /// The account name to disable.
        name: String,
    },
    /// Display this server's replication certificate
    ShowReplicationCertificate,
    /// Display this server's replication certificate metadata
    ShowReplicationCertificateMetadata,
    /// Renew this server's replication certificate
    RenewReplicationCertificate,
    /// Refresh this servers database content with the content from a supplier. This means
    /// that all local content will be deleted and replaced with the supplier content.
    RefreshReplicationConsumer {
        /// Acknowledge that this database content will be refreshed from a supplier.
        #[clap(long = "i-want-to-refresh-this-servers-database")]
        proceed: bool,
        /// Refresh only from this supplier, given by its replication origin as configured
        /// on this server (for example `repl://pod-1.example.com:8444`). Without it, the
        /// first supplier that answers is used, which may itself be stale or in another
        /// domain.
        #[clap(long = "from", value_name = "ORIGIN")]
        from: Option<String>,
    },
    // #[clap(name = "reset_server_id")]
    // ResetServerId,
    #[clap(name = "db-scan")]
    /// Inspect the internal content of the database datastructures.
    DbScan {
        #[clap(subcommand)]
        commands: DbScanOpt,
    },
    /// Database maintenance, backups, restoration etc.
    #[clap(name = "database")]
    Database {
        #[clap(subcommand)]
        commands: DbCommands,
    },
    /// Change domain settings
    #[clap(name = "domain")]
    DomainSettings {
        #[clap(subcommand)]
        commands: DomainSettingsCmds,
    },

    /// Drive the maintenance control plane (drain, fence, run, sync-until, resume) of the
    /// running server through its admin socket.
    #[clap(name = "maintenance")]
    Maintenance(MaintenanceOpt),

    /// Approval policy break-glass through the admin socket of the running server.
    #[clap(name = "approval-policy")]
    ApprovalPolicy {
        #[clap(subcommand)]
        commands: ApprovalPolicyCmds,
    },

    /// Print the program version and exit
    #[clap(name = "version")]
    Version,

    /// A dedicated scripting interface that has machine parsable input/outputs.
    #[clap(name = "scripting")]
    Scripting {
        #[clap(subcommand)]
        command: ScriptingCommand,
    },
}
