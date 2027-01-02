//! Relates to backup functionality in the Server
use std::{
    fmt::Display,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_with::DeserializeFromStr;
use sketching::tracing::warn;
use url::Url;
use uuid::Uuid;

pub const BACKUP_ENCRYPTION_MAGIC: &[u8] = b"KUBIDM_ENC_BACKUP_V2";
pub const BACKUP_ENCRYPTION_KEY_LEN: usize = 32;
pub const BACKUP_ENCRYPTION_NONCE_LEN: usize = 12;
pub const BACKUP_ENCRYPTION_SALT_LEN: usize = 16;
/// File name suffix of a client-side encrypted backup artifact, appended after the
/// compression suffix: `backup-<ts>.json.enc`, `backup-<ts>.json.gz.enc`.
pub const BACKUP_ENCRYPTED_SUFFIX: &str = ".enc";

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, DeserializeFromStr, Serialize)]
pub enum BackupCompression {
    NoCompression,
    #[default]
    Gzip,
}

impl BackupCompression {
    pub fn suffix(&self) -> &'static str {
        match self {
            BackupCompression::NoCompression => "",
            BackupCompression::Gzip => ".gz",
        }
    }

    /// Kubidm: the compression `value` names, in the configuration or on the command line.
    /// `None` when it names none.
    pub fn parse_value(value: &str) -> Option<Self> {
        match value.to_lowercase().as_str() {
            "gzip" => Some(BackupCompression::Gzip),
            "none" | "nocompression" => Some(BackupCompression::NoCompression),
            _ => None,
        }
    }

    /// The compression a backup file name announces. An encrypted artifact carries the
    /// compression suffix of its plaintext before [`BACKUP_ENCRYPTED_SUFFIX`], so
    /// `backup.json.gz.enc` identifies as gzip.
    pub fn identify_file(filepath: &Path) -> Self {
        let filename = filepath.file_name().and_then(|s| s.to_str()).unwrap_or("");
        Self::identify_name(filename)
    }

    /// [`Self::identify_file`] for a bare file name or object key.
    pub fn identify_name(name: &str) -> Self {
        let name = name.strip_suffix(BACKUP_ENCRYPTED_SUFFIX).unwrap_or(name);
        if name.ends_with(".gz") {
            BackupCompression::Gzip
        } else {
            BackupCompression::NoCompression
        }
    }
}

/// Whether a backup file name or object key announces a client-side encrypted artifact.
pub fn is_encrypted_backup_name(name: &str) -> bool {
    name.ends_with(BACKUP_ENCRYPTED_SUFFIX)
}

impl Display for BackupCompression {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            BackupCompression::NoCompression => write!(f, "No Compression"),
            BackupCompression::Gzip => write!(f, "Gzip"),
        }
    }
}

impl From<Option<String>> for BackupCompression {
    fn from(opt: Option<String>) -> Self {
        match opt {
            Some(s) => BackupCompression::from(s),
            None => BackupCompression::default(),
        }
    }
}

impl From<String> for BackupCompression {
    fn from(s: String) -> Self {
        BackupCompression::parse_value(&s).unwrap_or_else(|| {
            warn!(
                "Unknown compression type '{}', should be one of nocompression, gzip - defaulting to {}",
                s,
                BackupCompression::default()
            );
            BackupCompression::default()
        })
    }
}

impl FromStr for BackupCompression {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(s.to_string().into())
    }
}

#[test]
fn test_s3_credentials_debug_hides_the_secrets() {
    let credentials = S3Credentials {
        access_key_id: "AKIDEXAMPLE".to_string(),
        secret_access_key: "very-secret".to_string(),
        session_token: Some("session-secret".to_string()),
    };
    let printed = format!("{credentials:?}");
    assert!(printed.contains("AKIDEXAMPLE"), "{printed}");
    assert!(!printed.contains("very-secret"), "{printed}");
    assert!(!printed.contains("session-secret"), "{printed}");
}

#[test]
fn test_backup_compression_identify() {
    let gzip_path = Path::new("/var/lib/kubidm/backups/backup-2024-01-01.tar.gz");
    let no_comp_path = Path::new("/var/lib/kubidm/backups/backup-2024-01-01.tar");

    assert_eq!(
        BackupCompression::identify_file(gzip_path),
        BackupCompression::Gzip
    );
    assert_eq!(
        BackupCompression::identify_file(no_comp_path),
        BackupCompression::NoCompression
    );

    // The encrypted suffix wraps the compression suffix.
    assert_eq!(
        BackupCompression::identify_file(Path::new(
            "/backups/backup-2024-01-01T22:00:00Z.json.gz.enc"
        )),
        BackupCompression::Gzip
    );
    assert_eq!(
        BackupCompression::identify_file(Path::new(
            "/backups/backup-2024-01-01T22:00:00Z.json.enc"
        )),
        BackupCompression::NoCompression
    );
    assert_eq!(
        BackupCompression::identify_name("backup.json.gz.enc"),
        BackupCompression::Gzip
    );
    assert_eq!(
        BackupCompression::identify_name("backup.json.enc"),
        BackupCompression::NoCompression
    );
    assert!(is_encrypted_backup_name(
        "backup-2024-01-01T22:00:00Z.json.gz.enc"
    ));
    assert!(is_encrypted_backup_name(
        "backup-2024-01-01T22:00:00Z.json.enc"
    ));
    assert!(!is_encrypted_backup_name(
        "backup-2024-01-01T22:00:00Z.json.gz"
    ));
    assert!(!is_encrypted_backup_name(
        "backup-2024-01-01T22:00:00Z.json.gz.enc.metadata.json"
    ));

    for (input, expected) in [
        (vec!["gzip", "Gzip", "GzIp"], BackupCompression::Gzip),
        (
            vec!["none", "NoNe", "nocompression", "NoCompression"],
            BackupCompression::NoCompression,
        ),
    ] {
        for i in input {
            assert_eq!(
                BackupCompression::from_str(i).expect("Threw an error?"),
                expected
            );
        }
    }
}

#[test]
fn test_key_derivation_params_default() {
    let params = KeyDerivationParams::default();
    assert_eq!(params.m_cost, 19 * 1024);
    assert_eq!(params.t_cost, 2);
    assert_eq!(params.p_cost, 1);
}

#[test]
fn test_encryption_key_source_display() {
    assert_eq!(EncryptionKeySource::Passphrase.to_string(), "passphrase");
    assert_eq!(
        EncryptionKeySource::File {
            path: "/path/to/key".to_string()
        }
        .to_string(),
        "file:/path/to/key"
    );
    assert_eq!(
        EncryptionKeySource::HttpEndpoint {
            url: "https://vault.example.com/key".to_string()
        }
        .to_string(),
        "http:https://vault.example.com"
    );
}

#[test]
fn test_key_endpoint_is_shown_without_its_secrets() {
    for (url, shown) in [
        (
            "https://user:s3cret@vault.example.com:8200/v1/s3cret?token=s3cret#s3cret",
            "https://vault.example.com:8200",
        ),
        (
            "https://vault.example.com/s3cret",
            "https://vault.example.com",
        ),
        ("http://[::1]:8200/s3cret", "http://[::1]:8200"),
        ("s3cret", "<not a URL>"),
        ("data:s3cret", "data:"),
    ] {
        assert_eq!(redact_key_endpoint(url), shown);
        let source = EncryptionKeySource::HttpEndpoint {
            url: url.to_string(),
        };
        assert_eq!(source.to_string(), format!("http:{shown}"));
        assert!(!format!("{source:?}").contains("s3cret"), "{source:?}");
    }
}

#[test]
fn test_encryption_key_source_serialization() {
    let source_passphrase = EncryptionKeySource::Passphrase;
    let json = serde_json::to_string(&source_passphrase).unwrap();
    assert_eq!(json, "\"Passphrase\"");

    let source_file = EncryptionKeySource::File {
        path: "/path/to/key".to_string(),
    };
    let json = serde_json::to_string(&source_file).unwrap();
    let deserialized: EncryptionKeySource = serde_json::from_str(&json).unwrap();
    assert_eq!(source_file, deserialized);

    let source_http = EncryptionKeySource::HttpEndpoint {
        url: "https://vault.example.com/key".to_string(),
    };
    let json = serde_json::to_string(&source_http).unwrap();
    let deserialized: EncryptionKeySource = serde_json::from_str(&json).unwrap();
    assert_eq!(source_http, deserialized);
}

#[test]
fn test_backup_encryption_config_default() {
    let config = BackupEncryptionConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.key_source, EncryptionKeySource::Passphrase);
    assert!(config.key_identifier.is_none());
    assert!(config.passphrase_file.is_none());
    assert!(config.previous_keys.is_empty());
}

#[test]
fn test_backup_encryption_config_serialization() {
    let config = BackupEncryptionConfig {
        enabled: true,
        key_source: EncryptionKeySource::File {
            path: "/path/to/key".to_string(),
        },
        key_derivation: KeyDerivationParams::default(),
        key_identifier: Some("key-123".to_string()),
        passphrase_file: None,
        previous_keys: vec![PreviousBackupKey {
            key_source: EncryptionKeySource::Passphrase,
            key_identifier: Some("key-122".to_string()),
            passphrase_file: Some(PathBuf::from("/path/to/old")),
        }],
    };

    let json = serde_json::to_string(&config).unwrap();
    let deserialized: BackupEncryptionConfig = serde_json::from_str(&json).unwrap();

    assert_eq!(config.enabled, deserialized.enabled);
    assert_eq!(config.key_source, deserialized.key_source);
    assert_eq!(config.key_identifier, deserialized.key_identifier);
    assert_eq!(config, deserialized);
}

#[test]
fn test_backup_encryption_config_display() {
    let config = BackupEncryptionConfig {
        enabled: true,
        key_source: EncryptionKeySource::Passphrase,
        key_derivation: KeyDerivationParams::default(),
        key_identifier: None,
        passphrase_file: None,
        previous_keys: vec![PreviousBackupKey {
            key_source: EncryptionKeySource::HttpEndpoint {
                url: "https://user:hunter2@keys.example.com/old?token=s3cret".to_string(),
            },
            key_identifier: Some("key-1".to_string()),
            passphrase_file: None,
        }],
    };
    assert!(config.to_string().contains("enabled: true"));
    assert!(config.to_string().contains("key_source: passphrase"));
    // The URL of a key endpoint can carry a token.
    for shown in [config.to_string(), format!("{config:?}")] {
        assert!(shown.contains("key-1"), "{shown}");
        assert!(shown.contains("keys.example.com"), "{shown}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("s3cret"),
            "{shown}"
        );
    }
}

#[test]
fn test_key_derivation_params_custom_values() {
    let params = KeyDerivationParams {
        m_cost: 32 * 1024,
        t_cost: 4,
        p_cost: 2,
    };
    assert_eq!(params.m_cost, 32 * 1024);
    assert_eq!(params.t_cost, 4);
    assert_eq!(params.p_cost, 2);
}

#[test]
fn test_key_derivation_params_serialization() {
    let params = KeyDerivationParams {
        m_cost: 16384,
        t_cost: 3,
        p_cost: 1,
    };

    let json = serde_json::to_string(&params).unwrap();
    let deserialized: KeyDerivationParams = serde_json::from_str(&json).unwrap();

    assert_eq!(params.m_cost, deserialized.m_cost);
    assert_eq!(params.t_cost, deserialized.t_cost);
    assert_eq!(params.p_cost, deserialized.p_cost);
}

#[test]
fn test_key_derivation_params_from_json_partial() {
    let json = "{}";
    let params: KeyDerivationParams = serde_json::from_str(json).unwrap();
    assert_eq!(params.m_cost, 19 * 1024);
    assert_eq!(params.t_cost, 2);
    assert_eq!(params.p_cost, 1);
}

#[test]
fn test_backup_encryption_header_display() {
    let header = BackupEncryptionHeader::new(
        "test-key-id".to_string(),
        vec![0u8; BACKUP_ENCRYPTION_SALT_LEN],
        vec![0u8; BACKUP_ENCRYPTION_NONCE_LEN],
        KeyDerivationParams::default(),
        true,
        BackupArtifactIdentity::wal_segment("seg-1"),
    );

    let display = header.to_string();
    assert!(display.contains("test-key-id"));
    assert!(display.contains("compressed: true"));
    assert!(display.contains("WAL segment seg-1"));
}

#[test]
fn test_backup_artifact_identity_accepts() {
    let october = BackupArtifactIdentity::Backup {
        taken_at: Some("2026-10-01T00:00:00Z".to_string()),
    };
    let january = BackupArtifactIdentity::Backup {
        taken_at: Some("2026-01-01T00:00:00Z".to_string()),
    };
    let unnamed = BackupArtifactIdentity::Backup { taken_at: None };
    let segment = BackupArtifactIdentity::wal_segment("seg-1");

    // A timestamped name only opens the backup taken at that time.
    assert!(october.accepts(&october));
    assert!(!october.accepts(&january));
    assert!(!october.accepts(&unnamed));
    // Any other name opens any backup, but never a WAL segment.
    assert!(unnamed.accepts(&october));
    assert!(unnamed.accepts(&unnamed));
    assert!(!unnamed.accepts(&segment));
    // A segment only opens as itself.
    assert!(segment.accepts(&segment));
    assert!(!segment.accepts(&BackupArtifactIdentity::wal_segment("seg-2")));
    let manifest = BackupArtifactIdentity::PitrManifest;
    assert!(manifest.accepts(&manifest));
    for other in [&unnamed, &segment] {
        assert!(!manifest.accepts(other) && !other.accepts(&manifest));
    }
    assert!(!segment.accepts(&unnamed));

    assert!(BackupArtifactIdentity::wal_segment("a\u{1b}[2J").has_control_characters());
    assert!(!october.has_control_characters());

    let json = serde_json::to_string(&october).unwrap();
    assert_eq!(json, r#"{"backup":{"taken_at":"2026-10-01T00:00:00Z"}}"#);
    assert_eq!(
        serde_json::from_str::<BackupArtifactIdentity>(&json).unwrap(),
        october
    );
}

#[test]
fn test_backup_encryption_magic_constant() {
    assert_eq!(BACKUP_ENCRYPTION_MAGIC.len(), 20);
    assert_eq!(BACKUP_ENCRYPTION_MAGIC, b"KUBIDM_ENC_BACKUP_V2");
}

#[test]
fn test_backup_encryption_key_len_constant() {
    assert_eq!(BACKUP_ENCRYPTION_KEY_LEN, 32);
}

#[test]
fn test_backup_encryption_nonce_len_constant() {
    assert_eq!(BACKUP_ENCRYPTION_NONCE_LEN, 12);
}

#[test]
fn test_backup_encryption_salt_len_constant() {
    assert_eq!(BACKUP_ENCRYPTION_SALT_LEN, 16);
}

#[test]
fn test_s3_backup_metadata_not_encrypted() {
    let meta = S3BackupMetadata::new(
        "sha256".to_string(),
        "2024-01-01".to_string(),
        BackupCompression::Gzip,
        1024,
    );
    assert!(!meta.encrypted);
    assert!(meta.key_identifier.is_none());
}

#[test]
fn test_backup_encryption_header_validate_magic() {
    let header = BackupEncryptionHeader::new(
        "test-key".to_string(),
        vec![0u8; 16],
        vec![0u8; 12],
        KeyDerivationParams::default(),
        false,
        BackupArtifactIdentity::Backup { taken_at: None },
    );
    assert!(header.validate_magic());
}

#[test]
fn test_s3_backup_metadata_encrypted() {
    let meta = S3BackupMetadata::new_encrypted(
        "sha256".to_string(),
        "2024-01-01".to_string(),
        BackupCompression::Gzip,
        1024,
        "key-123".to_string(),
    );
    assert!(meta.encrypted);
    assert_eq!(meta.key_identifier, Some("key-123".to_string()));
}

#[test]
fn test_replication_config_default() {
    let config = ReplicationConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.regions.len(), 0);
    assert_eq!(config.sync_interval_seconds, 300);
}

#[test]
fn test_replication_status_display() {
    assert_eq!(
        ReplicationStatus::NotConfigured.to_string(),
        "Not Configured"
    );
    assert_eq!(ReplicationStatus::InProgress.to_string(), "In Progress");
    assert_eq!(
        ReplicationStatus::Failed {
            error: "network error".to_string()
        }
        .to_string(),
        "Failed: network error"
    );
}

#[test]
fn test_replication_region_status() {
    let status = ReplicationRegionStatus {
        region: "us-west-2".to_string(),
        bucket: "backup-bucket".to_string(),
        status: ReplicationStatus::Completed,
        last_sync_timestamp: Some("2024-01-01T00:00:00Z".to_string()),
        last_sync_backup_id: Some("backup-123".to_string()),
        lag_seconds: Some(60),
        bytes_replicated: 1024,
        backups_replicated: 5,
        pending_backups: 0,
        last_error: None,
    };
    assert!(status.last_error.is_none());
    assert_eq!(status.lag_seconds, Some(60));
    assert!(status.to_string().contains("pending: 0"));
}

#[test]
fn test_replication_region_config_to_s3_config() {
    let region = ReplicationRegionConfig {
        name: None,
        region: "eu-west-1".to_string(),
        endpoint: Some("https://s3.eu-west-1.example.com".to_string()),
        bucket: "kubidm-backups-eu".to_string(),
        path_prefix: Some("dr".to_string()),
        credentials: Some(S3Credentials {
            access_key_id: "eu-key".to_string(),
            secret_access_key: "eu-secret".to_string(),
            session_token: None,
        }),
        server_side_encryption: None,
        storage_class: "STANDARD_IA".to_string(),
        kms_key_id: None,
    };

    let s3 = region.to_s3_config();
    assert_eq!(s3.bucket, "kubidm-backups-eu");
    assert_eq!(s3.region.as_deref(), Some("eu-west-1"));
    assert_eq!(
        s3.endpoint.as_deref(),
        Some("https://s3.eu-west-1.example.com")
    );
    assert_eq!(s3.path_prefix.as_deref(), Some("dr"));
    assert_eq!(s3.credentials, region.credentials);
    assert_eq!(s3.server_side_encryption, None);
    assert_eq!(s3.storage_class, "STANDARD_IA");
    assert!(
        s3.replication.is_none(),
        "a replica never replicates further"
    );
}

#[test]
fn test_replication_region_config_to_s3_config_kms_shorthand() {
    let mut region = ReplicationRegionConfig {
        name: None,
        region: "eu-west-1".to_string(),
        endpoint: None,
        bucket: "kubidm-backups-eu".to_string(),
        path_prefix: None,
        credentials: None,
        server_side_encryption: None,
        storage_class: "STANDARD".to_string(),
        kms_key_id: Some("arn:aws:kms:eu-west-1:1:key/eu".to_string()),
    };

    // The shorthand alone selects aws:kms with that key.
    assert_eq!(
        region.to_s3_config().server_side_encryption,
        Some(S3ServerSideEncryption {
            algorithm: Some(S3EncryptionAlgorithm::AwsKms),
            kms_key_id: Some("arn:aws:kms:eu-west-1:1:key/eu".to_string()),
        })
    );

    // An explicit block without a key borrows the shorthand key.
    region.server_side_encryption = Some(S3ServerSideEncryption {
        algorithm: Some(S3EncryptionAlgorithm::AwsKms),
        kms_key_id: None,
    });
    assert_eq!(
        region
            .to_s3_config()
            .server_side_encryption
            .and_then(|sse| sse.kms_key_id)
            .as_deref(),
        Some("arn:aws:kms:eu-west-1:1:key/eu")
    );

    // An explicit block with its own key wins.
    region.server_side_encryption = Some(S3ServerSideEncryption {
        algorithm: Some(S3EncryptionAlgorithm::AwsKms),
        kms_key_id: Some("explicit".to_string()),
    });
    assert_eq!(
        region.to_s3_config().server_side_encryption,
        Some(S3ServerSideEncryption {
            algorithm: Some(S3EncryptionAlgorithm::AwsKms),
            kms_key_id: Some("explicit".to_string()),
        })
    );

    // AES256 never borrows the shorthand key: S3 rejects a KMS key with AES256, and the
    // configuration rejects the combination.
    region.server_side_encryption = Some(S3ServerSideEncryption {
        algorithm: Some(S3EncryptionAlgorithm::Aes256),
        kms_key_id: None,
    });
    assert_eq!(
        region.to_s3_config().server_side_encryption,
        Some(S3ServerSideEncryption {
            algorithm: Some(S3EncryptionAlgorithm::Aes256),
            kms_key_id: None,
        })
    );
}

#[test]
fn test_replication_health_check() {
    let check = ReplicationHealthCheck {
        overall_status: ReplicationStatus::Completed,
        regions: vec![],
        total_lag_seconds: 120,
        max_lag_seconds: 120,
        healthy_regions: 1,
        unhealthy_regions: 0,
        last_check_timestamp: "2024-01-01T00:00:00Z".to_string(),
    };
    assert_eq!(check.healthy_regions, 1);
    assert_eq!(check.unhealthy_regions, 0);
}

#[test]
fn test_replication_lag_metrics() {
    let metrics = ReplicationLagMetrics {
        region: "eu-west-1".to_string(),
        lag_seconds: 300,
        pending_backups: 2,
        last_backup_timestamp: Some("2024-01-01T00:00:00Z".to_string()),
        replication_delay_seconds: 60,
    };
    assert_eq!(metrics.lag_seconds, 300);
    assert_eq!(metrics.pending_backups, 2);
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct S3Config {
    pub bucket: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub credentials: Option<S3Credentials>,
    #[serde(default)]
    pub server_side_encryption: Option<S3ServerSideEncryption>,
    #[serde(default = "default_s3_storage_class")]
    pub storage_class: String,
    #[serde(default)]
    pub replication: Option<ReplicationConfig>,
}

fn default_s3_storage_class() -> String {
    "STANDARD".to_string()
}

impl S3Config {
    /// A minimal configuration for `bucket` with every optional setting unset and the
    /// default storage class. Credentials and region then come from the SDK's default
    /// provider chain (environment, profile, instance role).
    pub fn with_bucket(bucket: String) -> Self {
        Self {
            bucket,
            region: None,
            endpoint: None,
            path_prefix: None,
            credentials: None,
            server_side_encryption: None,
            storage_class: default_s3_storage_class(),
            replication: None,
        }
    }
}

impl Display for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "S3Config {{ bucket: {}, region: {:?}, endpoint: {:?}, replication_enabled: {} }}",
            self.bucket,
            self.region,
            self.endpoint,
            self.replication
                .as_ref()
                .map(|r| r.enabled)
                .unwrap_or(false)
        )
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct S3Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default)]
    pub session_token: Option<String>,
}

/// The secrets are never printed, so that a logged or printed configuration does not
/// leak them.
impl std::fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct S3ServerSideEncryption {
    #[serde(default)]
    pub algorithm: Option<S3EncryptionAlgorithm>,
    #[serde(default)]
    pub kms_key_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
pub enum S3EncryptionAlgorithm {
    #[serde(rename = "AES256")]
    Aes256,
    #[default]
    #[serde(rename = "aws:kms")]
    AwsKms,
}

impl Display for S3EncryptionAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            S3EncryptionAlgorithm::Aes256 => write!(f, "AES256"),
            S3EncryptionAlgorithm::AwsKms => write!(f, "aws:kms"),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReplicationRegionConfig {
    /// The name of the replica, shown by `replicate-status` and selected by `--region`.
    /// Defaults to `region`; it only needs to be set when two replicas share a signing
    /// region, such as two buckets in one AWS region or two S3-compatible stores that both
    /// sign with the same region.
    #[serde(default)]
    pub name: Option<String>,
    /// The signing region of the requests to the replica's bucket.
    pub region: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    pub bucket: String,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub credentials: Option<S3Credentials>,
    #[serde(default)]
    pub server_side_encryption: Option<S3ServerSideEncryption>,
    #[serde(default = "default_s3_storage_class")]
    pub storage_class: String,
    #[serde(default)]
    pub kms_key_id: Option<String>,
}

impl ReplicationRegionConfig {
    /// The name of the replica: `name` when set, `region` otherwise.
    pub fn name(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.region)
    }

    /// The S3 configuration of this replica: the region's bucket, endpoint, prefix,
    /// credentials, encryption and storage class, with `region` as the signing region.
    /// Everything the server does against the primary bucket (upload, listing, retention,
    /// download, verification) works against the replica through this configuration.
    ///
    /// A region level `kms_key_id` is a shorthand for `aws:kms` server-side encryption
    /// with that key. An explicit `server_side_encryption` block wins when both are set
    /// and only fills its missing `kms_key_id` from the shorthand, and only when it selects
    /// `aws:kms`: S3 rejects a KMS key together with `AES256`.
    pub fn to_s3_config(&self) -> S3Config {
        let server_side_encryption = match (&self.server_side_encryption, &self.kms_key_id) {
            (Some(sse), kms_key_id) => Some(S3ServerSideEncryption {
                algorithm: sse.algorithm.clone(),
                kms_key_id: sse.kms_key_id.clone().or_else(|| {
                    kms_key_id
                        .clone()
                        .filter(|_| sse.algorithm != Some(S3EncryptionAlgorithm::Aes256))
                }),
            }),
            (None, Some(kms_key_id)) => Some(S3ServerSideEncryption {
                algorithm: Some(S3EncryptionAlgorithm::AwsKms),
                kms_key_id: Some(kms_key_id.clone()),
            }),
            (None, None) => None,
        };

        S3Config {
            bucket: self.bucket.clone(),
            region: Some(self.region.clone()),
            endpoint: self.endpoint.clone(),
            path_prefix: self.path_prefix.clone(),
            credentials: self.credentials.clone(),
            server_side_encryption,
            storage_class: self.storage_class.clone(),
            replication: None,
        }
    }
}

impl Display for ReplicationRegionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ReplicationRegionConfig {{ name: {}, region: {}, bucket: {}, endpoint: {:?} }}",
            self.name(),
            self.region,
            self.bucket,
            self.endpoint
        )
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReplicationConfig {
    #[serde(default = "default_replication_enabled")]
    pub enabled: bool,
    pub regions: Vec<ReplicationRegionConfig>,
    #[serde(default = "default_replication_sync_interval")]
    pub sync_interval_seconds: u64,
}

fn default_replication_enabled() -> bool {
    false
}

fn default_replication_sync_interval() -> u64 {
    300
}

impl Default for ReplicationConfig {
    fn default() -> Self {
        Self {
            enabled: default_replication_enabled(),
            regions: Vec::new(),
            sync_interval_seconds: default_replication_sync_interval(),
        }
    }
}

impl Display for ReplicationConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ReplicationConfig {{ enabled: {}, regions: {}, sync_interval: {}s }}",
            self.enabled,
            self.regions.len(),
            self.sync_interval_seconds
        )
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub enum ReplicationStatus {
    NotConfigured,
    Pending,
    InProgress,
    Completed,
    Failed { error: String },
    Degraded { message: String },
}

impl Display for ReplicationStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReplicationStatus::NotConfigured => write!(f, "Not Configured"),
            ReplicationStatus::Pending => write!(f, "Pending"),
            ReplicationStatus::InProgress => write!(f, "In Progress"),
            ReplicationStatus::Completed => write!(f, "Completed"),
            ReplicationStatus::Failed { error } => write!(f, "Failed: {}", error),
            ReplicationStatus::Degraded { message } => write!(f, "Degraded: {}", message),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReplicationRegionStatus {
    /// The name of the replica: its `name`, or its signing region when it has none.
    pub region: String,
    pub bucket: String,
    pub status: ReplicationStatus,
    /// Timestamp recorded in the metadata of the newest backup present in the region.
    pub last_sync_timestamp: Option<String>,
    /// Key of the newest backup present in the region.
    pub last_sync_backup_id: Option<String>,
    /// Age of the region relative to the primary: the seconds between the newest primary
    /// backup and the newest backup present in the region. Zero when the region holds the
    /// newest primary backup, None when the region holds none of the primary backups.
    pub lag_seconds: Option<u64>,
    pub bytes_replicated: u64,
    /// Primary backups found intact in the region.
    pub backups_replicated: u64,
    /// Primary backups missing from the region or differing from the primary copy.
    pub pending_backups: u64,
    pub last_error: Option<String>,
}

impl Display for ReplicationRegionStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Region {} (bucket: {}): {} - lag: {}s, backups: {}, pending: {}, bytes: {}",
            self.region,
            self.bucket,
            self.status,
            self.lag_seconds.unwrap_or(0),
            self.backups_replicated,
            self.pending_backups,
            self.bytes_replicated
        )
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReplicationHealthCheck {
    pub overall_status: ReplicationStatus,
    pub regions: Vec<ReplicationRegionStatus>,
    pub total_lag_seconds: u64,
    pub max_lag_seconds: u64,
    pub healthy_regions: usize,
    pub unhealthy_regions: usize,
    pub last_check_timestamp: String,
}

impl Display for ReplicationHealthCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ReplicationHealth {{ overall: {}, healthy: {}, unhealthy: {}, max_lag: {}s }}",
            self.overall_status, self.healthy_regions, self.unhealthy_regions, self.max_lag_seconds
        )
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReplicationLagMetrics {
    /// The name of the replica: its `name`, or its signing region when it has none.
    pub region: String,
    pub lag_seconds: u64,
    pub pending_backups: usize,
    pub last_backup_timestamp: Option<String>,
    /// The configured `sync_interval_seconds`: how long a backup may wait for the next
    /// replication sync, not a measured delay.
    pub replication_delay_seconds: u64,
}

impl Display for ReplicationLagMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ReplicationLag {{ region: {}, lag: {}s, pending: {} }}",
            self.region, self.lag_seconds, self.pending_backups
        )
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct KeyDerivationParams {
    #[serde(default = "default_argon2_m_cost")]
    pub m_cost: u32,
    #[serde(default = "default_argon2_t_cost")]
    pub t_cost: u32,
    #[serde(default = "default_argon2_p_cost")]
    pub p_cost: u32,
}

fn default_argon2_m_cost() -> u32 {
    19 * 1024
}

fn default_argon2_t_cost() -> u32 {
    2
}

fn default_argon2_p_cost() -> u32 {
    1
}

impl Default for KeyDerivationParams {
    fn default() -> Self {
        Self {
            m_cost: default_argon2_m_cost(),
            t_cost: default_argon2_t_cost(),
            p_cost: default_argon2_p_cost(),
        }
    }
}

impl Display for KeyDerivationParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "KeyDerivationParams {{ m_cost: {}, t_cost: {}, p_cost: {} }}",
            self.m_cost, self.t_cost, self.p_cost
        )
    }
}

/// The part of a key endpoint URL that messages and logs may show: scheme, host and port.
/// The user information, path and query can carry a token.
pub fn redact_key_endpoint(url: &str) -> String {
    let Ok(url) = Url::parse(url) else {
        return "<not a URL>".to_string();
    };
    let scheme = url.scheme();
    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{scheme}://{host}:{port}"),
        (Some(host), None) => format!("{scheme}://{host}"),
        (None, _) => format!("{scheme}:"),
    }
}

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub enum EncryptionKeySource {
    #[default]
    Passphrase,
    File {
        path: String,
    },
    HttpEndpoint {
        url: String,
    },
}

impl Display for EncryptionKeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EncryptionKeySource::Passphrase => write!(f, "passphrase"),
            EncryptionKeySource::File { path } => write!(f, "file:{}", path),
            EncryptionKeySource::HttpEndpoint { url } => {
                write!(f, "http:{}", redact_key_endpoint(url))
            }
        }
    }
}

impl std::fmt::Debug for EncryptionKeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EncryptionKeySource({self})")
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct BackupEncryptionConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub key_source: EncryptionKeySource,
    #[serde(default)]
    pub key_derivation: KeyDerivationParams,
    /// Name written into every artifact and into the S3 metadata sidecar to tell which key
    /// an artifact needs. Defaults to a fingerprint of the key material for a key file or
    /// key endpoint, and to `passphrase` for a passphrase, which is never fingerprinted.
    #[serde(default)]
    pub key_identifier: Option<String>,
    /// With `key_source = "Passphrase"`: read the passphrase from this file instead of the
    /// `KUBIDM_BACKUP_PASSPHRASE` environment variable. Trailing whitespace is ignored.
    #[serde(default)]
    pub passphrase_file: Option<PathBuf>,
    /// Keys that were used before this one. They only open the backups and WAL segments made
    /// with them, and never encrypt anything.
    #[serde(default)]
    pub previous_keys: Vec<PreviousBackupKey>,
}

/// A key of `[[online_backup.encryption.previous_keys]]`: where to read a secret that
/// `[online_backup.encryption]` named before the key was changed.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct PreviousBackupKey {
    #[serde(default)]
    pub key_source: EncryptionKeySource,
    /// The `key_identifier` this key had. Without one the key is tried on every artifact
    /// that no other key opens.
    #[serde(default)]
    pub key_identifier: Option<String>,
    /// Required with `key_source = "Passphrase"`: the `KUBIDM_BACKUP_PASSPHRASE` environment
    /// variable is only read for the current key.
    #[serde(default)]
    pub passphrase_file: Option<PathBuf>,
}

impl Display for PreviousBackupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PreviousBackupKey {{ key_source: {}, passphrase_file: {:?}, key_identifier: {:?} }}",
            self.key_source, self.passphrase_file, self.key_identifier
        )
    }
}

impl Default for BackupEncryptionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            key_source: EncryptionKeySource::Passphrase,
            key_derivation: KeyDerivationParams::default(),
            key_identifier: None,
            passphrase_file: None,
            previous_keys: Vec::new(),
        }
    }
}

impl Display for BackupEncryptionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "BackupEncryptionConfig {{ enabled: {}, key_source: {}, passphrase_file: {:?}, key_identifier: {:?}, key_derivation: {}, previous_keys: [",
            self.enabled, self.key_source, self.passphrase_file, self.key_identifier, self.key_derivation
        )?;
        for (index, key) in self.previous_keys.iter().enumerate() {
            let separator = if index == 0 { "" } else { ", " };
            write!(f, "{separator}{key}")?;
        }
        write!(f, "] }}")
    }
}

/// What an encrypted artifact is. It is recorded in the authenticated header of the
/// artifact, so that an artifact can not be passed off as another one: an older backup
/// copied over the name of a newer one, or a WAL segment stored under the id of another
/// segment, is refused when it is opened.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BackupArtifactIdentity {
    /// A backup of the database.
    Backup {
        /// The RFC3339 timestamp of a backup stored under an automatically generated name,
        /// `backup-<taken_at>.json[.gz][.enc]`. `None` for a backup under any other name, or
        /// written to stdout, since such a name does not claim when it was taken.
        taken_at: Option<String>,
    },
    /// A segment of the point-in-time recovery WAL archive.
    WalSegment { segment_id: String },
    /// The seal of the manifest of the WAL archive.
    PitrManifest,
}

impl BackupArtifactIdentity {
    /// A WAL segment of the archive.
    pub fn wal_segment(segment_id: impl Into<String>) -> Self {
        BackupArtifactIdentity::WalSegment {
            segment_id: segment_id.into(),
        }
    }

    /// Whether an artifact recorded as `recorded` may be opened as `self`: a WAL segment
    /// only as the same segment, a backup under an automatically generated name only as
    /// a backup taken at that time, and a backup under any other name as any backup.
    pub fn accepts(&self, recorded: &BackupArtifactIdentity) -> bool {
        match (self, recorded) {
            (
                BackupArtifactIdentity::Backup { taken_at: None },
                BackupArtifactIdentity::Backup { .. },
            ) => true,
            (expected, recorded) => expected == recorded,
        }
    }

    /// Whether the values carry control characters, which must not reach log lines or
    /// terminal output before the header is authenticated.
    pub fn has_control_characters(&self) -> bool {
        let value = match self {
            BackupArtifactIdentity::Backup { taken_at } => taken_at.as_deref().unwrap_or(""),
            BackupArtifactIdentity::WalSegment { segment_id } => segment_id.as_str(),
            BackupArtifactIdentity::PitrManifest => "",
        };
        value.chars().any(char::is_control)
    }
}

impl Display for BackupArtifactIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackupArtifactIdentity::Backup {
                taken_at: Some(taken_at),
            } => write!(f, "the backup taken at {taken_at}"),
            BackupArtifactIdentity::Backup { taken_at: None } => {
                write!(f, "a backup without a timestamped name")
            }
            BackupArtifactIdentity::WalSegment { segment_id } => {
                write!(f, "WAL segment {segment_id}")
            }
            BackupArtifactIdentity::PitrManifest => write!(f, "the seal of a PITR manifest"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupEncryptionHeader {
    pub magic: String,
    pub key_identifier: String,
    pub salt: Vec<u8>,
    pub nonce: Vec<u8>,
    pub key_derivation: KeyDerivationParams,
    pub compressed: bool,
    /// What the artifact is, see [`BackupArtifactIdentity`].
    pub artifact: BackupArtifactIdentity,
}

impl BackupEncryptionHeader {
    pub fn new(
        key_identifier: String,
        salt: Vec<u8>,
        nonce: Vec<u8>,
        key_derivation: KeyDerivationParams,
        compressed: bool,
        artifact: BackupArtifactIdentity,
    ) -> Self {
        Self {
            magic: String::from_utf8_lossy(BACKUP_ENCRYPTION_MAGIC).to_string(),
            key_identifier,
            salt,
            nonce,
            key_derivation,
            compressed,
            artifact,
        }
    }

    pub fn validate_magic(&self) -> bool {
        self.magic.as_bytes() == BACKUP_ENCRYPTION_MAGIC
    }
}

impl Display for BackupEncryptionHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "BackupEncryptionHeader {{ key_identifier: {}, compressed: {}, artifact: {} }}",
            self.key_identifier, self.compressed, self.artifact
        )
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct S3BackupMetadata {
    pub checksum_sha256: String,
    pub timestamp: String,
    pub compression: BackupCompression,
    pub size_bytes: u64,
    #[serde(default)]
    pub encrypted: bool,
    #[serde(default)]
    pub key_identifier: Option<String>,
}

impl S3BackupMetadata {
    pub fn new(
        checksum_sha256: String,
        timestamp: String,
        compression: BackupCompression,
        size_bytes: u64,
    ) -> Self {
        Self {
            checksum_sha256,
            timestamp,
            compression,
            size_bytes,
            encrypted: false,
            key_identifier: None,
        }
    }

    pub fn new_encrypted(
        checksum_sha256: String,
        timestamp: String,
        compression: BackupCompression,
        size_bytes: u64,
        key_identifier: String,
    ) -> Self {
        Self {
            checksum_sha256,
            timestamp,
            compression,
            size_bytes,
            encrypted: true,
            key_identifier: Some(key_identifier),
        }
    }
}

/// Configuration of write-ahead log (WAL) archiving for point-in-time recovery.
///
/// When enabled, every committed write transaction appends the full serialised state of
/// each entry it changed to a local WAL segment. Closed segments are uploaded to S3 when
/// an S3 configuration is present (this section's, or otherwise the one of
/// `[online_backup.s3]`) and are otherwise kept in `local_path`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct WalArchiveConfig {
    #[serde(default = "default_wal_enabled")]
    pub enabled: bool,
    /// S3 location of the archived segments. Defaults to the `[online_backup.s3]` section.
    #[serde(default)]
    pub s3: Option<S3Config>,
    /// How long archived segments are kept. A segment is never deleted while it is newer
    /// than the oldest base backup that is still available, whatever this value.
    #[serde(default = "default_wal_retention_days")]
    pub retention_days: u32,
    /// A segment is closed once the records it holds reach this size.
    #[serde(default = "default_wal_segment_size")]
    pub segment_size_bytes: u64,
    /// A segment is also closed once it is this old, so that a quiet server still archives
    /// its changes regularly. This is also the period of the upload task.
    #[serde(default = "default_wal_segment_interval_seconds")]
    pub segment_interval_seconds: u64,
    /// Directory the server writes segments to before they are uploaded, and where they
    /// stay when no S3 location is configured. Defaults to `wal` next to the database.
    #[serde(default)]
    pub local_path: Option<PathBuf>,
    /// How the records of the open segment, which only a closed segment archives, survive
    /// an unclean stop of the server.
    #[serde(default)]
    pub open_segment_journal: WalJournalMode,
    /// With `open_segment_journal = "Interval"`, how often in milliseconds the server syncs
    /// the journal to disk when commits wrote to it since the last sync: the longest a
    /// commit waits for its journal to reach the disk, give or take the scheduling of the
    /// timer that syncs it.
    #[serde(default = "default_wal_journal_sync_interval_ms")]
    pub journal_sync_interval_ms: u64,
}

/// How the records of the open WAL segment survive an unclean stop (a crash, a kill, a
/// power loss). Every mode but `Off` appends the records of every commit to a journal file
/// next to the segment in the WAL directory; the next start, or `recover`, closes the
/// segment from it. Whatever the journal misses is recorded as a gap, never lost silently.
#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
pub enum WalJournalMode {
    /// The journal is synced to disk by every write commit, before the commit returns, so
    /// whatever stops the server the journal holds every commit the database holds, except
    /// one in flight when the server stopped (committed by the database, not yet synced to
    /// the journal), which is then recorded as a gap. This
    /// costs one more disk sync per write transaction; since write transactions are
    /// serialised, and every authentication writes its session, it bounds write throughput
    /// and adds to login latency on slow storage.
    #[default]
    Commit,
    /// The journal is written by every commit and synced every `journal_sync_interval_ms`
    /// when it changed: a crash or kill of the server loses nothing, while a power loss or
    /// an operating system crash can lose the commits of that interval, which are then
    /// recorded as a gap.
    Interval,
    /// No journal: the open segment lives in memory only, and an unclean stop loses it,
    /// which is recorded as a gap.
    Off,
}

impl Display for WalJournalMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalJournalMode::Commit => write!(f, "Commit"),
            WalJournalMode::Interval => write!(f, "Interval"),
            WalJournalMode::Off => write!(f, "Off"),
        }
    }
}

fn default_wal_journal_sync_interval_ms() -> u64 {
    1000
}

fn default_wal_enabled() -> bool {
    false
}

fn default_wal_retention_days() -> u32 {
    7
}

/// The largest `segment_size_bytes` accepted: a segment lives in memory until it is
/// closed, and recovery reads it whole.
pub const MAX_WAL_SEGMENT_SIZE_BYTES: u64 = 1024 * 1024 * 1024;

fn default_wal_segment_size() -> u64 {
    16 * 1024 * 1024
}

fn default_wal_segment_interval_seconds() -> u64 {
    300
}

impl Default for WalArchiveConfig {
    fn default() -> Self {
        Self {
            enabled: default_wal_enabled(),
            s3: None,
            retention_days: default_wal_retention_days(),
            segment_size_bytes: default_wal_segment_size(),
            segment_interval_seconds: default_wal_segment_interval_seconds(),
            local_path: None,
            open_segment_journal: WalJournalMode::default(),
            journal_sync_interval_ms: default_wal_journal_sync_interval_ms(),
        }
    }
}

impl WalArchiveConfig {
    /// Check the numeric settings. Returns the offending key and the reason.
    pub fn validate(&self) -> Result<(), String> {
        if self.segment_size_bytes == 0 {
            return Err("segment_size_bytes must be greater than zero".to_string());
        }
        if self.segment_size_bytes > MAX_WAL_SEGMENT_SIZE_BYTES {
            return Err(format!(
                "segment_size_bytes must be at most {MAX_WAL_SEGMENT_SIZE_BYTES} (1 GiB): a \
                 segment is held in memory until it is closed, and read whole by recovery"
            ));
        }
        if self.journal_sync_interval_ms == 0 {
            return Err("journal_sync_interval_ms must be greater than zero".to_string());
        }
        if self.retention_days == 0 {
            return Err("retention_days must be greater than zero".to_string());
        }
        if self.segment_interval_seconds == 0 {
            return Err("segment_interval_seconds must be greater than zero".to_string());
        }
        Ok(())
    }

    pub fn segment_interval(&self) -> Duration {
        Duration::from_secs(self.segment_interval_seconds)
    }

    pub fn retention(&self) -> Duration {
        Duration::from_secs(u64::from(self.retention_days) * 24 * 60 * 60)
    }

    pub fn journal_sync_interval(&self) -> Duration {
        Duration::from_millis(self.journal_sync_interval_ms)
    }
}

impl Display for WalArchiveConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "WalArchiveConfig {{ enabled: {}, retention_days: {}, segment_size: {}, segment_interval_seconds: {}, local_path: {:?}, open_segment_journal: {}, journal_sync_interval_ms: {} }}",
            self.enabled,
            self.retention_days,
            self.segment_size_bytes,
            self.segment_interval_seconds,
            self.local_path,
            self.open_segment_journal,
            self.journal_sync_interval_ms
        )
    }
}

/// The name of the PITR manifest, in the WAL directory or under the S3 prefix.
pub const PITR_MANIFEST_KEY: &str = "pitr-manifest.json";
/// The S3 key prefix, below the configured `path_prefix`, under which segments are stored.
pub const WAL_SEGMENT_KEY_PREFIX: &str = "wal/";
/// Current version of the manifest format.
pub const PITR_MANIFEST_VERSION: u32 = 1;

/// A closed, archived WAL segment as the manifest describes it.
///
/// `start_ts` and `end_ts` are the CID timestamps of the first and last record. All CIDs
/// of a segment belong to one server (`server_uuid`), and records are ordered by CID.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct WalSegment {
    /// The file name of the segment. Lexical order is CID order.
    pub segment_id: String,
    pub server_uuid: Uuid,
    pub start_ts: Duration,
    pub end_ts: Duration,
    pub first_cid: String,
    pub last_cid: String,
    pub entry_count: u64,
    pub checksum_sha256: String,
    pub size_bytes: u64,
    pub compression: BackupCompression,
    /// Server version that wrote the segment. Segments can only be replayed by the same
    /// version, like backups.
    pub server_version: String,
    /// RFC3339 rendering of `end_ts`, for display.
    pub created_at: String,
    /// The identifier of the client-side backup encryption key the archived copy of the
    /// segment is sealed with, or None when the archived copy is the segment exactly as the
    /// backend wrote it. `checksum_sha256` and `size_bytes` always describe the plaintext
    /// segment, which is what a recovery checks after decrypting it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_key: Option<String>,
}

impl WalSegment {
    /// The name the archived copy of this segment is stored under: the segment id, with
    /// the [`BACKUP_ENCRYPTED_SUFFIX`] when it is encrypted, as for backups.
    pub fn stored_name(&self) -> String {
        match self.encryption_key {
            Some(_) => format!("{}{BACKUP_ENCRYPTED_SUFFIX}", self.segment_id),
            None => self.segment_id.clone(),
        }
    }

    /// The S3 key of the archived copy of this segment relative to the configured
    /// `path_prefix`.
    pub fn object_key(&self) -> String {
        format!("{WAL_SEGMENT_KEY_PREFIX}{}", self.stored_name())
    }
}

impl Display for WalSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "WalSegment {{ id: {}, server: {}, range: {:?}-{:?}, entries: {}, size: {} }}",
            self.segment_id,
            self.server_uuid,
            self.start_ts,
            self.end_ts,
            self.entry_count,
            self.size_bytes
        )
    }
}

/// A base backup the manifest knows about.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PitrBaseBackup {
    /// File name (local) or object key relative to `path_prefix` (S3) of the backup.
    pub key: String,
    /// RFC3339 time the backup was taken.
    pub timestamp: String,
    /// The CID timestamp watermark of the backup: the timestamp of the last transaction
    /// the backup contains. WAL records with a CID timestamp above it are not in the
    /// backup and must be replayed on top of it.
    pub watermark_ts: Duration,
    /// Server version that wrote the backup.
    pub server_version: String,
    /// The server uuid the backup carries. None for a base indexed before it was
    /// recorded; such a base never replays across a [`PitrServerUuidChange`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_uuid: Option<Uuid>,
    /// SHA-256 (hex) of the stored backup, encrypted when it is. Recovery refuses a backup
    /// with another content. None for a base indexed before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_sha256: Option<String>,
}

/// The server of an archive took a new identity at `at_ts`: a replication refresh replaced
/// the whole database and its server uuid, or a restore or recovery put a database with
/// another server uuid in place. The archive goes on with the new uuid, and the change is
/// a boundary for recovery: the state after it does not follow from the history before
/// it, so a base backup taken under another identity never replays across it.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PitrServerUuidChange {
    pub from_server_uuid: Uuid,
    pub to_server_uuid: Uuid,
    /// The CID timestamp from which on the new identity holds: the CID of the refresh, or
    /// the end of the history a restore or recovery abandoned.
    pub at_ts: Duration,
    /// What caused it, for display.
    pub reason: String,
}

/// A range of history abandoned by a restore or a point-in-time recovery.
///
/// Restoring or recovering the database to the CID timestamp `after_ts` discards everything
/// the server committed after it. Those transactions are still in the WAL archive, and base
/// backups may have been taken while they were live, but they no longer describe the
/// database: replaying them on a later recovery would resurrect state the operator chose to
/// discard. Every WAL record and base backup watermark in `(after_ts, until_ts]` is
/// therefore ignored. `until_ts` is at least the time of the restore or recovery, so the
/// transactions of the server started on the recovered database lie after it.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PitrTimelineBreak {
    /// The CID timestamp the database was restored or recovered to.
    pub after_ts: Duration,
    /// The end of the abandoned range.
    pub until_ts: Duration,
    /// RFC3339 time of the restore or recovery, for display.
    pub at: String,
    /// The command that caused it, for display.
    pub reason: String,
}

impl PitrTimelineBreak {
    /// Whether the CID timestamp `ts` lies in the abandoned range.
    pub fn contains(&self, ts: Duration) -> bool {
        ts > self.after_ts && ts <= self.until_ts
    }
}

/// CID timestamps whose WAL records are missing from the archive, because a committed
/// transaction could not be recorded or the server stopped without archiving its open
/// segment. Replaying from a base backup across a gap would silently skip changes, so a
/// recovery whose replay range overlaps `[from_ts, until_ts]` is refused; a base backup
/// taken after `until_ts` closes the gap.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PitrWalGap {
    pub from_ts: Duration,
    pub until_ts: Duration,
    /// Why the records are missing, for display.
    pub reason: String,
}

/// Index of the base backups and WAL segments a server has archived.
///
/// The manifest is the source of truth for recovery: it pairs every base backup with its
/// CID watermark so that the segments that follow it can be selected, and records the
/// ranges of history that a restore or recovery abandoned.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct PitrManifest {
    pub version: u32,
    pub server_uuid: Uuid,
    /// Ordered by `watermark_ts`.
    pub base_backups: Vec<PitrBaseBackup>,
    /// Ordered by `start_ts`.
    pub segments: Vec<WalSegment>,
    /// Ordered by `until_ts`.
    #[serde(default)]
    pub timeline_breaks: Vec<PitrTimelineBreak>,
    /// Ordered by `from_ts`.
    #[serde(default)]
    pub gaps: Vec<PitrWalGap>,
    /// The identities the server had before `server_uuid`, in the order they changed.
    #[serde(default)]
    pub server_uuid_changes: Vec<PitrServerUuidChange>,
    /// The CID timestamp up to which the archive accounts for every transaction the server
    /// committed, including those that archived no change, as of the last synchronisation
    /// that archived everything the server had recorded. A server that starts without the
    /// record of its WAL directory compares its database with it (see
    /// [`Self::covered_until`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covered_until_ts: Option<Duration>,
    /// RFC3339 time of the last update, for display.
    pub updated_at: String,
}

impl PitrManifest {
    pub fn new(server_uuid: Uuid) -> Self {
        Self {
            version: PITR_MANIFEST_VERSION,
            server_uuid,
            base_backups: Vec::new(),
            segments: Vec::new(),
            timeline_breaks: Vec::new(),
            gaps: Vec::new(),
            server_uuid_changes: Vec::new(),
            covered_until_ts: None,
            updated_at: String::new(),
        }
    }

    /// How far the archive holds the history of the server: the end of the newest segment,
    /// gap or abandoned history, or [`Self::covered_until_ts`], whichever is newest. Base
    /// backups do not count: a base is indexed when it is taken, before the segments up to
    /// its watermark are archived. An archive that holds only base backups holds the history
    /// from the oldest of them on. None for an archive that holds no history yet.
    pub fn covered_until(&self) -> Option<Duration> {
        self.archived_until()
            .or_else(|| self.base_backups.iter().map(|base| base.watermark_ts).min())
    }

    /// [`Self::covered_until`] without the base backups.
    fn archived_until(&self) -> Option<Duration> {
        self.segments
            .iter()
            .map(|segment| segment.end_ts)
            .chain(self.gaps.iter().map(|gap| gap.until_ts))
            .chain(self.timeline_breaks.iter().map(|b| b.until_ts))
            .chain(self.covered_until_ts)
            .max()
    }

    /// The history between what the archive holds ([`Self::covered_until`]) and the newest
    /// base backup, as a gap: the segments up to the watermark of that base are not
    /// archived (yet). They may still be in the WAL directory of the server, or lost with
    /// it; either way a replay from an older base across them would miss them. None when
    /// the archive holds everything up to the newest base.
    pub fn unarchived_range(&self) -> Option<PitrWalGap> {
        let newest = self
            .base_backups
            .iter()
            .map(|base| base.watermark_ts)
            .filter(|ts| !self.is_abandoned(*ts))
            .max()?;
        let held = self.covered_until()?;
        (held < newest).then(|| PitrWalGap {
            from_ts: held + Duration::from_nanos(1),
            until_ts: newest,
            reason: "not archived: the segments up to the newest base backup are not in the \
                     archive (still in the server's WAL directory, or lost with it)"
                .to_string(),
        })
    }

    /// Whether `server_uuid` is, or was, the identity of the server of this archive.
    pub fn knows_server(&self, server_uuid: Uuid) -> bool {
        self.server_uuid == server_uuid
            || self.server_uuid_changes.iter().any(|change| {
                change.from_server_uuid == server_uuid || change.to_server_uuid == server_uuid
            })
    }

    /// Record that the server took the identity `change.to_server_uuid`. Recording a change
    /// twice changes nothing. Returns whether the manifest changed, or an error when the
    /// change does not start from the current identity: it then belongs to another archive.
    pub fn apply_server_uuid_change(
        &mut self,
        change: &PitrServerUuidChange,
    ) -> Result<bool, String> {
        let known = |known: &PitrServerUuidChange| {
            known.from_server_uuid == change.from_server_uuid
                && known.to_server_uuid == change.to_server_uuid
                && known.at_ts == change.at_ts
        };
        if self.server_uuid_changes.iter().any(known) {
            return Ok(false);
        }
        if self.server_uuid != change.from_server_uuid {
            return Err(format!(
                "the server changed its identity from {} to {}, but this archive belongs to {}",
                change.from_server_uuid, change.to_server_uuid, self.server_uuid
            ));
        }
        self.server_uuid = change.to_server_uuid;
        self.server_uuid_changes.push(change.clone());
        Ok(true)
    }

    /// The first change of identity a replay from `base` up to `target_ts` would cross
    /// without `base` belonging to the identity it changed to. A change in abandoned
    /// history is ignored, since that history is never replayed.
    pub fn identity_change_blocking(
        &self,
        base: &PitrBaseBackup,
        target_ts: Duration,
    ) -> Option<&PitrServerUuidChange> {
        self.server_uuid_changes.iter().find(|change| {
            base.watermark_ts < change.at_ts
                && change.at_ts <= target_ts
                && base.server_uuid != Some(change.to_server_uuid)
                && !self.is_abandoned(change.at_ts)
        })
    }

    /// Record a base backup, replacing any earlier record of the same key.
    pub fn add_base_backup(&mut self, base: PitrBaseBackup) {
        self.base_backups
            .retain(|existing| existing.key != base.key);
        self.base_backups.push(base);
        self.base_backups
            .sort_by(|a, b| a.watermark_ts.cmp(&b.watermark_ts).then(a.key.cmp(&b.key)));
    }

    /// Record a segment, replacing any earlier record of the same id.
    pub fn add_segment(&mut self, segment: WalSegment) {
        self.segments
            .retain(|existing| existing.segment_id != segment.segment_id);
        self.segments.push(segment);
        self.segments.sort_by(|a, b| {
            a.start_ts
                .cmp(&b.start_ts)
                .then(a.segment_id.cmp(&b.segment_id))
        });
    }

    /// Record that a restore or recovery abandoned the history in `(after_ts, until_ts]`.
    /// The base backups taken during that history are dropped from the index, since they
    /// hold state that no longer exists; their artifacts are left to backup retention.
    pub fn add_timeline_break(&mut self, timeline_break: PitrTimelineBreak) {
        self.base_backups
            .retain(|base| !timeline_break.contains(base.watermark_ts));
        self.timeline_breaks.push(timeline_break);
        self.timeline_breaks.sort_by(|a, b| {
            a.until_ts
                .cmp(&b.until_ts)
                .then(a.after_ts.cmp(&b.after_ts))
        });
    }

    /// Record a gap in the archive, ignoring one already recorded.
    pub fn add_gap(&mut self, gap: PitrWalGap) {
        if self
            .gaps
            .iter()
            .any(|known| known.from_ts == gap.from_ts && known.until_ts == gap.until_ts)
        {
            return;
        }
        self.gaps.push(gap);
        self.gaps
            .sort_by(|a, b| a.from_ts.cmp(&b.from_ts).then(a.until_ts.cmp(&b.until_ts)));
    }

    /// The first gap that makes replaying from a base with watermark `watermark_ts` up to
    /// `target_ts` incomplete: one that overlaps `(watermark_ts, target_ts]`. A gap that
    /// lies entirely in abandoned history is ignored, since that history is never
    /// replayed.
    ///
    /// The history the archive does not hold up to the newest base backup
    /// ([`Self::unarchived_range`]) counts as a gap.
    pub fn gap_blocking(&self, watermark_ts: Duration, target_ts: Duration) -> Option<PitrWalGap> {
        let blocks = |gap: &PitrWalGap| {
            target_ts > watermark_ts
                && gap.from_ts <= target_ts
                && gap.until_ts > watermark_ts
                && !self
                    .timeline_breaks
                    .iter()
                    .any(|b| gap.from_ts > b.after_ts && gap.until_ts <= b.until_ts)
        };
        self.gaps
            .iter()
            .find(|gap| blocks(gap))
            .cloned()
            .or_else(|| self.unarchived_range().filter(blocks))
    }

    /// Whether the CID timestamp `ts` belongs to history a restore or recovery abandoned.
    pub fn is_abandoned(&self, ts: Duration) -> bool {
        self.timeline_breaks.iter().any(|b| b.contains(ts))
    }

    /// Drop the base backups whose key is not in `existing` any more, for example because
    /// backup retention deleted them.
    pub fn retain_base_backups(&mut self, existing: &[String]) {
        self.base_backups
            .retain(|base| existing.iter().any(|key| key == &base.key));
    }

    /// The segment `segment_id`, when the manifest records it.
    pub fn segment(&self, segment_id: &str) -> Option<&WalSegment> {
        self.segments.iter().find(|s| s.segment_id == segment_id)
    }

    /// Whether the manifest records the segment `segment_id`.
    pub fn has_segment(&self, segment_id: &str) -> bool {
        self.segment(segment_id).is_some()
    }

    pub fn remove_segment(&mut self, segment_id: &str) {
        self.segments.retain(|s| s.segment_id != segment_id);
    }

    /// Add the abandoned history and the gaps `other` records and this manifest does not.
    /// Both only ever exclude history from a recovery, so their union is always safe.
    /// Returns whether anything was added.
    pub fn merge_markers(&mut self, other: &PitrManifest) -> bool {
        let mut changed = false;
        for timeline_break in &other.timeline_breaks {
            if !self.timeline_breaks.contains(timeline_break) {
                self.add_timeline_break(timeline_break.clone());
                changed = true;
            }
        }
        for gap in &other.gaps {
            let before = self.gaps.len();
            self.add_gap(gap.clone());
            changed |= self.gaps.len() != before;
        }
        for change in &other.server_uuid_changes {
            if self.server_uuid_changes.contains(change) {
                continue;
            }
            // A change the other side recorded from this identity is taken over; any other
            // is kept as a boundary only, which can only refuse more recoveries.
            if self.apply_server_uuid_change(change).is_err() {
                self.server_uuid_changes.push(change.clone());
                self.server_uuid_changes.sort_by_key(|change| change.at_ts);
            }
            changed = true;
        }
        changed
    }

    /// Add everything `other` records that this manifest does not: abandoned history and
    /// gaps (see [`Self::merge_markers`]), segments, and base backups that do not lie in
    /// abandoned history. What this manifest already records is kept as it is. A
    /// replication region keeps its copy of the archive this way, so that it still holds
    /// what the primary lost.
    pub fn merge_from(&mut self, other: &PitrManifest) -> bool {
        let mut changed = self.merge_markers(other);
        for segment in &other.segments {
            if !self.has_segment(&segment.segment_id) {
                self.add_segment(segment.clone());
                changed = true;
            }
        }
        for base in &other.base_backups {
            let known = self.base_backups.iter().any(|known| known.key == base.key);
            let abandoned = self
                .timeline_breaks
                .iter()
                .any(|timeline_break| timeline_break.contains(base.watermark_ts));
            if !known && !abandoned {
                self.add_base_backup(base.clone());
                changed = true;
            }
        }
        changed
    }

    /// Drop the timeline breaks that no retained base backup or segment precedes: once all
    /// archived history is newer than a break, it can not affect any recovery.
    pub fn prune_timeline_breaks(&mut self) {
        let oldest_base = self.base_backups.iter().map(|b| b.watermark_ts).min();
        let oldest_segment = self.segments.iter().map(|s| s.start_ts).min();
        let oldest = match (oldest_base, oldest_segment) {
            (Some(b), Some(s)) => Some(b.min(s)),
            (b, s) => b.or(s),
        };
        match oldest {
            Some(oldest) => self.timeline_breaks.retain(|b| oldest <= b.until_ts),
            None => self.timeline_breaks.clear(),
        }
    }

    /// Drop the gaps no retained base backup or segment precedes: a recovery can only start
    /// from a base taken after them, and replays nothing from before that base.
    pub fn prune_gaps(&mut self) {
        let oldest_base = self.base_backups.iter().map(|b| b.watermark_ts).min();
        let oldest_segment = self.segments.iter().map(|s| s.start_ts).min();
        let oldest = match (oldest_base, oldest_segment) {
            (Some(b), Some(s)) => Some(b.min(s)),
            (b, s) => b.or(s),
        };
        match oldest {
            Some(oldest) => self.gaps.retain(|gap| oldest < gap.until_ts),
            None => self.gaps.clear(),
        }
    }

    pub fn oldest_base_backup(&self) -> Option<&PitrBaseBackup> {
        self.base_backups.first()
    }

    /// The newest base backup whose watermark is at or before `target_ts` and does not
    /// belong to abandoned history.
    pub fn base_backup_for(&self, target_ts: Duration) -> Option<&PitrBaseBackup> {
        self.base_backups
            .iter()
            .rfind(|base| base.watermark_ts <= target_ts && !self.is_abandoned(base.watermark_ts))
    }

    /// [`Self::base_backup_for`] among the base backups written by `server_version`: a
    /// server only restores a base backup of its own version series, so after an upgrade
    /// the bases taken before it can not start a recovery.
    pub fn base_backup_for_version(
        &self,
        target_ts: Duration,
        server_version: &str,
    ) -> Option<&PitrBaseBackup> {
        self.base_backups.iter().rfind(|base| {
            base.watermark_ts <= target_ts
                && base.server_version == server_version
                && !self.is_abandoned(base.watermark_ts)
        })
    }

    /// The segments that hold records after `watermark_ts` and up to `target_ts`, in CID
    /// order. A segment that straddles either bound is included; the records themselves
    /// are filtered at replay time.
    pub fn segments_between(
        &self,
        watermark_ts: Duration,
        target_ts: Duration,
    ) -> Vec<&WalSegment> {
        self.segments
            .iter()
            .filter(|segment| segment.end_ts > watermark_ts && segment.start_ts <= target_ts)
            .collect()
    }

    /// The latest CID timestamp recovery can reach: the end of the last segment, the
    /// watermark of the newest base backup, or the point an earlier recovery restored to,
    /// whichever is newest and does not belong to abandoned history, moved back to just
    /// before any gap the replay from the base backup in use would cross.
    pub fn latest_recoverable_ts(&self) -> Option<Duration> {
        let mut latest = self
            .segments
            .iter()
            .map(|s| s.end_ts)
            .chain(self.base_backups.iter().map(|b| b.watermark_ts))
            .chain(self.timeline_breaks.iter().map(|b| b.after_ts))
            .filter(|ts| !self.is_abandoned(*ts))
            .max()?;
        // Each step moves `latest` strictly back past one gap or change of identity, so
        // this ends.
        while let Some(base) = self.base_backup_for(latest) {
            let barrier = match (
                self.gap_blocking(base.watermark_ts, latest),
                self.identity_change_blocking(base, latest),
            ) {
                (Some(gap), Some(change)) => gap.from_ts.min(change.at_ts),
                (Some(gap), None) => gap.from_ts,
                (None, Some(change)) => change.at_ts,
                (None, None) => break,
            };
            latest = barrier
                .checked_sub(Duration::from_nanos(1))
                .map_or(base.watermark_ts, |before| before.max(base.watermark_ts));
        }
        Some(latest)
    }

    /// The recoverable window `(earliest, latest)` in CID timestamps: from the watermark of
    /// the oldest usable base backup to [`Self::latest_recoverable_ts`]. None without a
    /// base backup, since segments alone can not be recovered.
    pub fn recoverable_window(&self) -> Option<(Duration, Duration)> {
        let earliest = self
            .base_backups
            .iter()
            .map(|b| b.watermark_ts)
            .find(|ts| !self.is_abandoned(*ts))?;
        let latest = self.latest_recoverable_ts()?;
        Some((earliest, latest.max(earliest)))
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct RecoveryTarget {
    pub target_type: RecoveryTargetType,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub enum RecoveryTargetType {
    Time { timestamp: String },
    Transaction { cid: String },
    Latest,
}

impl RecoveryTarget {
    pub fn to_time(target_time: &str) -> Result<Self, String> {
        let _ = chrono::DateTime::parse_from_rfc3339(target_time)
            .map_err(|e| format!("Invalid timestamp format: {}", e))?;
        Ok(Self {
            target_type: RecoveryTargetType::Time {
                timestamp: target_time.to_string(),
            },
        })
    }

    pub fn to_transaction(cid: &str) -> Result<Self, String> {
        if cid.is_empty() {
            return Err("Transaction CID cannot be empty".to_string());
        }
        Ok(Self {
            target_type: RecoveryTargetType::Transaction {
                cid: cid.to_string(),
            },
        })
    }

    pub fn latest() -> Self {
        Self {
            target_type: RecoveryTargetType::Latest,
        }
    }
}

impl Display for RecoveryTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.target_type {
            RecoveryTargetType::Time { timestamp } => write!(f, "time:{}", timestamp),
            RecoveryTargetType::Transaction { cid } => write!(f, "transaction:{}", cid),
            RecoveryTargetType::Latest => write!(f, "latest"),
        }
    }
}

#[cfg(test)]
mod wal_tests {
    use super::*;

    fn segment(id: &str, start: u64, end: u64) -> WalSegment {
        WalSegment {
            segment_id: id.to_string(),
            server_uuid: Uuid::nil(),
            start_ts: Duration::from_secs(start),
            end_ts: Duration::from_secs(end),
            first_cid: String::new(),
            last_cid: String::new(),
            entry_count: 1,
            checksum_sha256: String::new(),
            size_bytes: 1,
            compression: BackupCompression::Gzip,
            server_version: "test".to_string(),
            created_at: String::new(),
            encryption_key: None,
        }
    }

    fn base(key: &str, watermark: u64) -> PitrBaseBackup {
        PitrBaseBackup {
            key: key.to_string(),
            timestamp: String::new(),
            watermark_ts: Duration::from_secs(watermark),
            server_version: "test".to_string(),
            server_uuid: None,
            checksum_sha256: None,
        }
    }

    fn base_of(key: &str, watermark: u64, server: Uuid) -> PitrBaseBackup {
        PitrBaseBackup {
            server_uuid: Some(server),
            ..base(key, watermark)
        }
    }

    fn uuid_change(from: Uuid, to: Uuid, at: u64, reason: &str) -> PitrServerUuidChange {
        PitrServerUuidChange {
            from_server_uuid: from,
            to_server_uuid: to,
            at_ts: Duration::from_secs(at),
            reason: reason.to_string(),
        }
    }

    #[test]
    fn test_pitr_manifest_server_uuid_changes() {
        let u1 = Uuid::new_v4();
        let u2 = Uuid::new_v4();
        let mut m = PitrManifest::new(u1);
        m.add_base_backup(base_of("b1", 100, u1));
        m.add_segment(segment("s1", 110, 300));
        m.add_segment(segment("s2", 310, 500));

        // A replication refresh at 200 gives the server a new identity. Recording it twice
        // changes nothing; a change from an identity the archive does not have is refused.
        let refresh = uuid_change(u1, u2, 200, "replication refresh");
        assert_eq!(m.apply_server_uuid_change(&refresh), Ok(true));
        assert_eq!(m.apply_server_uuid_change(&refresh), Ok(false));
        assert_eq!(m.server_uuid, u2);
        assert!(m.knows_server(u1) && m.knows_server(u2));
        assert!(!m.knows_server(Uuid::new_v4()));
        assert!(m
            .apply_server_uuid_change(&uuid_change(Uuid::new_v4(), u1, 250, "restore"))
            .is_err());

        // A base of the old identity reaches up to just before the refresh, never past it.
        let b1 = m.base_backups[0].clone();
        assert!(m
            .identity_change_blocking(&b1, Duration::from_secs(199))
            .is_none());
        assert_eq!(
            m.identity_change_blocking(&b1, Duration::from_secs(200)),
            Some(&refresh)
        );
        assert_eq!(
            m.latest_recoverable_ts(),
            Some(Duration::from_secs(200) - Duration::from_nanos(1))
        );

        // A base taken under the new identity after the refresh recovers past it.
        m.add_base_backup(base_of("b2", 200, u2));
        assert_eq!(m.latest_recoverable_ts(), Some(Duration::from_secs(500)));
        let b2 = m.base_backups[1].clone();
        assert!(m
            .identity_change_blocking(&b2, Duration::from_secs(500))
            .is_none());

        // A recovery to 150 abandons the refresh and goes back to the old identity: the
        // refresh no longer blocks, and the old identity's base replays past the switch.
        m.add_timeline_break(PitrTimelineBreak {
            after_ts: Duration::from_secs(150),
            until_ts: Duration::from_secs(600),
            at: String::new(),
            reason: "recover".to_string(),
        });
        let back = uuid_change(u2, u1, 601, "recover");
        assert_eq!(m.apply_server_uuid_change(&back), Ok(true));
        m.add_segment(segment("s3", 700, 800));
        assert!(m
            .identity_change_blocking(&b1, Duration::from_secs(800))
            .is_none());
        assert_eq!(m.latest_recoverable_ts(), Some(Duration::from_secs(800)));

        // A base of a foreign identity never replays into it.
        let foreign = base_of("b9", 50, Uuid::new_v4());
        assert_eq!(
            m.identity_change_blocking(&foreign, Duration::from_secs(800)),
            Some(&back)
        );

        // Old manifests without the field still parse; the changes merge into a region.
        let json = serde_json::to_string(&PitrManifest::new(u1)).unwrap();
        let legacy = json.replace(",\"server_uuid_changes\":[]", "");
        assert!(!legacy.contains("server_uuid_changes"));
        let parsed: PitrManifest = serde_json::from_str(&legacy).unwrap();
        assert!(parsed.server_uuid_changes.is_empty());
        let mut region = PitrManifest::new(u1);
        assert!(region.merge_markers(&m));
        assert_eq!(region.server_uuid_changes, m.server_uuid_changes);
    }

    #[test]
    fn test_wal_archive_config_default() {
        let config = WalArchiveConfig::default();
        assert!(!config.enabled);
        assert_eq!(config.retention_days, 7);
        assert_eq!(config.segment_size_bytes, 16 * 1024 * 1024);
        assert_eq!(config.segment_interval_seconds, 300);
        assert!(config.s3.is_none());
        assert!(config.local_path.is_none());
        assert!(config.validate().is_ok());
        assert_eq!(config.retention(), Duration::from_secs(7 * 86400));
        assert_eq!(config.segment_interval(), Duration::from_secs(300));
    }

    #[test]
    fn test_wal_archive_config_validate() {
        let zero_size = WalArchiveConfig {
            segment_size_bytes: 0,
            ..WalArchiveConfig::default()
        };
        assert!(zero_size
            .validate()
            .unwrap_err()
            .contains("segment_size_bytes"));

        let zero_retention = WalArchiveConfig {
            retention_days: 0,
            ..WalArchiveConfig::default()
        };
        assert!(zero_retention
            .validate()
            .unwrap_err()
            .contains("retention_days"));

        let zero_interval = WalArchiveConfig {
            segment_interval_seconds: 0,
            ..WalArchiveConfig::default()
        };
        assert!(zero_interval
            .validate()
            .unwrap_err()
            .contains("segment_interval_seconds"));

        let zero_journal_interval = WalArchiveConfig {
            journal_sync_interval_ms: 0,
            ..WalArchiveConfig::default()
        };
        assert!(zero_journal_interval
            .validate()
            .unwrap_err()
            .contains("journal_sync_interval_ms"));

        let largest = WalArchiveConfig {
            segment_size_bytes: MAX_WAL_SEGMENT_SIZE_BYTES,
            ..WalArchiveConfig::default()
        };
        assert!(largest.validate().is_ok());
        let too_large = WalArchiveConfig {
            segment_size_bytes: MAX_WAL_SEGMENT_SIZE_BYTES + 1,
            ..WalArchiveConfig::default()
        };
        assert!(too_large
            .validate()
            .unwrap_err()
            .contains("segment_size_bytes must be at most"));
    }

    /// Releases up to 1.13.0-rc.7 wrote no checksum of a base, and have to read one.
    #[test]
    fn test_pitr_base_backup_checksum_is_optional() {
        let older = base("backup-1", 10);
        let text = serde_json::to_string(&older).unwrap();
        assert!(!text.contains("checksum"), "{text}");
        assert_eq!(
            serde_json::from_str::<PitrBaseBackup>(&text).unwrap(),
            older
        );

        let newer = PitrBaseBackup {
            checksum_sha256: Some("abc".to_string()),
            ..older
        };
        let text = serde_json::to_string(&newer).unwrap();
        assert_eq!(
            serde_json::from_str::<PitrBaseBackup>(&text).unwrap(),
            newer
        );

        // The fields of the older releases.
        #[derive(Deserialize)]
        struct OlderBase {
            key: String,
            #[serde(default)]
            server_uuid: Option<Uuid>,
        }
        let read: OlderBase = serde_json::from_str(&text).unwrap();
        assert_eq!((read.key.as_str(), read.server_uuid), ("backup-1", None));
    }

    #[test]
    fn test_pitr_manifest_base_selection_by_version() {
        let mut manifest = PitrManifest::new(Uuid::nil());
        manifest.add_base_backup(base("backup-1", 10));
        manifest.add_base_backup(PitrBaseBackup {
            server_version: "newer".to_string(),
            ..base("backup-2", 40)
        });
        let at = Duration::from_secs(50);
        assert_eq!(manifest.base_backup_for(at).unwrap().key, "backup-2");
        assert_eq!(
            manifest.base_backup_for_version(at, "test").unwrap().key,
            "backup-1"
        );
        assert_eq!(
            manifest.base_backup_for_version(at, "newer").unwrap().key,
            "backup-2"
        );
        assert!(manifest
            .base_backup_for_version(Duration::from_secs(39), "newer")
            .is_none());
        assert!(manifest.base_backup_for_version(at, "other").is_none());
    }

    /// A base registered at 700 while the segments only reach 600: the history between is
    /// not in the archive, and a recovery from the older base across it is refused.
    #[test]
    fn test_pitr_manifest_unarchived_range_blocks_replay() {
        let mut manifest = PitrManifest::new(Uuid::nil());
        manifest.add_base_backup(base("backup-1", 100));
        manifest.add_segment(segment("s1", 110, 600));
        assert_eq!(manifest.unarchived_range(), None);
        manifest.add_base_backup(base("backup-2", 700));
        let range = manifest.unarchived_range().unwrap();
        assert_eq!(
            range.from_ts,
            Duration::from_secs(600) + Duration::from_nanos(1)
        );
        assert_eq!(range.until_ts, Duration::from_secs(700));

        let base_1 = Duration::from_secs(100);
        assert!(manifest
            .gap_blocking(base_1, Duration::from_secs(600))
            .is_none());
        assert_eq!(
            manifest.gap_blocking(base_1, Duration::from_secs(650)),
            Some(range.clone())
        );
        // From the base at 700 nothing is replayed across it.
        let base_2 = Duration::from_secs(700);
        assert!(manifest
            .gap_blocking(base_2, Duration::from_secs(800))
            .is_none());
        // The latest point is the newest base itself; between 600 and 700 nothing is
        // recoverable.
        assert_eq!(
            manifest.latest_recoverable_ts(),
            Some(Duration::from_secs(700))
        );

        // Once archived (or recorded as archived), the range is gone.
        manifest.covered_until_ts = Some(Duration::from_secs(700));
        assert_eq!(manifest.unarchived_range(), None);
        assert!(manifest
            .gap_blocking(base_1, Duration::from_secs(650))
            .is_none());
    }

    #[test]
    fn test_pitr_manifest_covered_until() {
        let mut manifest = PitrManifest::new(Uuid::nil());
        assert_eq!(manifest.covered_until(), None);
        // Only base backups: the history starts at the oldest of them.
        manifest.add_base_backup(base("backup-0", 5));
        manifest.add_base_backup(base("backup-1", 25));
        assert_eq!(manifest.covered_until(), Some(Duration::from_secs(5)));
        // A base backup is indexed before the segments up to its watermark are archived:
        // only the segments count.
        manifest.add_segment(segment("s1", 11, 20));
        assert_eq!(manifest.covered_until(), Some(Duration::from_secs(20)));
        manifest.add_gap(PitrWalGap {
            from_ts: Duration::from_secs(26),
            until_ts: Duration::from_secs(30),
            reason: "test".to_string(),
        });
        assert_eq!(manifest.covered_until(), Some(Duration::from_secs(30)));
        manifest.covered_until_ts = Some(Duration::from_secs(35));
        assert_eq!(manifest.covered_until(), Some(Duration::from_secs(35)));

        // Written only when known, and read back from manifests without it.
        let json = serde_json::to_value(&manifest).unwrap();
        assert!(json.get("covered_until_ts").is_some());
        manifest.covered_until_ts = None;
        let json = serde_json::to_string(&manifest).unwrap();
        assert!(!json.contains("covered_until_ts"));
        let read: PitrManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(read, manifest);
    }

    #[test]
    fn test_wal_archive_config_deserialize_defaults() {
        let config: WalArchiveConfig = serde_json::from_str(r#"{"enabled": true}"#).unwrap();
        assert!(config.enabled);
        assert_eq!(config.segment_interval_seconds, 300);
        assert_eq!(config.retention_days, 7);

        let config: WalArchiveConfig = serde_json::from_str(
            r#"{"enabled": true, "segment_interval_seconds": 5, "local_path": "/tmp/wal"}"#,
        )
        .unwrap();
        assert_eq!(config.segment_interval_seconds, 5);
        assert_eq!(config.local_path, Some(PathBuf::from("/tmp/wal")));
        assert!(config.to_string().contains("segment_interval_seconds: 5"));
    }

    #[test]
    fn test_wal_segment_object_key_and_display() {
        let s = segment("wal-x.json.gz", 1, 2);
        assert_eq!(s.object_key(), "wal/wal-x.json.gz");
        assert!(s.to_string().contains("wal-x.json.gz"));
        let json = serde_json::to_string(&s).unwrap();
        let back: WalSegment = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
    }

    #[test]
    fn test_pitr_manifest_add_sorts_and_dedups() {
        let mut manifest = PitrManifest::new(Uuid::nil());
        manifest.add_segment(segment("b", 20, 30));
        manifest.add_segment(segment("a", 10, 20));
        manifest.add_segment(segment("a", 10, 25));
        assert_eq!(manifest.segments.len(), 2);
        assert_eq!(manifest.segments[0].segment_id, "a");
        assert_eq!(manifest.segments[0].end_ts, Duration::from_secs(25));

        manifest.add_base_backup(base("backup-2", 50));
        manifest.add_base_backup(base("backup-1", 5));
        manifest.add_base_backup(base("backup-2", 40));
        assert_eq!(manifest.base_backups.len(), 2);
        assert_eq!(manifest.oldest_base_backup().unwrap().key, "backup-1");
        assert_eq!(
            manifest.base_backups[1].watermark_ts,
            Duration::from_secs(40)
        );

        manifest.retain_base_backups(&["backup-2".to_string()]);
        assert_eq!(manifest.base_backups.len(), 1);
        manifest.remove_segment("a");
        assert_eq!(manifest.segments.len(), 1);
    }

    #[test]
    fn test_pitr_manifest_base_selection_and_window() {
        let mut manifest = PitrManifest::new(Uuid::nil());
        assert!(manifest.recoverable_window().is_none());
        assert!(manifest.latest_recoverable_ts().is_none());

        manifest.add_base_backup(base("backup-1", 10));
        manifest.add_base_backup(base("backup-2", 40));
        manifest.add_segment(segment("s1", 11, 20));
        manifest.add_segment(segment("s2", 21, 45));
        manifest.add_segment(segment("s3", 46, 60));

        assert!(manifest.base_backup_for(Duration::from_secs(9)).is_none());
        assert_eq!(
            manifest
                .base_backup_for(Duration::from_secs(10))
                .unwrap()
                .key,
            "backup-1"
        );
        assert_eq!(
            manifest
                .base_backup_for(Duration::from_secs(39))
                .unwrap()
                .key,
            "backup-1"
        );
        assert_eq!(
            manifest
                .base_backup_for(Duration::from_secs(40))
                .unwrap()
                .key,
            "backup-2"
        );
        assert_eq!(
            manifest
                .base_backup_for(Duration::from_secs(1000))
                .unwrap()
                .key,
            "backup-2"
        );

        // From backup-2 (watermark 40) to 50: s2 straddles the watermark, s3 the target.
        let ids: Vec<&str> = manifest
            .segments_between(Duration::from_secs(40), Duration::from_secs(50))
            .iter()
            .map(|s| s.segment_id.as_str())
            .collect();
        assert_eq!(ids, vec!["s2", "s3"]);

        // A segment ending exactly on the watermark holds nothing new.
        let ids: Vec<&str> = manifest
            .segments_between(Duration::from_secs(20), Duration::from_secs(20))
            .iter()
            .map(|s| s.segment_id.as_str())
            .collect();
        assert!(ids.is_empty());

        assert_eq!(
            manifest.recoverable_window(),
            Some((Duration::from_secs(10), Duration::from_secs(60)))
        );

        // A base newer than every segment extends the window.
        manifest.add_base_backup(base("backup-3", 70));
        assert_eq!(
            manifest.latest_recoverable_ts(),
            Some(Duration::from_secs(70))
        );
    }

    #[test]
    fn test_pitr_manifest_timeline_breaks() {
        let mut manifest = PitrManifest::new(Uuid::nil());
        manifest.add_base_backup(base("backup-1", 10));
        manifest.add_base_backup(base("backup-2", 40));
        manifest.add_segment(segment("s1", 11, 50));
        manifest.add_segment(segment("s2", 51, 60));

        // Recovered to 30 at 70: everything in (30, 70] is abandoned, including the base
        // backup taken at 40.
        manifest.add_timeline_break(PitrTimelineBreak {
            after_ts: Duration::from_secs(30),
            until_ts: Duration::from_secs(70),
            at: String::new(),
            reason: "recover".to_string(),
        });
        assert_eq!(manifest.base_backups.len(), 1);
        assert!(!manifest.is_abandoned(Duration::from_secs(30)));
        assert!(manifest.is_abandoned(Duration::from_secs(31)));
        assert!(manifest.is_abandoned(Duration::from_secs(70)));
        assert!(!manifest.is_abandoned(Duration::from_secs(71)));
        assert_eq!(
            manifest
                .base_backup_for(Duration::from_secs(1000))
                .unwrap()
                .key,
            "backup-1"
        );
        // The segments end in abandoned history; the latest point is the recovered one.
        assert_eq!(
            manifest.latest_recoverable_ts(),
            Some(Duration::from_secs(30))
        );
        assert_eq!(
            manifest.recoverable_window(),
            Some((Duration::from_secs(10), Duration::from_secs(30)))
        );

        // The new history after the recovery extends the window again.
        manifest.add_segment(segment("s3", 80, 90));
        assert_eq!(
            manifest.latest_recoverable_ts(),
            Some(Duration::from_secs(90))
        );

        // A second recovery to an earlier point abandons the first recovered point too.
        manifest.add_timeline_break(PitrTimelineBreak {
            after_ts: Duration::from_secs(20),
            until_ts: Duration::from_secs(100),
            at: String::new(),
            reason: "recover".to_string(),
        });
        assert_eq!(
            manifest.latest_recoverable_ts(),
            Some(Duration::from_secs(20))
        );

        // Breaks stay while archived history precedes them, and go once it does not.
        manifest.prune_timeline_breaks();
        assert_eq!(manifest.timeline_breaks.len(), 2);
        manifest.retain_base_backups(&[]);
        manifest.remove_segment("s1");
        manifest.remove_segment("s2");
        manifest.remove_segment("s3");
        manifest.add_segment(segment("s4", 85, 95));
        manifest.prune_timeline_breaks();
        assert_eq!(manifest.timeline_breaks.len(), 1);
        assert_eq!(
            manifest.timeline_breaks[0].until_ts,
            Duration::from_secs(100)
        );
        manifest.remove_segment("s4");
        manifest.prune_timeline_breaks();
        assert!(manifest.timeline_breaks.is_empty());

        // Manifests written before timeline breaks existed still load.
        let mut json: serde_json::Value = serde_json::to_value(&manifest).unwrap();
        json.as_object_mut().unwrap().remove("timeline_breaks");
        let back: PitrManifest = serde_json::from_value(json).unwrap();
        assert!(back.timeline_breaks.is_empty());
    }

    #[test]
    fn test_pitr_manifest_gaps() {
        let gap = |from: u64, until: u64| PitrWalGap {
            from_ts: Duration::from_secs(from),
            until_ts: Duration::from_secs(until),
            reason: "test".to_string(),
        };
        let mut manifest = PitrManifest::new(Uuid::nil());
        manifest.add_base_backup(base("backup-1", 10));
        manifest.add_segment(segment("s1", 11, 100));

        // Records from 40 to 50 are missing.
        manifest.add_gap(gap(40, 50));
        manifest.add_gap(gap(40, 50));
        assert_eq!(manifest.gaps.len(), 1);

        let w = Duration::from_secs(10);
        assert!(manifest.gap_blocking(w, Duration::from_secs(39)).is_none());
        assert!(manifest.gap_blocking(w, Duration::from_secs(40)).is_some());
        assert!(manifest.gap_blocking(w, Duration::from_secs(90)).is_some());
        // A base that already holds the gap's history is not blocked; nor is a replay of
        // nothing.
        assert!(manifest
            .gap_blocking(Duration::from_secs(50), Duration::from_secs(90))
            .is_none());
        assert!(manifest
            .gap_blocking(Duration::from_secs(45), Duration::from_secs(45))
            .is_none());

        // The latest point stops just before the gap.
        assert_eq!(
            manifest.latest_recoverable_ts(),
            Some(Duration::from_secs(40) - Duration::from_nanos(1))
        );

        // A base taken after the gap closes it.
        manifest.add_base_backup(base("backup-2", 60));
        assert_eq!(
            manifest.latest_recoverable_ts(),
            Some(Duration::from_secs(100))
        );
        // A gap starting before the base it follows limits the latest point to that base.
        manifest.add_gap(gap(55, 70));
        assert_eq!(
            manifest.latest_recoverable_ts(),
            Some(Duration::from_secs(60))
        );

        // A gap inside abandoned history does not matter.
        manifest.add_timeline_break(PitrTimelineBreak {
            after_ts: Duration::from_secs(62),
            until_ts: Duration::from_secs(80),
            at: String::new(),
            reason: "recover".to_string(),
        });
        manifest.add_segment(segment("s2", 81, 120));
        assert!(manifest
            .gap_blocking(Duration::from_secs(60), Duration::from_secs(120))
            .is_some());
        manifest
            .gaps
            .retain(|g| g.from_ts != Duration::from_secs(55));
        manifest.add_gap(gap(65, 70));
        assert!(manifest
            .gap_blocking(Duration::from_secs(60), Duration::from_secs(120))
            .is_none());

        // Gaps go once no retained history precedes them.
        manifest.prune_gaps();
        assert_eq!(manifest.gaps.len(), 2);
        manifest.retain_base_backups(&["backup-2".to_string()]);
        manifest.remove_segment("s1");
        manifest.prune_gaps();
        assert_eq!(manifest.gaps.len(), 1);
        assert_eq!(manifest.gaps[0].from_ts, Duration::from_secs(65));
    }

    #[test]
    fn test_pitr_manifest_serialization() {
        let mut manifest = PitrManifest::new(Uuid::nil());
        manifest.add_base_backup(base("backup-1", 10));
        manifest.add_segment(segment("s1", 11, 20));
        let json = serde_json::to_string(&manifest).unwrap();
        let back: PitrManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(manifest, back);
        assert_eq!(back.version, PITR_MANIFEST_VERSION);
    }

    #[test]
    fn test_segment_stored_name_and_encryption_field() {
        let mut plain = segment("wal-a.json.gz", 1, 2);
        assert_eq!(plain.stored_name(), "wal-a.json.gz");
        assert_eq!(plain.object_key(), "wal/wal-a.json.gz");
        // A plain segment serialises without the field, and a manifest written before the
        // field existed still parses.
        let json = serde_json::to_string(&plain).unwrap();
        assert!(!json.contains("encryption_key"));
        let back: WalSegment = serde_json::from_str(&json).unwrap();
        assert_eq!(back, plain);

        plain.encryption_key = Some("prod-2026".to_string());
        assert_eq!(plain.stored_name(), "wal-a.json.gz.enc");
        assert_eq!(plain.object_key(), "wal/wal-a.json.gz.enc");
        let back: WalSegment =
            serde_json::from_str(&serde_json::to_string(&plain).unwrap()).unwrap();
        assert_eq!(back.encryption_key.as_deref(), Some("prod-2026"));
    }

    #[test]
    fn test_manifest_merge_markers() {
        let server = Uuid::new_v4();
        let mut primary = PitrManifest::new(server);
        primary.add_base_backup(base("b1", 100));
        primary.add_base_backup(base("b2", 300));

        let mut region = primary.clone();
        let timeline_break = PitrTimelineBreak {
            after_ts: Duration::from_secs(200),
            until_ts: Duration::from_secs(400),
            at: "t".to_string(),
            reason: "recover".to_string(),
        };
        region.add_timeline_break(timeline_break.clone());
        region.add_gap(PitrWalGap {
            from_ts: Duration::from_secs(500),
            until_ts: Duration::from_secs(600),
            reason: "unclean shutdown".to_string(),
        });

        assert!(primary.merge_markers(&region));
        assert_eq!(primary.timeline_breaks, vec![timeline_break]);
        assert_eq!(primary.gaps.len(), 1);
        // The base backup inside the abandoned history drops out, as on the region.
        assert_eq!(primary.base_backups.len(), 1);
        // Merging again adds nothing.
        assert!(!primary.merge_markers(&region));
        assert!(!region.merge_markers(&primary));
    }

    #[test]
    fn test_manifest_merge_from_keeps_what_only_the_other_holds() {
        let server = Uuid::new_v4();
        let mut region = PitrManifest::new(server);
        region.add_base_backup(base("b1", 100));
        region.add_segment(segment("s1", 110, 200));
        region.add_segment(segment("s2", 210, 300));

        // The primary lost its archive and started over, after a recovery to 150 recorded
        // in the region only.
        let mut primary = PitrManifest::new(server);
        let mut s3 = segment("s3", 400, 500);
        s3.encryption_key = Some("k".to_string());
        primary.add_segment(s3.clone());
        primary.add_base_backup(base("b3", 390));
        region.add_timeline_break(PitrTimelineBreak {
            after_ts: Duration::from_secs(150),
            until_ts: Duration::from_secs(380),
            at: "t".to_string(),
            reason: "recover".to_string(),
        });
        // A base the region indexed inside that history.
        region.add_base_backup(base("b2", 250));

        let mut mirrored = primary.clone();
        assert!(mirrored.merge_from(&region));
        let ids: Vec<&str> = mirrored
            .segments
            .iter()
            .map(|s| s.segment_id.as_str())
            .collect();
        assert_eq!(ids, vec!["s1", "s2", "s3"]);
        // The base inside the abandoned history is not brought back.
        let keys: Vec<&str> = mirrored
            .base_backups
            .iter()
            .map(|b| b.key.as_str())
            .collect();
        assert_eq!(keys, vec!["b1", "b3"]);
        assert_eq!(mirrored.timeline_breaks.len(), 1);
        // The primary's record of a segment wins.
        assert_eq!(mirrored.segments[2], s3);
        assert!(!mirrored.merge_from(&region));
    }

    #[test]
    fn test_recovery_target() {
        assert!(RecoveryTarget::to_time("2024-01-15T10:30:00Z").is_ok());
        assert!(RecoveryTarget::to_time("2024-01-15T10:30:00+05:00").is_ok());
        assert!(RecoveryTarget::to_time("2024-01-15T10:30:00.123456Z").is_ok());
        assert!(RecoveryTarget::to_time("invalid-timestamp").is_err());
        assert!(RecoveryTarget::to_transaction("").is_err());

        let time = RecoveryTarget::to_time("2024-01-15T10:30:00Z").unwrap();
        assert!(matches!(time.target_type, RecoveryTargetType::Time { .. }));
        assert_eq!(time.to_string(), "time:2024-01-15T10:30:00Z");

        let txn = RecoveryTarget::to_transaction("123-uuid").unwrap();
        assert!(matches!(
            txn.target_type,
            RecoveryTargetType::Transaction { .. }
        ));
        assert_eq!(txn.to_string(), "transaction:123-uuid");

        let latest = RecoveryTarget::latest();
        assert!(matches!(latest.target_type, RecoveryTargetType::Latest));
        assert_eq!(latest.to_string(), "latest");

        let json = serde_json::to_string(&time).unwrap();
        let back: RecoveryTarget = serde_json::from_str(&json).unwrap();
        assert_eq!(time, back);
    }
}
