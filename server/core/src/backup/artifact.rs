//! Opening and sealing backup artifacts independently of where they are stored.
//!
//! Every reader of a backup (restore, verification, the post-write check) goes through
//! [`open_backup_bytes`] or [`open_backup_file`]: the encrypted container is recognised by
//! its magic first, decrypted with a key the configuration names, and only the plaintext
//! is handed to the compression detection and the parser. Every writer goes through
//! [`seal_backup_async`], which leaves a plain backup untouched and encrypts it otherwise.
//!
//! An encrypted backup records the timestamp of the name it is written under (see
//! [`backup_identity`]), and is only opened under a timestamped name when that name carries
//! the same timestamp: an older backup copied over a newer name is refused.

use std::fmt;
use std::fs::File;
use std::io::{Cursor, Read, Seek};
use std::path::Path;

use bytes::Bytes;
use kubidm_proto::backup::{
    is_encrypted_backup_name, BackupArtifactIdentity, BackupCompression, BackupEncryptionConfig,
    BackupEncryptionHeader, PitrBaseBackup, BACKUP_ENCRYPTED_SUFFIX, BACKUP_ENCRYPTION_MAGIC,
};
use sha2::{Digest, Sha256};

use super::encryption::{
    is_encrypted_artifact, read_encryption_header, BackupDecryptor, BackupEncryptionError,
    BackupEncryptor, Decrypted, MAX_HEADER_LEN,
};
use super::retention::backup_name_timestamp;
use super::run_blocking;

/// A backup artifact resolved to the plaintext a restore can parse.
pub struct OpenedBackup {
    /// The serialised backup, still compressed when `compression` says so.
    pub reader: Box<dyn Read + Send>,
    /// Compression of `reader`: from the encryption header for an encrypted artifact,
    /// from the file name otherwise.
    pub compression: BackupCompression,
    /// The encryption header when the artifact was encrypted.
    pub encryption: Option<BackupEncryptionHeader>,
    /// Whether the key that opened it is one of the `previous_keys`.
    pub previous_key: bool,
}

impl fmt::Debug for OpenedBackup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedBackup")
            .field("compression", &self.compression)
            .field("encryption", &self.encryption)
            .field("previous_key", &self.previous_key)
            .finish_non_exhaustive()
    }
}

impl OpenedBackup {
    /// The key identifier recorded in the artifact, when it is encrypted.
    pub fn key_identifier(&self) -> Option<&str> {
        self.encryption
            .as_ref()
            .map(|header| header.key_identifier.as_str())
    }
}

/// Why a backup artifact could not be opened.
#[derive(Debug)]
pub enum BackupOpenError {
    /// The artifact could not be read from storage.
    Io {
        path: String,
        source: std::io::Error,
    },
    /// The artifact is encrypted but backup encryption is not enabled, so there is no key
    /// to open it with.
    EncryptedWithoutKey { key_identifier: String },
    /// The artifact is encrypted and the current key, or a previous one that may be the key
    /// of the artifact, could not be obtained.
    KeyUnavailable {
        key_identifier: String,
        source: BackupEncryptionError,
    },
    /// The artifact is not encrypted although the configuration encrypts backups. The
    /// post-write verification treats this as an error, and so do restore and recovery
    /// unless the operator allows unencrypted artifacts.
    NotEncrypted,
    /// The artifact is named as an encrypted backup (`.enc`) but is not an encrypted
    /// container. Whoever can write to the backup store could otherwise swap an encrypted
    /// backup for an unauthenticated plain one.
    PlainUnderEncryptedName { name: String },
    /// The base backup is not the one the PITR manifest lists: it was damaged or replaced.
    ChecksumMismatch {
        name: String,
        expected: String,
        actual: String,
    },
    /// Only a previous key opens the base backup, and the PITR manifest has no checksum of
    /// it. Whoever has that key could have replaced it, and nothing would show it.
    PreviousKeyWithoutChecksum { key_identifier: String },
    /// The container is malformed or the key does not open it.
    Decrypt(BackupEncryptionError),
}

impl fmt::Display for BackupOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BackupOpenError::Io { path, source } => write!(f, "unable to read {path}: {source}"),
            BackupOpenError::EncryptedWithoutKey { key_identifier } => write!(
                f,
                "the backup is encrypted with key '{key_identifier}' but backup encryption is \
                 not enabled in the configuration; enable [online_backup.encryption] with the \
                 key that wrote it"
            ),
            BackupOpenError::KeyUnavailable {
                key_identifier,
                source,
            } => write!(
                f,
                "the backup is encrypted with key '{key_identifier}' and a configured key could \
                 not be obtained: {source}"
            ),
            BackupOpenError::NotEncrypted => write!(
                f,
                "the backup is not encrypted although backup encryption is enabled"
            ),
            BackupOpenError::PlainUnderEncryptedName { name } => write!(
                f,
                "{name} is named as an encrypted backup ({BACKUP_ENCRYPTED_SUFFIX}) but is not \
                 an encrypted container; it may have been replaced, so it is refused"
            ),
            BackupOpenError::ChecksumMismatch {
                name,
                expected,
                actual,
            } => write!(
                f,
                "{name} is not the backup that the PITR manifest lists (expected sha256 \
                 {expected}, got {actual}); it was damaged or replaced, so it is refused"
            ),
            BackupOpenError::PreviousKeyWithoutChecksum { key_identifier } => write!(
                f,
                "the backup is encrypted with the previous key '{key_identifier}' and the PITR \
                 manifest has no checksum of it, as releases up to 1.13.0-rc.6 recorded none; \
                 whoever has that key could have replaced the backup"
            ),
            BackupOpenError::Decrypt(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for BackupOpenError {}

/// The SHA-256 (hex) of a stored artifact, computed on the blocking thread pool.
pub(crate) async fn artifact_checksum(artifact: Bytes) -> std::io::Result<String> {
    run_blocking(move || Ok(hex::encode(Sha256::digest(&artifact)))).await
}

/// What a backup stored under `name` (a path, file name or object key) is sealed and
/// opened as: the backup taken at the timestamp of an automatically generated name, or any
/// backup for another name, which does not claim when it was taken. Only the last path
/// component counts, so the copies of a backup in other directories, buckets or prefixes
/// under the same name are the same artifact.
pub fn backup_identity(name: &Path) -> BackupArtifactIdentity {
    let taken_at = name
        .file_name()
        .and_then(|file_name| file_name.to_str())
        .and_then(backup_name_timestamp)
        .map(str::to_string);
    BackupArtifactIdentity::Backup { taken_at }
}

/// Turn a serialised, compressed backup or WAL segment into the bytes that are stored:
/// unchanged without an encryptor, the encrypted container recording `artifact` with one.
fn seal_backup(
    plaintext: Vec<u8>,
    compression: BackupCompression,
    encryptor: Option<&BackupEncryptor>,
    artifact: &BackupArtifactIdentity,
) -> Result<Vec<u8>, BackupEncryptionError> {
    match encryptor {
        Some(encryptor) => encryptor.encrypt(&plaintext, compression, artifact),
        None => Ok(plaintext),
    }
}

/// Seal a backup (see [`backup_identity`]) or WAL segment
/// ([`BackupArtifactIdentity::wal_segment`]) for storage: unchanged without an encryptor,
/// encrypted with one. The Argon2id key derivation and the encryption of the whole
/// artifact run on the blocking thread pool so that they never stall the async runtime.
pub async fn seal_backup_async(
    plaintext: Vec<u8>,
    compression: BackupCompression,
    encryptor: Option<&BackupEncryptor>,
    artifact: BackupArtifactIdentity,
) -> Result<Vec<u8>, BackupEncryptionError> {
    let Some(encryptor) = encryptor.cloned() else {
        return Ok(plaintext);
    };
    tokio::task::spawn_blocking(move || {
        seal_backup(plaintext, compression, Some(&encryptor), &artifact)
    })
    .await
    .map_err(|err| {
        BackupEncryptionError::EncryptionFailed(format!("the encryption task failed: {err}"))
    })?
}

/// Open an artifact held in memory. `name` is the file name or object key the artifact
/// is stored under: it gives the compression of a plain artifact, and an encrypted one
/// must have been sealed as [`backup_identity`] of it. An empty name claims no timestamp.
///
/// With `strict` set, the artifact must match the configuration: an encrypted artifact
/// needs an encryptor and a plain artifact must not come with one. This is what the
/// post-write verification wants. Without it, a plain artifact always opens, so that a
/// deployment that has turned encryption on can still restore its older plain backups.
pub fn open_backup_bytes(
    data: Vec<u8>,
    name: &Path,
    encryptor: Option<&BackupEncryptor>,
    strict: bool,
) -> Result<OpenedBackup, BackupOpenError> {
    if !is_encrypted_artifact(&data) {
        if strict && encryptor.is_some() {
            return Err(BackupOpenError::NotEncrypted);
        }
        check_plain_name(name)?;
        return Ok(OpenedBackup {
            reader: Box::new(Cursor::new(data)),
            compression: BackupCompression::identify_file(name),
            encryption: None,
            previous_key: false,
        });
    }

    let Some(encryptor) = encryptor else {
        let (header, _) = read_encryption_header(&data).map_err(BackupOpenError::Decrypt)?;
        return Err(BackupOpenError::EncryptedWithoutKey {
            key_identifier: header.key_identifier,
        });
    };

    let (plaintext, header) = encryptor
        .decrypt(&data, &backup_identity(name))
        .map_err(BackupOpenError::Decrypt)?;
    Ok(opened_encrypted(plaintext, header, false))
}

/// The decrypted content of an encrypted artifact with `header`, which a previous key opened
/// if `previous_key` is set.
fn opened_encrypted(
    plaintext: Vec<u8>,
    header: BackupEncryptionHeader,
    previous_key: bool,
) -> OpenedBackup {
    OpenedBackup {
        reader: Box::new(Cursor::new(plaintext)),
        compression: if header.compressed {
            BackupCompression::Gzip
        } else {
            BackupCompression::NoCompression
        },
        encryption: Some(header),
        previous_key,
    }
}

/// A plain artifact must not carry the encrypted suffix, see
/// [`BackupOpenError::PlainUnderEncryptedName`].
fn check_plain_name(name: &Path) -> Result<(), BackupOpenError> {
    match name.file_name().and_then(|name| name.to_str()) {
        Some(file_name) if is_encrypted_backup_name(file_name) => {
            Err(BackupOpenError::PlainUnderEncryptedName {
                name: name.display().to_string(),
            })
        }
        _ => Ok(()),
    }
}

/// The start of a stored artifact, read with the file opened once.
enum ArtifactHead {
    /// A plain artifact, ready to be streamed from the file.
    Plain(OpenedBackup),
    /// An encrypted artifact: its parsed header, the bytes read so far (magic, length and
    /// header) and the file positioned right behind them, at the ciphertext.
    Encrypted {
        file: File,
        head: Vec<u8>,
        header: BackupEncryptionHeader,
    },
}

fn io_error(path: &Path) -> impl Fn(std::io::Error) -> BackupOpenError + '_ {
    move |source| BackupOpenError::Io {
        path: path.display().to_string(),
        source,
    }
}

/// Open the artifact at `path` and read as little of it as tells what it is: the magic,
/// and for an encrypted container its header, so that the key it needs is known without
/// reading the whole artifact.
fn read_artifact_head(path: &Path) -> Result<ArtifactHead, BackupOpenError> {
    let io_err = io_error(path);
    let mut file = File::open(path).map_err(&io_err)?;

    // Peek at the magic so that a plain artifact is streamed rather than loaded.
    let mut head = Vec::with_capacity(BACKUP_ENCRYPTION_MAGIC.len());
    (&mut file)
        .take(BACKUP_ENCRYPTION_MAGIC.len() as u64)
        .read_to_end(&mut head)
        .map_err(&io_err)?;

    if !is_encrypted_artifact(&head) {
        check_plain_name(path)?;
        return Ok(ArtifactHead::Plain(OpenedBackup {
            reader: Box::new(Cursor::new(head).chain(file)),
            compression: BackupCompression::identify_file(path),
            encryption: None,
            previous_key: false,
        }));
    }

    // The header length, then the header itself unless the length is out of bounds, in
    // which case the parser refuses it without the bytes.
    (&mut file)
        .take(4)
        .read_to_end(&mut head)
        .map_err(&io_err)?;
    let header_len = head
        .get(BACKUP_ENCRYPTION_MAGIC.len()..)
        .and_then(|len| <[u8; 4]>::try_from(len).ok())
        .map(u32::from_le_bytes)
        .filter(|len| *len as usize <= MAX_HEADER_LEN)
        .unwrap_or(0);
    (&mut file)
        .take(u64::from(header_len))
        .read_to_end(&mut head)
        .map_err(&io_err)?;
    let (header, _) = read_encryption_header(&head).map_err(BackupOpenError::Decrypt)?;
    Ok(ArtifactHead::Encrypted { file, head, header })
}

/// The key identifier in the header of the artifact at `path`, None when it is not
/// encrypted. Only the header is read, and no key is needed.
pub(crate) fn backup_file_key_identifier(path: &Path) -> Result<Option<String>, BackupOpenError> {
    match read_artifact_head(path)? {
        ArtifactHead::Plain(_) => Ok(None),
        ArtifactHead::Encrypted { header, .. } => Ok(Some(header.key_identifier)),
    }
}

/// Refuse the artifact at `path` when its SHA-256 is not the one the PITR manifest lists.
fn check_listed_checksum(
    path: &Path,
    expected: &str,
    actual: String,
) -> Result<(), BackupOpenError> {
    if actual == expected {
        return Ok(());
    }
    Err(BackupOpenError::ChecksumMismatch {
        name: path.display().to_string(),
        expected: expected.to_string(),
        actual,
    })
}

/// Read the whole file at `path`, check it against the SHA-256 `expected` and return it
/// positioned at its start. It never has to fit in memory.
fn open_listed_file(path: &Path, expected: &str) -> Result<File, BackupOpenError> {
    let io_err = io_error(path);
    let mut file = File::open(path).map_err(&io_err)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(len) => hasher.update(buffer.get(..len).unwrap_or_default()),
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(io_err(err)),
        }
    }
    check_listed_checksum(path, expected, hex::encode(hasher.finalize()))?;
    file.rewind().map_err(&io_err)?;
    Ok(file)
}

/// Check the stored base backup at `path` against the checksum the PITR manifest lists for
/// it, if any.
pub(crate) fn check_listed_base(path: &Path, base: &PitrBaseBackup) -> Result<(), BackupOpenError> {
    match &base.checksum_sha256 {
        Some(expected) => open_listed_file(path, expected).map(|_| ()),
        None => Ok(()),
    }
}

/// The whole encrypted artifact: its `head` and the rest of `file` behind it.
fn read_encrypted_rest(
    path: &Path,
    mut file: File,
    mut head: Vec<u8>,
) -> Result<Vec<u8>, BackupOpenError> {
    file.read_to_end(&mut head).map_err(io_error(path))?;
    Ok(head)
}

/// Open the artifact stored at `path`. A plain artifact is streamed from the file, an
/// encrypted one is read whole and decrypted. Never strict, see [`open_backup_bytes`].
pub fn open_backup_file(
    path: &Path,
    encryptor: Option<&BackupEncryptor>,
) -> Result<OpenedBackup, BackupOpenError> {
    match read_artifact_head(path)? {
        ArtifactHead::Plain(opened) => Ok(opened),
        ArtifactHead::Encrypted { file, head, header } => match encryptor {
            Some(encryptor) => {
                let data = read_encrypted_rest(path, file, head)?;
                open_backup_bytes(data, path, Some(encryptor), false)
            }
            None => Err(BackupOpenError::EncryptedWithoutKey {
                key_identifier: header.key_identifier,
            }),
        },
    }
}

/// Like [`open_backup_file`], with the key an encrypted artifact at `path` needs: the current
/// key of `encryption` or one of its previous keys, see [`BackupDecryptor`]. This is the entry
/// point of the restore and verification commands, which hold a configuration rather than a
/// key. No key is read for a plain artifact.
///
/// The file is opened once. Only its header is read before the current key is resolved, so
/// that one that can not be obtained is reported without reading the artifact. The file is
/// read, and an encrypted artifact decrypted, on the blocking thread pool so that neither the
/// I/O nor the Argon2id key derivation and decryption stall the async runtime.
///
/// A plain artifact opens even when encryption is enabled, with a warning: this is what
/// backup verification wants. A restore uses [`open_backup_file_for_restore`].
pub async fn open_backup_file_with_config(
    path: &Path,
    encryption: Option<&BackupEncryptionConfig>,
) -> Result<OpenedBackup, BackupOpenError> {
    open_backup_file_checked(path, encryption, true, None).await
}

/// [`open_backup_file_with_config`] for a restore: when `encryption` is enabled, a plain
/// artifact is refused with [`BackupOpenError::NotEncrypted`] unless `allow_unencrypted`
/// is set. A plain artifact is not authenticated, so whoever can write to the backup
/// store could otherwise have a restore load content of their choosing. The operator
/// sets `allow_unencrypted` to restore a backup taken before encryption was enabled.
pub async fn open_backup_file_for_restore(
    path: &Path,
    encryption: Option<&BackupEncryptionConfig>,
    allow_unencrypted: bool,
) -> Result<OpenedBackup, BackupOpenError> {
    open_backup_file_checked(path, encryption, allow_unencrypted, None).await
}

/// The base backup of a point-in-time recovery, as the PITR manifest lists it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ListedBase<'a> {
    pub base: &'a PitrBaseBackup,
    /// Whether the operator allows a base without a checksum that only a previous key opens.
    pub allow_previous_key: bool,
}

/// [`open_backup_file_for_restore`] for the base backup `listed` of a point-in-time recovery.
/// The PITR manifest chose it, not the operator, so it must be the backup that the manifest
/// lists: a content with another checksum is always refused.
///
/// A base without a checksum is opened with the current key as before. One that only a
/// previous key opens is refused unless `allow_previous_key` is set: the previous key may have
/// been replaced because it leaked, and the seal of the manifest says nothing about the content
/// of such a base. `allow_unencrypted` is not enough, and not needed: it is about artifacts that
/// no key authenticates, the manifest included.
pub(crate) async fn open_base_backup_for_recovery(
    path: &Path,
    listed: ListedBase<'_>,
    encryption: Option<&BackupEncryptionConfig>,
    allow_unencrypted: bool,
) -> Result<OpenedBackup, BackupOpenError> {
    open_backup_file_checked(path, encryption, allow_unencrypted, Some(listed)).await
}

async fn open_backup_file_checked(
    path: &Path,
    encryption: Option<&BackupEncryptionConfig>,
    allow_unencrypted: bool,
    listed: Option<ListedBase<'_>>,
) -> Result<OpenedBackup, BackupOpenError> {
    let listed_checksum = listed.and_then(|listed| listed.base.checksum_sha256.clone());
    let owned_path = path.to_path_buf();
    let head = off_runtime(path, move || read_artifact_head(&owned_path)).await?;

    let (file, head, header) = match head {
        ArtifactHead::Plain(mut opened) => {
            if encryption.is_some_and(|config| config.enabled) {
                if !allow_unencrypted {
                    return Err(BackupOpenError::NotEncrypted);
                }
                // A plain artifact is not authenticated: say so.
                warn!(
                    "{} is not encrypted although backup encryption is enabled; its integrity \
                     is not protected by the encryption key. Only restore it if you know where \
                     it comes from",
                    path.display()
                );
            }
            if let Some(expected) = listed_checksum {
                // Read from the same open file that was checked.
                let owned_path = path.to_path_buf();
                let file =
                    off_runtime(path, move || open_listed_file(&owned_path, &expected)).await?;
                opened.reader = Box::new(file);
            }
            return Ok(opened);
        }
        ArtifactHead::Encrypted { file, head, header } => (file, head, header),
    };

    let decryptor = match encryption {
        Some(config) if config.enabled => {
            BackupDecryptor::from_config(config)
                .await
                .map_err(|source| BackupOpenError::KeyUnavailable {
                    key_identifier: header.key_identifier.clone(),
                    source,
                })?
        }
        _ => None,
    };
    let Some(decryptor) = decryptor else {
        return Err(BackupOpenError::EncryptedWithoutKey {
            key_identifier: header.key_identifier,
        });
    };

    let owned_path = path.to_path_buf();
    // None for a base with a checksum, and for a backup that the operator named.
    let without_checksum = listed.filter(|_| listed_checksum.is_none());
    let data = off_runtime(path, move || {
        let data = read_encrypted_rest(&owned_path, file, head)?;
        if let Some(expected) = listed_checksum {
            check_listed_checksum(&owned_path, &expected, hex::encode(Sha256::digest(&data)))?;
        }
        Ok(data)
    })
    .await?;
    let Decrypted {
        plaintext,
        header,
        previous_key,
    } = decryptor
        .open(data, backup_identity(path))
        .await
        .map_err(|err| match err {
            // The missing key may be the right one, so this says nothing about the artifact.
            BackupEncryptionError::NoConfiguredKey {
                unavailable: true, ..
            } => BackupOpenError::KeyUnavailable {
                key_identifier: header.key_identifier,
                source: err,
            },
            err => BackupOpenError::Decrypt(err),
        })?;
    if let Some(listed) = without_checksum.filter(|_| previous_key) {
        let err = BackupOpenError::PreviousKeyWithoutChecksum {
            key_identifier: header.key_identifier.clone(),
        };
        if !listed.allow_previous_key {
            return Err(err);
        }
        warn!(
            "{}: {err}. It is used because of --allow-previous-key-base",
            path.display()
        );
    }
    Ok(opened_encrypted(plaintext, header, previous_key))
}

/// Run blocking work on an artifact at `path` on the blocking thread pool.
async fn off_runtime<T, F>(path: &Path, work: F) -> Result<T, BackupOpenError>
where
    F: FnOnce() -> Result<T, BackupOpenError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| BackupOpenError::Io {
            path: path.display().to_string(),
            source: std::io::Error::other(err),
        })?
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use flate2::write::GzEncoder;
    use flate2::Compression;
    use kubidm_proto::backup::{EncryptionKeySource, PreviousBackupKey};

    use super::*;
    use crate::backup::encryption::{test_encryptor, test_kdf};

    fn config(passphrase_file: Option<&Path>) -> BackupEncryptionConfig {
        BackupEncryptionConfig {
            enabled: true,
            key_source: EncryptionKeySource::Passphrase,
            key_derivation: test_kdf(),
            key_identifier: None,
            passphrase_file: passphrase_file.map(Path::to_path_buf),
            previous_keys: Vec::new(),
        }
    }

    fn encryptor(passphrase: &[u8]) -> BackupEncryptor {
        test_encryptor(passphrase)
    }

    /// The identity of a backup whose name claims no timestamp.
    fn unnamed() -> BackupArtifactIdentity {
        BackupArtifactIdentity::Backup { taken_at: None }
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn read_all(mut reader: Box<dyn Read + Send>) -> Vec<u8> {
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        out
    }

    #[test]
    fn test_seal_backup_passes_plain_through_and_encrypts_otherwise() {
        let plain = b"{\"entries\": []}".to_vec();
        assert_eq!(
            seal_backup(
                plain.clone(),
                BackupCompression::NoCompression,
                None,
                &unnamed()
            )
            .unwrap(),
            plain
        );

        let enc = encryptor(b"pw");
        let sealed = seal_backup(
            plain.clone(),
            BackupCompression::NoCompression,
            Some(&enc),
            &unnamed(),
        )
        .unwrap();
        assert!(is_encrypted_artifact(&sealed));
        assert_eq!(enc.decrypt(&sealed, &unnamed()).unwrap().0, plain);
    }

    #[test]
    fn test_open_backup_bytes_plain_uses_name_for_compression() {
        let opened = open_backup_bytes(
            b"{}".to_vec(),
            Path::new("backup-2024-01-01T22:00:00Z.json"),
            None,
            false,
        )
        .unwrap();
        assert_eq!(opened.compression, BackupCompression::NoCompression);
        assert!(opened.encryption.is_none());
        assert_eq!(read_all(opened.reader), b"{}");

        let opened = open_backup_bytes(
            gzip(b"{}"),
            Path::new("backup-2024-01-01T22:00:00Z.json.gz"),
            Some(&encryptor(b"pw")),
            false,
        )
        .unwrap();
        assert_eq!(opened.compression, BackupCompression::Gzip);
        assert!(opened.key_identifier().is_none());

        // A plain artifact named as an encrypted one is refused, strict or not.
        for encryptor in [None, Some(encryptor(b"pw"))] {
            match open_backup_bytes(
                b"{}".to_vec(),
                Path::new("backup-2024-01-01T22:00:00Z.json.enc"),
                encryptor.as_ref(),
                false,
            ) {
                Err(BackupOpenError::PlainUnderEncryptedName { name }) => {
                    assert!(name.ends_with(".json.enc"), "{name}")
                }
                other => panic!("expected PlainUnderEncryptedName, got {other:?}"),
            }
        }

        // Strict mode refuses a plain artifact when encryption is configured.
        assert!(matches!(
            open_backup_bytes(
                b"{}".to_vec(),
                Path::new("backup.json"),
                Some(&encryptor(b"pw")),
                true,
            ),
            Err(BackupOpenError::NotEncrypted)
        ));
    }

    #[test]
    fn test_open_backup_bytes_encrypted_uses_header_for_compression() {
        let enc = encryptor(b"pw");
        for (compression, plaintext) in [
            (BackupCompression::NoCompression, b"{}".to_vec()),
            (BackupCompression::Gzip, gzip(b"{}")),
        ] {
            let sealed = enc.encrypt(&plaintext, compression, &unnamed()).unwrap();
            // The name deliberately lies about the compression: the header wins.
            let opened =
                open_backup_bytes(sealed, Path::new("renamed.bin"), Some(&enc), true).unwrap();
            assert_eq!(opened.compression, compression);
            assert_eq!(opened.key_identifier(), Some(enc.key_identifier()));
            assert_eq!(read_all(opened.reader), plaintext);
        }
    }

    #[test]
    fn test_open_backup_bytes_encrypted_without_key_names_the_key() {
        let enc = encryptor(b"pw");
        let sealed = enc
            .encrypt(b"{}", BackupCompression::NoCompression, &unnamed())
            .unwrap();
        match open_backup_bytes(sealed, Path::new("backup.json.enc"), None, false) {
            Err(BackupOpenError::EncryptedWithoutKey { key_identifier }) => {
                assert_eq!(key_identifier, enc.key_identifier());
            }
            other => panic!("expected EncryptedWithoutKey, got {other:?}"),
        }

        let wrong = encryptor(b"other");
        let sealed = enc
            .encrypt(b"{}", BackupCompression::NoCompression, &unnamed())
            .unwrap();
        match open_backup_bytes(sealed, Path::new("backup.json.enc"), Some(&wrong), false) {
            Err(BackupOpenError::Decrypt(BackupEncryptionError::DecryptionFailed {
                artifact_key,
                configured_key,
            })) => {
                assert_eq!(artifact_key, enc.key_identifier());
                assert_eq!(configured_key, wrong.key_identifier());
            }
            other => panic!("expected DecryptionFailed, got {other:?}"),
        }

        // A truncated container that is not even a full header.
        let mut garbage = BACKUP_ENCRYPTION_MAGIC.to_vec();
        garbage.extend_from_slice(&[0, 0]);
        assert!(matches!(
            open_backup_bytes(garbage, Path::new("x.enc"), None, false),
            Err(BackupOpenError::Decrypt(
                BackupEncryptionError::InvalidHeader
            ))
        ));
    }

    #[tokio::test]
    async fn test_open_backup_file_streams_plain_and_decrypts_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let enc = encryptor(b"pw");

        let plain = dir.path().join("backup-2024-01-01T22:00:00Z.json.gz");
        std::fs::write(&plain, gzip(b"{\"plain\": true}")).unwrap();
        let opened = open_backup_file(&plain, Some(&enc)).unwrap();
        assert_eq!(opened.compression, BackupCompression::Gzip);
        assert!(opened.encryption.is_none());
        assert_eq!(read_all(opened.reader), gzip(b"{\"plain\": true}"));

        // A plain artifact swapped in under an encrypted name is refused.
        let swapped = dir.path().join("backup-2024-01-01T22:00:00Z.json.gz.enc");
        std::fs::write(&swapped, gzip(b"{\"plain\": true}")).unwrap();
        assert!(matches!(
            open_backup_file(&swapped, Some(&enc)),
            Err(BackupOpenError::PlainUnderEncryptedName { .. })
        ));
        assert!(matches!(
            open_backup_file_with_config(&swapped, None).await,
            Err(BackupOpenError::PlainUnderEncryptedName { .. })
        ));
        std::fs::remove_file(&swapped).unwrap();

        // Files shorter than the magic are plain too.
        let tiny = dir.path().join("tiny.json");
        std::fs::write(&tiny, b"[]").unwrap();
        let opened = open_backup_file(&tiny, None).unwrap();
        assert_eq!(read_all(opened.reader), b"[]");

        let encrypted = dir.path().join("backup-2024-01-01T22:00:00Z.json.gz.enc");
        std::fs::write(
            &encrypted,
            enc.encrypt(
                &gzip(b"{\"enc\": true}"),
                BackupCompression::Gzip,
                &backup_identity(&encrypted),
            )
            .unwrap(),
        )
        .unwrap();
        let opened = open_backup_file(&encrypted, Some(&enc)).unwrap();
        assert_eq!(opened.compression, BackupCompression::Gzip);
        assert_eq!(opened.key_identifier(), Some(enc.key_identifier()));
        assert_eq!(read_all(opened.reader), gzip(b"{\"enc\": true}"));

        assert!(matches!(
            open_backup_file(&encrypted, None),
            Err(BackupOpenError::EncryptedWithoutKey { .. })
        ));
        match open_backup_file(&dir.path().join("missing.json"), None) {
            Err(BackupOpenError::Io { path, .. }) => assert!(path.ends_with("missing.json")),
            other => panic!("expected Io, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_open_backup_file_with_config_resolves_the_key_lazily() {
        let dir = tempfile::tempdir().unwrap();
        let passphrase_path = dir.path().join("passphrase");
        std::fs::write(&passphrase_path, "pw\n").unwrap();
        let enc = encryptor(b"pw");

        let plain = dir.path().join("backup-2024-01-01T22:00:00Z.json");
        std::fs::write(&plain, b"{}").unwrap();
        let encrypted = dir.path().join("backup-2024-01-01T22:00:00Z.json.enc");
        std::fs::write(
            &encrypted,
            enc.encrypt(
                b"{}",
                BackupCompression::NoCompression,
                &backup_identity(&encrypted),
            )
            .unwrap(),
        )
        .unwrap();

        // A plain artifact opens whatever the configuration says, even when the configured
        // key source does not exist: the key is only resolved for encrypted artifacts.
        let unresolvable = config(Some(&dir.path().join("missing")));
        let opened = open_backup_file_with_config(&plain, Some(&unresolvable))
            .await
            .unwrap();
        assert!(opened.encryption.is_none());
        let opened = open_backup_file_with_config(&plain, None).await.unwrap();
        assert_eq!(read_all(opened.reader), b"{}");

        // The encrypted artifact needs the configured key.
        let good = config(Some(&passphrase_path));
        let opened = open_backup_file_with_config(&encrypted, Some(&good))
            .await
            .unwrap();
        assert_eq!(opened.key_identifier(), Some(enc.key_identifier()));
        assert_eq!(read_all(opened.reader), b"{}");

        // No configuration, or a disabled one: the key identifier is named.
        for config in [None, Some(BackupEncryptionConfig::default())] {
            match open_backup_file_with_config(&encrypted, config.as_ref()).await {
                Err(BackupOpenError::EncryptedWithoutKey { key_identifier }) => {
                    assert_eq!(key_identifier, enc.key_identifier());
                }
                other => panic!("expected EncryptedWithoutKey, got {other:?}"),
            }
        }

        // Enabled but the key can not be obtained.
        match open_backup_file_with_config(&encrypted, Some(&unresolvable)).await {
            Err(BackupOpenError::KeyUnavailable {
                key_identifier,
                source,
            }) => {
                assert_eq!(key_identifier, enc.key_identifier());
                assert!(matches!(source, BackupEncryptionError::KeySourceError(_)));
            }
            other => panic!("expected KeyUnavailable, got {other:?}"),
        }

        // Wrong passphrase.
        std::fs::write(&passphrase_path, "wrong\n").unwrap();
        assert!(matches!(
            open_backup_file_with_config(&encrypted, Some(&good)).await,
            Err(BackupOpenError::Decrypt(
                BackupEncryptionError::DecryptionFailed { .. }
            ))
        ));
    }

    #[tokio::test]
    async fn test_restore_refuses_plain_artifact_when_encryption_is_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let passphrase_path = dir.path().join("passphrase");
        std::fs::write(&passphrase_path, "pw\n").unwrap();
        let plain = dir.path().join("backup-2024-01-01T22:00:00Z.json");
        std::fs::write(&plain, b"{}").unwrap();
        let enabled = config(Some(&passphrase_path));

        // A restore with encryption enabled refuses a plain artifact: it is not
        // authenticated by the key.
        assert!(matches!(
            open_backup_file_for_restore(&plain, Some(&enabled), false).await,
            Err(BackupOpenError::NotEncrypted)
        ));

        // The operator can allow it, for a backup taken before encryption was enabled.
        let opened = open_backup_file_for_restore(&plain, Some(&enabled), true)
            .await
            .unwrap();
        assert!(opened.encryption.is_none());
        assert_eq!(read_all(opened.reader), b"{}");

        // Without encryption, or with it disabled, a plain artifact is what is expected.
        for config in [None, Some(BackupEncryptionConfig::default())] {
            let opened = open_backup_file_for_restore(&plain, config.as_ref(), false)
                .await
                .unwrap();
            assert_eq!(read_all(opened.reader), b"{}");
        }

        // Verification still opens it, with a warning.
        assert!(open_backup_file_with_config(&plain, Some(&enabled))
            .await
            .is_ok());
    }

    /// A backup made before the key was changed opens with the previous key. Nothing else is
    /// accepted because of it.
    #[tokio::test]
    async fn test_restore_with_a_previous_key() {
        let dir = tempfile::tempdir().unwrap();
        let current_path = dir.path().join("current");
        std::fs::write(&current_path, "current\n").unwrap();
        let old_path = dir.path().join("old");
        std::fs::write(&old_path, "old\n").unwrap();
        let encryption = BackupEncryptionConfig {
            previous_keys: vec![PreviousBackupKey {
                passphrase_file: Some(old_path.clone()),
                ..PreviousBackupKey::default()
            }],
            ..config(Some(&current_path))
        };
        let open = |name: &'static str| {
            let path = dir.path().join(name);
            let encryption = encryption.clone();
            async move { open_backup_file_for_restore(&path, Some(&encryption), false).await }
        };

        let old = "backup-2026-01-01T00:00:00Z.json.gz.enc";
        let sealed = encryptor(b"old")
            .encrypt(
                &gzip(b"{\"old\": true}"),
                BackupCompression::Gzip,
                &backup_identity(Path::new(old)),
            )
            .unwrap();
        std::fs::write(dir.path().join(old), &sealed).unwrap();
        let opened = open(old).await.unwrap();
        assert_eq!(opened.compression, BackupCompression::Gzip);
        assert_eq!(read_all(opened.reader), gzip(b"{\"old\": true}"));

        // The old backup under the name of a newer one.
        let newer = "backup-2026-10-01T00:00:00Z.json.gz.enc";
        std::fs::write(dir.path().join(newer), &sealed).unwrap();
        assert!(matches!(
            open(newer).await,
            Err(BackupOpenError::Decrypt(
                BackupEncryptionError::ArtifactMismatch { .. }
            ))
        ));

        // A plain backup, also under the name of an encrypted one.
        let plain = "backup-2026-10-02T00:00:00Z.json";
        let named_encrypted = "backup-2026-10-02T00:00:00Z.json.enc";
        for name in [plain, named_encrypted] {
            std::fs::write(dir.path().join(name), b"{}").unwrap();
        }
        assert!(matches!(
            open(plain).await,
            Err(BackupOpenError::NotEncrypted)
        ));
        assert!(matches!(
            open(named_encrypted).await,
            Err(BackupOpenError::PlainUnderEncryptedName { .. })
        ));

        // A previous key that can not be read says nothing about the backup, unlike a key
        // that does not open it.
        std::fs::remove_file(&old_path).unwrap();
        match open(old).await {
            Err(err @ BackupOpenError::KeyUnavailable { .. }) => {
                let err = err.to_string();
                assert!(err.contains(&old_path.display().to_string()), "{err}");
            }
            other => panic!("expected KeyUnavailable, got {other:?}"),
        }
        std::fs::write(&old_path, "another\n").unwrap();
        assert!(matches!(
            open(old).await,
            Err(BackupOpenError::Decrypt(
                BackupEncryptionError::NoConfiguredKey { .. }
            ))
        ));
    }

    /// The base backup `name` in a manifest, with the SHA-256 of `content` if it has one.
    fn listed_base(name: &str, content: Option<&[u8]>) -> PitrBaseBackup {
        PitrBaseBackup {
            key: name.to_string(),
            timestamp: String::new(),
            watermark_ts: std::time::Duration::from_secs(1),
            server_version: String::new(),
            server_uuid: None,
            checksum_sha256: content.map(|content| hex::encode(Sha256::digest(content))),
        }
    }

    /// Somebody with an old key can make a backup that the configuration opens, under the
    /// name and the timestamp of a newer one. A recovery does not take it for the listed one.
    #[tokio::test]
    async fn test_recovery_only_opens_the_listed_base() {
        let dir = tempfile::tempdir().unwrap();
        let current_path = dir.path().join("current");
        std::fs::write(&current_path, "current\n").unwrap();
        let old_path = dir.path().join("old");
        std::fs::write(&old_path, "old\n").unwrap();
        let encryption = BackupEncryptionConfig {
            previous_keys: vec![PreviousBackupKey {
                passphrase_file: Some(old_path),
                ..PreviousBackupKey::default()
            }],
            ..config(Some(&current_path))
        };
        let name = "backup-2026-10-01T00:00:00Z.json.gz.enc";
        let path = dir.path().join(name);
        let seal = |key: &[u8], content: &[u8]| {
            encryptor(key)
                .encrypt(
                    &gzip(content),
                    BackupCompression::Gzip,
                    &backup_identity(Path::new(name)),
                )
                .unwrap()
        };
        let open = |listed: Option<&[u8]>, allow_unencrypted: bool, allow_previous_key: bool| {
            let base = listed_base(name, listed);
            let (path, encryption) = (path.clone(), encryption.clone());
            async move {
                let listed = ListedBase {
                    base: &base,
                    allow_previous_key,
                };
                open_base_backup_for_recovery(&path, listed, Some(&encryption), allow_unencrypted)
                    .await
            }
        };
        let current = seal(b"current", b"current");
        let old = seal(b"old", b"old");

        // The listed backup, whichever configured key it has.
        for (stored, content, previous_key) in [
            (&current, b"current".as_slice(), false),
            (&old, b"old".as_slice(), true),
        ] {
            std::fs::write(&path, stored).unwrap();
            let opened = open(Some(stored.as_slice()), false, false).await.unwrap();
            assert_eq!(opened.previous_key, previous_key);
            assert_eq!(read_all(opened.reader), gzip(content));
        }

        // The old backup in the place of the new one. The operator can't allow it by mistake.
        for allow in [false, true] {
            match open(Some(current.as_slice()), allow, allow).await {
                Err(err @ BackupOpenError::ChecksumMismatch { .. }) => {
                    assert!(err.to_string().contains("replaced"), "{err}")
                }
                other => panic!("expected ChecksumMismatch, got {other:?}"),
            }
        }

        // A manifest of an older release lists no checksum. The seal of the manifest then
        // says nothing about the content, so only the current key is enough. Allowing plain
        // artifacts does not allow this one.
        for allow_unencrypted in [false, true] {
            match open(None, allow_unencrypted, false).await {
                Err(err @ BackupOpenError::PreviousKeyWithoutChecksum { .. }) => {
                    assert!(err.to_string().contains("no checksum"), "{err}")
                }
                other => panic!("expected PreviousKeyWithoutChecksum, got {other:?}"),
            }
        }
        let opened = open(None, false, true).await.unwrap();
        assert_eq!(read_all(opened.reader), gzip(b"old"));
        std::fs::write(&path, &current).unwrap();
        let opened = open(None, false, false).await.unwrap();
        assert_eq!(read_all(opened.reader), gzip(b"current"));

        // Allowing the old key does not allow a plain backup.
        let plain = dir.path().join("backup-2026-10-01T00:00:00Z.json");
        std::fs::write(&plain, b"{}").unwrap();
        let base = listed_base("backup-2026-10-01T00:00:00Z.json", None);
        let listed = ListedBase {
            base: &base,
            allow_previous_key: true,
        };
        assert!(matches!(
            open_base_backup_for_recovery(&plain, listed, Some(&encryption), false).await,
            Err(BackupOpenError::NotEncrypted)
        ));
    }

    /// Without encryption the checksum is checked too, of the bytes that are then read.
    #[tokio::test]
    async fn test_recovery_checks_a_plain_base() {
        let dir = tempfile::tempdir().unwrap();
        let name = "backup-2026-10-01T00:00:00Z.json";
        let path = dir.path().join(name);
        // More than one read of the checksum.
        let content = vec![b' '; 200 * 1024];
        std::fs::write(&path, &content).unwrap();

        let listed = |base| ListedBase {
            base,
            allow_previous_key: true,
        };
        let base = listed_base(name, Some(&content));
        check_listed_base(&path, &base).unwrap();
        let opened = open_base_backup_for_recovery(&path, listed(&base), None, false)
            .await
            .unwrap();
        assert_eq!(read_all(opened.reader), content);
        let older = listed_base(name, None);
        check_listed_base(&path, &older).unwrap();
        let opened = open_base_backup_for_recovery(&path, listed(&older), None, false)
            .await
            .unwrap();
        assert_eq!(read_all(opened.reader), content);

        let other = listed_base(name, Some(b"{}"));
        assert!(matches!(
            check_listed_base(&path, &other),
            Err(BackupOpenError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            open_base_backup_for_recovery(&path, listed(&other), None, true).await,
            Err(BackupOpenError::ChecksumMismatch { .. })
        ));
        assert!(matches!(
            check_listed_base(&dir.path().join("gone"), &other),
            Err(BackupOpenError::Io { .. })
        ));
    }

    #[test]
    fn test_backup_identity_of_names() {
        for (name, taken_at) in [
            (
                "backup-2026-10-01T00:00:00Z.json.gz.enc",
                Some("2026-10-01T00:00:00Z"),
            ),
            (
                "/var/backups/backup-2026-10-01T00:00:00.123Z.json",
                Some("2026-10-01T00:00:00.123Z"),
            ),
            (
                "prefix/backup-2026-10-01T00:00:00Z.json.enc",
                Some("2026-10-01T00:00:00Z"),
            ),
            ("kubidm-before-upgrade.json.gz.enc", None),
            ("backup.json.gz.enc", None),
            ("backup-2026-10-01T00:00:00Z.json.gz.enc.invalid", None),
            ("", None),
        ] {
            assert_eq!(
                backup_identity(Path::new(name)),
                BackupArtifactIdentity::Backup {
                    taken_at: taken_at.map(str::to_string)
                },
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn test_older_backup_copied_under_a_newer_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let passphrase_path = dir.path().join("passphrase");
        std::fs::write(&passphrase_path, "pw\n").unwrap();
        let enc = encryptor(b"pw");

        let january = dir.path().join("backup-2026-01-01T00:00:00Z.json.gz.enc");
        let sealed = seal_backup_async(
            gzip(b"{\"january\": true}"),
            BackupCompression::Gzip,
            Some(&enc),
            backup_identity(&january),
        )
        .await
        .unwrap();
        std::fs::write(&january, &sealed).unwrap();
        assert!(open_backup_file(&january, Some(&enc)).is_ok());

        // The January backup copied over the October name decrypts fine, but is not the
        // backup the name claims: restoring it would silently roll the directory back.
        let october = dir.path().join("backup-2026-10-01T00:00:00Z.json.gz.enc");
        std::fs::write(&october, &sealed).unwrap();
        for result in [
            open_backup_file(&october, Some(&enc)),
            open_backup_file_with_config(&october, Some(&config(Some(&passphrase_path)))).await,
            open_backup_bytes(sealed.clone(), &october, Some(&enc), false),
        ] {
            match result {
                Err(BackupOpenError::Decrypt(BackupEncryptionError::ArtifactMismatch {
                    expected,
                    recorded,
                })) => {
                    assert_eq!(expected, backup_identity(&october));
                    assert_eq!(recorded, backup_identity(&january));
                }
                other => panic!("expected ArtifactMismatch, got {other:?}"),
            }
        }

        // A copy under a name that claims no time (a download, an operator's copy) opens
        // and still tells when the backup was taken.
        let copy = dir.path().join("kubidm-latest.json.gz.enc");
        std::fs::write(&copy, &sealed).unwrap();
        let opened = open_backup_file(&copy, Some(&enc)).unwrap();
        assert_eq!(
            opened.encryption.map(|header| header.artifact),
            Some(backup_identity(&january))
        );

        // A WAL segment is never a backup.
        let segment = seal_backup_async(
            gzip(b"{}"),
            BackupCompression::Gzip,
            Some(&enc),
            BackupArtifactIdentity::wal_segment("seg-1"),
        )
        .await
        .unwrap();
        assert!(matches!(
            open_backup_bytes(segment, &copy, Some(&enc), false),
            Err(BackupOpenError::Decrypt(
                BackupEncryptionError::ArtifactMismatch { .. }
            ))
        ));
    }

    #[tokio::test]
    async fn test_encrypted_artifact_needs_only_its_header_to_name_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let enc = encryptor(b"pw");
        let sealed = seal_backup_async(
            b"{}".to_vec(),
            BackupCompression::NoCompression,
            Some(&enc),
            unnamed(),
        )
        .await
        .unwrap();
        let (_, ciphertext_start) = read_encryption_header(&sealed).unwrap();

        // Only the header is stored: whatever follows it is never needed to tell which key
        // the artifact needs.
        let head_only = dir.path().join("head-only.json.enc");
        std::fs::write(&head_only, &sealed[..ciphertext_start]).unwrap();
        let unresolvable = config(Some(&dir.path().join("missing")));
        match open_backup_file_with_config(&head_only, Some(&unresolvable)).await {
            Err(BackupOpenError::KeyUnavailable { key_identifier, .. }) => {
                assert_eq!(key_identifier, enc.key_identifier())
            }
            other => panic!("expected KeyUnavailable, got {other:?}"),
        }
        for result in [
            open_backup_file_with_config(&head_only, None).await,
            open_backup_file(&head_only, None),
        ] {
            assert!(matches!(
                result,
                Err(BackupOpenError::EncryptedWithoutKey { .. })
            ));
        }
        // With the key, the missing ciphertext fails the authentication.
        assert!(matches!(
            open_backup_file(&head_only, Some(&enc)),
            Err(BackupOpenError::Decrypt(
                BackupEncryptionError::DecryptionFailed { .. }
            ))
        ));

        // A header cut short, or a length beyond the bound, is a malformed container.
        for bytes in [
            sealed[..ciphertext_start - 1].to_vec(),
            [BACKUP_ENCRYPTION_MAGIC, &u32::MAX.to_le_bytes()].concat(),
            BACKUP_ENCRYPTION_MAGIC[..].to_vec(),
        ] {
            let broken = dir.path().join("broken.json.enc");
            std::fs::write(&broken, &bytes).unwrap();
            assert!(matches!(
                open_backup_file(&broken, Some(&enc)),
                Err(BackupOpenError::Decrypt(
                    BackupEncryptionError::InvalidHeader
                ))
            ));
        }
    }

    #[test]
    fn test_open_error_display() {
        let err = BackupOpenError::EncryptedWithoutKey {
            key_identifier: "k1".to_string(),
        }
        .to_string();
        assert!(
            err.contains("'k1'") && err.contains("[online_backup.encryption]"),
            "{err}"
        );

        let err = BackupOpenError::KeyUnavailable {
            key_identifier: "k1".to_string(),
            source: BackupEncryptionError::KeySourceError("boom".to_string()),
        }
        .to_string();
        assert!(err.contains("'k1'") && err.contains("boom"), "{err}");
    }
}
