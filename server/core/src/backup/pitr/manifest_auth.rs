//! Authentication of the PITR manifest with the backup encryption key.
//!
//! The manifest is stored in clear, but it decides what a recovery replays: which base
//! backup and segments exist, and which history was abandoned. With
//! `[online_backup.encryption]` enabled the server seals it: the SHA-256 of the manifest,
//! encrypted like a WAL segment, is stored in its [`SEAL_FIELD`]. A server that does not
//! know the field ignores it.
//!
//! The server also keeps, in its WAL directory, the digest of the last manifest it wrote
//! to each location ([`MARKER_FILE`]). It recognises that manifest without the key, also
//! after the key was rotated, and it tells an archive that never had a seal, which it
//! seals, from one that lost it, which it refuses.
//!
//! An older manifest put back with its seal is not recognised as older: only the versions
//! or the object lock of a bucket protect from that.
//!
//! The `previous_keys` of the configuration never open a seal. They are there for the backups
//! and segments made with them, and the server seals the manifest again with the current key
//! each time it changes the archive. The manifest holds the SHA-256 of every segment and base
//! backup, and recovery refuses another content. So a key that was replaced because it leaked
//! does not decide what a recovery restores. Releases up to 1.13.0-rc.7 recorded no checksum
//! of a base backup: one that only a previous key opens is then refused, unless the operator
//! trusts it.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use kubidm_proto::backup::{
    BackupArtifactIdentity, BackupCompression, BackupEncryptionConfig, PitrManifest,
    PITR_MANIFEST_KEY,
};
use kubidmd_lib::repl::wal::{format_ts_rfc3339, write_file_durably};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::store::PitrStore;
use super::{blocking, PitrError, PitrSettings};
use crate::backup::BackupEncryptor;

const SEAL_FIELD: &str = "seal";
/// The digests of the manifests this host wrote last, by location.
const MARKER_FILE: &str = "pitr-manifest.sealed.json";

/// `value` with the keys of every object sorted, so that its text does not depend on who
/// wrote it.
fn sorted(value: Value) -> Value {
    match value {
        Value::Object(fields) => {
            let fields: BTreeMap<String, Value> = fields
                .into_iter()
                .map(|(key, value)| (key, sorted(value)))
                .collect();
            Value::Object(fields.into_iter().collect())
        }
        Value::Array(items) => Value::Array(items.into_iter().map(sorted).collect()),
        value => value,
    }
}

fn digest(value: &Value) -> String {
    hex::encode(Sha256::digest(value.to_string()))
}

/// A manifest as it was read, with what authenticates it.
pub(super) struct StoredManifest {
    pub manifest: PitrManifest,
    /// The SHA-256 of everything but the seal, fields this version does not know included.
    digest: String,
    seal: Option<String>,
}

impl StoredManifest {
    pub(super) fn parse(data: &[u8]) -> Result<Self, serde_json::Error> {
        let mut value: Value = serde_json::from_slice(data)?;
        let seal = value
            .as_object_mut()
            .and_then(|fields| fields.remove(SEAL_FIELD))
            // A seal that is not a string does not open.
            .map(|seal| seal.as_str().unwrap_or_default().to_string());
        let value = sorted(value);
        Ok(Self {
            digest: digest(&value),
            manifest: serde_json::from_value(value)?,
            seal,
        })
    }
}

/// What the seal of a manifest says.
#[derive(Debug)]
pub(super) enum ManifestState {
    /// It is as a server with the backup key wrote it, or encryption is not enabled.
    Authentic,
    /// It has no seal, and this host never sealed it: it was written before encryption
    /// was enabled, or by a version that did not seal it.
    NoSeal,
    /// It was changed, lost its seal, or was sealed with another key.
    Rejected(PitrError),
}

/// Seals and checks the manifests of an archive and of its region copies.
pub(super) struct ManifestAuth {
    encryption: BackupEncryptionConfig,
    /// The WAL directory of this host, which holds the [`MARKER_FILE`].
    local_dir: PathBuf,
    /// The encryptor last used. It is kept while the configured key stays the same, so
    /// that everything a server run seals shares one encryption session.
    encryptor: tokio::sync::Mutex<Option<BackupEncryptor>>,
}

impl ManifestAuth {
    pub(super) fn new(settings: &PitrSettings) -> Self {
        Self {
            encryption: settings.encryption.clone(),
            local_dir: settings.local_dir.clone(),
            encryptor: tokio::sync::Mutex::new(None),
        }
    }

    /// The encryptor of the configured key, None when encryption is not enabled. The key
    /// is read again each time, so that a rotated key is used from the next run on.
    pub(super) async fn encryptor(&self) -> Result<Option<BackupEncryptor>, PitrError> {
        let Some(configured) = BackupEncryptor::from_config(&self.encryption)
            .await
            .map_err(|err| PitrError::Encryption(err.to_string()))?
        else {
            return Ok(None);
        };
        let mut kept = self.encryptor.lock().await;
        match kept.as_ref() {
            Some(kept) if kept.same_key(&configured) => Ok(Some(kept.clone())),
            _ => {
                *kept = Some(configured.clone());
                Ok(Some(configured))
            }
        }
    }

    async fn markers(&self) -> Result<BTreeMap<String, String>, PitrError> {
        let path = self.local_dir.join(MARKER_FILE);
        let data = match blocking(move || Ok(fs::read(path)?)).await {
            Ok(data) => data,
            Err(PitrError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(BTreeMap::new())
            }
            Err(err) => return Err(err),
        };
        serde_json::from_slice(&data).map_err(|err| {
            PitrError::Manifest(format!(
                "{} is not readable: {err}",
                self.local_dir.join(MARKER_FILE).display()
            ))
        })
    }

    async fn set_marker(&self, store: &PitrStore, digest: Option<String>) -> Result<(), PitrError> {
        let mut markers = self.markers().await?;
        let known = match digest {
            Some(digest) => markers.insert(store.name(), digest.clone()) == Some(digest),
            None => markers.remove(&store.name()).is_none(),
        };
        if known {
            return Ok(());
        }
        let data = serde_json::to_vec_pretty(&markers)
            .map_err(|err| PitrError::Manifest(format!("unable to serialise: {err}")))?;
        let dir = self.local_dir.clone();
        blocking(move || {
            fs::create_dir_all(&dir)?;
            Ok(write_file_durably(&dir, MARKER_FILE, &data)?)
        })
        .await
    }

    /// Check the manifest `stored` read from `store`. Fails when that is not possible, such
    /// as without the key; the key is only needed for a manifest this host did not write.
    pub(super) async fn check(
        &self,
        store: &PitrStore,
        stored: &StoredManifest,
    ) -> Result<ManifestState, PitrError> {
        if !self.encryption.enabled {
            return Ok(ManifestState::Authentic);
        }
        let markers = self.markers().await?;
        let marker = markers.get(&store.name());
        if marker == Some(&stored.digest) {
            return Ok(ManifestState::Authentic);
        }
        let name = format!("{PITR_MANIFEST_KEY} in {}", store.name());
        let Some(seal) = stored.seal.clone() else {
            return Ok(match marker {
                None => ManifestState::NoSeal,
                Some(_) => ManifestState::Rejected(PitrError::Manifest(format!(
                    "{name} has no seal, but this host sealed it before"
                ))),
            });
        };
        let Some(encryptor) = self.encryptor().await? else {
            return Ok(ManifestState::Authentic);
        };
        let opened = blocking(move || Ok(open_seal(&encryptor, &seal))).await?;
        Ok(match opened {
            Ok(sealed) if sealed == stored.digest.as_bytes() => ManifestState::Authentic,
            Ok(_) => ManifestState::Rejected(PitrError::Manifest(format!(
                "{name} was changed after it was sealed"
            ))),
            Err(err) => ManifestState::Rejected(PitrError::Encryption(format!(
                "the seal of {name} does not open: {err}"
            ))),
        })
    }

    /// Load the manifest of `store` to update it. A manifest without a seal is accepted
    /// with a warning when this host never sealed it, and any manifest when `trusted`: the
    /// flag returned then says that it must be saved, which seals it.
    pub(super) async fn load(
        &self,
        store: &PitrStore,
        trusted: bool,
    ) -> Result<Option<(PitrManifest, bool)>, PitrError> {
        let Some(stored) = store.load().await? else {
            return Ok(None);
        };
        let location = store.name();
        let adopted = match self.check(store, &stored).await? {
            ManifestState::Authentic => false,
            ManifestState::NoSeal => {
                warn!(
                    %location,
                    "The PITR manifest has no seal and is sealed now with the backup key. This \
                     is expected once, after an upgrade or after encryption was enabled. At any \
                     other time, check who changed the archive"
                );
                true
            }
            ManifestState::Rejected(err) if trusted => {
                warn!(%err, %location, "The PITR manifest is sealed again, as the operator allowed");
                true
            }
            ManifestState::Rejected(err) => {
                error!(
                    %location,
                    "THE PITR MANIFEST IS NOT AUTHENTIC and is not used: check who changed the \
                     archive, then put back the last version this server wrote. If an older \
                     Kubidm version wrote it, delete {} to accept it",
                    self.local_dir.join(MARKER_FILE).display()
                );
                return Err(err);
            }
        };
        Ok(Some((stored.manifest, adopted)))
    }

    /// Save `manifest`, updated at `now`, to `store`, sealed when encryption is enabled.
    pub(super) async fn save(
        &self,
        store: &PitrStore,
        manifest: &mut PitrManifest,
        now: Duration,
    ) -> Result<(), PitrError> {
        let Some(encryptor) = self.encryptor().await? else {
            store.save_manifest(manifest, now).await?;
            return self.set_marker(store, None).await;
        };
        let unserialisable =
            |err: serde_json::Error| PitrError::Manifest(format!("unable to serialise: {err}"));
        let updated_at = format_ts_rfc3339(now);
        manifest.updated_at.clone_from(&updated_at);
        let mut value = sorted(serde_json::to_value(&*manifest).map_err(unserialisable)?);
        let digest = digest(&value);
        let sealed = digest.clone();
        let seal = blocking(move || {
            encryptor
                .encrypt_in_session(
                    sealed.as_bytes(),
                    BackupCompression::NoCompression,
                    &BackupArtifactIdentity::PitrManifest,
                )
                .map_err(|err| PitrError::Encryption(format!("unable to seal the manifest: {err}")))
        })
        .await?;
        if let Some(fields) = value.as_object_mut() {
            fields.insert(SEAL_FIELD.to_string(), Value::String(hex::encode(seal)));
        }
        let data = serde_json::to_vec_pretty(&value).map_err(unserialisable)?;
        store.write_manifest(data, &updated_at).await?;
        self.set_marker(store, Some(digest)).await
    }
}

/// The digest in `seal`, or why it does not open.
fn open_seal(encryptor: &BackupEncryptor, seal: &str) -> Result<Vec<u8>, String> {
    let sealed = hex::decode(seal).map_err(|err| err.to_string())?;
    encryptor
        .decrypt(&sealed, &BackupArtifactIdentity::PitrManifest)
        .map(|(digest, _)| digest)
        .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::super::test_util::{base, fast_encryption, segment};
    use super::super::{BaseLocation, PitrLocation};
    use super::*;
    use kubidm_proto::backup::{PreviousBackupKey, WalArchiveConfig};
    use kubidmd_lib::repl::wal::segment_file_name;
    use std::path::Path;
    use uuid::Uuid;

    const NOW: Duration = Duration::from_secs(1000);

    /// A manifest with the names a server gives, since a store refuses to load any other.
    fn manifest() -> PitrManifest {
        let mut manifest = PitrManifest::new(Uuid::nil());
        manifest.add_base_backup(base("backup-2024-01-01T00:00:00Z.json.gz", 100));
        for (start, end) in [(110, 200), (210, 450)] {
            let id = segment_file_name(Uuid::nil(), Duration::from_secs(start));
            manifest.add_segment(segment(&id, start, end));
        }
        manifest
    }

    /// The settings of a host with its WAL directory at `<dir>/<host>`, for the archive at
    /// `<dir>/archive`, with the passphrase `passphrase`.
    fn host(dir: &Path, host: &str, passphrase: Option<&str>) -> PitrSettings {
        let archive = dir.join("archive");
        fs::create_dir_all(&archive).unwrap();
        PitrSettings {
            wal: WalArchiveConfig::default(),
            local_dir: dir.join(host),
            location: PitrLocation::Local(archive),
            bases: BaseLocation::Local(dir.join("backups")),
            encryption: match passphrase {
                Some(passphrase) => {
                    let file = dir.join(format!("{passphrase}.pass"));
                    fs::write(&file, passphrase).unwrap();
                    fast_encryption(&file)
                }
                None => BackupEncryptionConfig::default(),
            },
        }
    }

    async fn state(auth: &ManifestAuth, store: &PitrStore) -> ManifestState {
        let stored = store.load().await.unwrap().expect("a manifest");
        auth.check(store, &stored).await.unwrap()
    }

    /// Change the stored manifest with `edit`.
    fn tamper(dir: &Path, edit: impl FnOnce(&mut serde_json::Map<String, Value>)) {
        let path = dir.join("archive").join(PITR_MANIFEST_KEY);
        let mut value: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        edit(value.as_object_mut().unwrap());
        fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    }

    #[tokio::test]
    async fn test_sealed_manifest_is_recognised_and_a_changed_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let settings = host(dir.path(), "server", Some("one"));
        let store = PitrStore::open(&settings.location).await.unwrap();
        let server = ManifestAuth::new(&settings);
        let mut written = manifest();
        server.save(&store, &mut written, NOW).await.unwrap();

        // The server and another host with the key accept it; it reads as it was, also for
        // a version that knows no seal.
        let other_host = ManifestAuth::new(&host(dir.path(), "other", Some("one")));
        for auth in [&server, &other_host] {
            assert!(matches!(
                state(auth, &store).await,
                ManifestState::Authentic
            ));
            let loaded = auth.load(&store, false).await.unwrap();
            assert_eq!(loaded, Some((written.clone(), false)));
        }
        let raw = fs::read(dir.path().join("archive").join(PITR_MANIFEST_KEY)).unwrap();
        assert_eq!(
            serde_json::from_slice::<PitrManifest>(&raw).unwrap(),
            written
        );

        // Another layout of the same content is the same manifest.
        tamper(dir.path(), |_| {});
        assert!(matches!(
            state(&other_host, &store).await,
            ManifestState::Authentic
        ));

        // A segment less, a field this version does not know, or another checksum of a base
        // backup: refused on every host.
        for edit in [
            |fields: &mut serde_json::Map<String, Value>| {
                fields["segments"].as_array_mut().unwrap().pop();
            },
            |fields: &mut serde_json::Map<String, Value>| {
                fields.insert("extra".to_string(), Value::Bool(true));
            },
            |fields: &mut serde_json::Map<String, Value>| {
                fields["base_backups"][0]["checksum_sha256"] = Value::String("00".to_string());
            },
        ] {
            server.save(&store, &mut written, NOW).await.unwrap();
            tamper(dir.path(), edit);
            for auth in [&server, &other_host] {
                assert!(matches!(
                    state(auth, &store).await,
                    ManifestState::Rejected(PitrError::Manifest(_))
                ));
                assert!(auth.load(&store, false).await.is_err());
            }
        }
        // Unless the operator trusts it.
        let trusted = server.load(&store, true).await.unwrap();
        assert!(trusted.is_some_and(|(_, adopted)| adopted));
    }

    #[tokio::test]
    async fn test_manifest_without_a_seal() {
        let dir = tempfile::tempdir().unwrap();
        let settings = host(dir.path(), "server", Some("one"));
        let store = PitrStore::open(&settings.location).await.unwrap();
        let auth = ManifestAuth::new(&settings);

        // Written by a version that did not seal it: accepted once, then sealed.
        store.save_manifest(&mut manifest(), NOW).await.unwrap();
        assert!(matches!(state(&auth, &store).await, ManifestState::NoSeal));
        let (mut adopted, seal_it) = auth.load(&store, false).await.unwrap().unwrap();
        assert!(seal_it);
        auth.save(&store, &mut adopted, NOW).await.unwrap();
        assert!(matches!(
            state(&auth, &store).await,
            ManifestState::Authentic
        ));

        // From then on a manifest that lost its seal and changed is refused, not adopted.
        tamper(dir.path(), |fields| {
            fields.remove(SEAL_FIELD);
            fields["segments"].as_array_mut().unwrap().pop();
        });
        assert!(matches!(
            auth.load(&store, false).await,
            Err(PitrError::Manifest(_))
        ));

        // Encryption turned off: nothing is checked, and the next manifest has no seal and
        // is adopted again when encryption is turned back on.
        let plain = ManifestAuth::new(&host(dir.path(), "server", None));
        let (mut unsealed, _) = plain.load(&store, false).await.unwrap().unwrap();
        plain.save(&store, &mut unsealed, NOW).await.unwrap();
        assert!(matches!(state(&auth, &store).await, ManifestState::NoSeal));
    }

    #[tokio::test]
    async fn test_manifest_after_a_key_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let settings = host(dir.path(), "server", Some("one"));
        let store = PitrStore::open(&settings.location).await.unwrap();
        let before = ManifestAuth::new(&settings);
        before.save(&store, &mut manifest(), NOW).await.unwrap();

        // The host that wrote it needs no key for it, another host needs the one it was
        // sealed with.
        let rotated = ManifestAuth::new(&host(dir.path(), "server", Some("two")));
        let (mut kept, _) = rotated.load(&store, false).await.unwrap().unwrap();
        let elsewhere = ManifestAuth::new(&host(dir.path(), "other", Some("two")));
        assert!(matches!(
            state(&elsewhere, &store).await,
            ManifestState::Rejected(PitrError::Encryption(_))
        ));
        // The old key does not count as a previous key either: it may have been replaced
        // because it leaked.
        let mut with_previous = host(dir.path(), "other", Some("two"));
        with_previous.encryption.previous_keys = vec![PreviousBackupKey {
            passphrase_file: Some(dir.path().join("one.pass")),
            key_identifier: settings.encryption.key_identifier.clone(),
            ..PreviousBackupKey::default()
        }];
        let with_previous = ManifestAuth::new(&with_previous);
        assert!(matches!(
            state(&with_previous, &store).await,
            ManifestState::Rejected(PitrError::Encryption(_))
        ));
        assert!(with_previous.load(&store, false).await.is_err());
        rotated.save(&store, &mut kept, NOW).await.unwrap();
        assert!(matches!(
            state(&elsewhere, &store).await,
            ManifestState::Authentic
        ));

        // Without the key, only a manifest this host wrote can be checked.
        fs::remove_file(dir.path().join("two.pass")).unwrap();
        assert!(rotated.load(&store, false).await.is_ok());
        let stored = store.load().await.unwrap().unwrap();
        let keyless = ManifestAuth::new(&PitrSettings {
            local_dir: dir.path().join("third"),
            encryption: fast_encryption(&dir.path().join("two.pass")),
            ..settings
        });
        assert!(matches!(
            keyless.check(&store, &stored).await,
            Err(PitrError::Encryption(_))
        ));
    }
}
