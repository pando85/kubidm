//! Replacing a database whose content this version can not load.
//!
//! After going back to an older version, the database can hold what a newer version stored
//! and this one does not know. The file is fine, but it can not be opened as a backend, so a
//! backup can not be restored into it. It is restored into a new file next to it instead,
//! `<database>.restoring`, and only the finished file takes the place of the database. The
//! old file is kept as `<database>.replaced-<time>` and never removed by Kubidm.
//!
//! The database keeps its name until the new file takes it over in one step, a rename over
//! it, and the old one gets its second name before that. So whenever this stops, also when it
//! is killed, there is a complete database under the name the server opens. All a killed
//! restore leaves behind is a `.restoring` file, which the next one removes, or a second name
//! of the database.

use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kubidm_proto::internal::OperationError;
use kubidmd_lib::be::{database_side_files, ExclusiveDatabaseFile};
use kubidmd_lib::repl::wal::format_ts_rfc3339;

use super::finalize::sync_parent_dir;

/// The new file a backup is restored into: `<database><suffix>`.
const RESTORING_SUFFIX: &str = ".restoring";

/// The replaced database: `<database><infix><time>`.
const REPLACED_INFIX: &str = ".replaced-";

/// A second name the database gets for a moment, to find out whether it can have one:
/// `<database><suffix>`.
const LINK_PROBE_SUFFIX: &str = ".restoring-link";

/// How many databases replaced in the same second are told apart by a number.
const MAX_REPLACED_PER_SECOND: u32 = 100;

/// Whether `err`, from opening a database as a backend, says that sqlite read it but that
/// this version can not load what it holds. The backend only answers so for a stored value it
/// can not parse, or an entry it can not build. A lock, a permission, the disk, a damaged file
/// and a file that is no database are all errors of sqlite or of the file, never one of these.
pub(super) fn has_unloadable_content(err: &OperationError) -> bool {
    matches!(
        err,
        OperationError::SerdeJsonError | OperationError::CorruptedEntry(_)
    )
}

/// `path` with `suffix` after its file name.
fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

/// Log that a killed restore left an unfinished file next to the database at `db_path`. It is
/// not removed here: only a restore that holds the database knows that nobody writes to it.
pub(crate) fn warn_about_unfinished(db_path: &Path) {
    let Ok(db_path) = std::fs::canonicalize(db_path) else {
        return;
    };
    let unfinished = with_suffix(&db_path, RESTORING_SUFFIX);
    if unfinished.exists() {
        warn!(
            "{} was left by a restore that did not finish. It is not used, and holds a copy of \
             the credentials in the backup: delete it, and the files whose names start like it",
            unfinished.display()
        );
    }
}

/// Log the I/O error of `action` on `path`.
fn log_io<'a>(action: &'a str, path: &'a Path) -> impl FnOnce(io::Error) -> OperationError + 'a {
    move |err| {
        error!(%err, "Unable to {action} {}", path.display());
        OperationError::FsError
    }
}

/// The outcome of a replacement.
pub(super) struct Replaced {
    /// The file that was replaced, with symbolic links resolved.
    pub db_path: PathBuf,
    /// Where the old database is now.
    pub kept: PathBuf,
}

/// A database about to be replaced by a new file next to it. Dropping it removes the new file
/// unless [`Self::finish`] put it in place.
pub(super) struct Replacement {
    /// The database. Symbolic links are resolved, so that the file they lead to is replaced,
    /// on its own file system, and not the link.
    db_path: PathBuf,
    new_path: PathBuf,
    /// Keeps every other process out of the old database until it is replaced.
    _old: ExclusiveDatabaseFile,
}

impl Replacement {
    /// Prepare to replace the database at `db_path`: make sure that nothing else has it open,
    /// and create an empty file next to it with its owner and mode. The database keeps its
    /// content whatever happens.
    pub(super) fn begin(db_path: &Path) -> Result<Self, OperationError> {
        let db_path =
            std::fs::canonicalize(db_path).map_err(log_io("resolve the path", db_path))?;
        let metadata = std::fs::metadata(&db_path).map_err(log_io("read", &db_path))?;
        let old = ExclusiveDatabaseFile::open(&db_path).inspect_err(|_| {
            error!(
                "Unable to take the database {} out of use. Stop every process that has it open",
                db_path.display()
            );
        })?;

        // Before the long part of the restore, which would be for nothing.
        #[cfg(unix)]
        probe_second_name(&db_path).map_err(|err| log_no_second_name(&err, &db_path))?;

        let new_path = with_suffix(&db_path, RESTORING_SUFFIX);
        // Left by a restore that was killed. No other one runs: it would hold the database.
        remove_database_files(&new_path).map_err(log_io("remove the old", &new_path))?;
        create_private_file(&new_path).map_err(log_io("create", &new_path))?;
        let replacement = Replacement {
            db_path,
            new_path,
            _old: old,
        };
        // Now, and not once the restore is done: without the right to do this, the server may
        // not be able to open the restored database.
        copy_owner_and_mode(&metadata, &replacement.new_path).map_err(log_io(
            "give the owner and the mode of the database to",
            &replacement.new_path,
        ))?;
        Ok(replacement)
    }

    /// The new file, to restore into.
    pub(super) fn new_path(&self) -> &Path {
        &self.new_path
    }

    /// Put the new file, which must be closed, in the place of the database, and keep the old
    /// one under a name with the time `now`. An error leaves the database in place.
    pub(super) fn finish(&self, now: Duration) -> Result<Replaced, OperationError> {
        // One file, that holds everything, on the disk.
        drop(ExclusiveDatabaseFile::open(&self.new_path)?);
        File::open(&self.new_path)
            .and_then(|file| file.sync_all())
            .map_err(log_io("write to disk", &self.new_path))?;

        let kept = self
            .keep_old(now)
            .map_err(|err| log_no_second_name(&err, &self.db_path))?;
        // The second name must not be lost when the first one goes to the new file.
        let renamed =
            sync_parent_dir(&kept).and_then(|()| std::fs::rename(&self.new_path, &self.db_path));
        if let Err(err) = renamed {
            error!(
                %err,
                "Unable to put the restored database in the place of {}",
                self.db_path.display()
            );
            drop_second_name(&self.db_path, &kept);
            return Err(OperationError::FsError);
        }
        if let Err(err) = sync_parent_dir(&self.db_path) {
            // Replaced all the same: after a power loss, it is either database under this name.
            warn!(
                %err,
                "Unable to sync the directory of {} to disk",
                self.db_path.display()
            );
        }
        Ok(Replaced {
            db_path: self.db_path.clone(),
            kept,
        })
    }

    /// Give the old database a second name that no file has.
    fn keep_old(&self, now: Duration) -> io::Result<PathBuf> {
        // 20260115T103000Z: no colons, which some file systems and tools do not take.
        let time = format_ts_rfc3339(Duration::from_secs(now.as_secs())).replace(['-', ':'], "");
        let first = with_suffix(&self.db_path, &format!("{REPLACED_INFIX}{time}"));
        for number in 1..=MAX_REPLACED_PER_SECOND {
            let kept = match number {
                1 => first.clone(),
                _ => with_suffix(&first, &format!("-{number}")),
            };
            // A link never replaces a file.
            match std::fs::hard_link(&self.db_path, &kept) {
                Ok(()) => return Ok(kept),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        Err(io::ErrorKind::AlreadyExists.into())
    }
}

impl Drop for Replacement {
    fn drop(&mut self) {
        // Gone already when it took the place of the database.
        if let Err(err) = remove_database_files(&self.new_path) {
            warn!(
                %err,
                "Unable to remove the unfinished {}: delete it",
                self.new_path.display()
            );
        }
    }
}

/// Log that the database can not be kept under another name.
fn log_no_second_name(err: &io::Error, db_path: &Path) -> OperationError {
    error!(
        %err,
        "Unable to keep the old database {} under another name. That needs a file system with \
         hard links, and a database file that is not a mount of its own. Move the database and \
         its -wal, -shm and -journal files away by hand, and restore again",
        db_path.display()
    );
    OperationError::FsError
}

/// Give the database a second name and take it away again.
#[cfg(unix)]
fn probe_second_name(db_path: &Path) -> io::Result<()> {
    let probe = with_suffix(db_path, LINK_PROBE_SUFFIX);
    match std::fs::hard_link(db_path, &probe) {
        Ok(()) => {}
        // Left by a restore that was killed right here, so links work.
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
    }
    drop_second_name(db_path, &probe);
    Ok(())
}

/// Remove the database at `path` and its side files, where they exist.
fn remove_database_files(path: &Path) -> io::Result<()> {
    let side_files = database_side_files(path);
    for file in side_files.iter().map(PathBuf::as_path).chain([path]) {
        match std::fs::remove_file(file) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Remove `kept`, the second name of the database at `db_path` that was not replaced after
/// all. Only when both still are the same file: a network file system can report an error for
/// a rename that it did, and then `kept` is the only name of the old database.
fn drop_second_name(db_path: &Path, kept: &Path) {
    let removed = match is_same_file(db_path, kept) {
        Ok(true) => std::fs::remove_file(kept),
        Ok(false) => Err(io::Error::other("it is not the same file any more")),
        Err(err) => Err(err),
    };
    if let Err(err) = removed {
        error!(
            %err,
            "The old database also has the name {}. It was left there: compare it with {} \
             before you delete anything",
            kept.display(),
            db_path.display()
        );
    }
}

#[cfg(unix)]
fn is_same_file(left: &Path, right: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let (left, right) = (std::fs::metadata(left)?, std::fs::metadata(right)?);
    Ok(left.dev() == right.dev() && left.ino() == right.ino())
}

/// Not known on this platform.
#[cfg(not(unix))]
fn is_same_file(_left: &Path, _right: &Path) -> io::Result<bool> {
    Ok(false)
}

/// Create the empty file `path`, that must not exist, for its owner only.
fn create_private_file(path: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map(|_| ())
}

/// Give the file at `path` the owner, group and mode of `wanted`. A restore often runs as
/// root, and the server does not.
#[cfg(unix)]
fn copy_owner_and_mode(wanted: &Metadata, path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{chown, MetadataExt};
    let created = std::fs::metadata(path)?;
    // Only what differs: without privileges, no change is allowed, not even to the same.
    let uid = (created.uid() != wanted.uid()).then(|| wanted.uid());
    let gid = (created.gid() != wanted.gid()).then(|| wanted.gid());
    if uid.is_some() || gid.is_some() {
        chown(path, uid, gid)?;
    }
    std::fs::set_permissions(path, wanted.permissions())
}

#[cfg(not(unix))]
fn copy_owner_and_mode(_wanted: &Metadata, _path: &Path) -> io::Result<()> {
    Ok(())
}

// Two attributes: clippy only knows test code by a plain `cfg(test)`.
#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use crate::config::Configuration;
    use crate::open_schema_and_backend;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    /// 2026-01-15T10:30:00Z, and some nanoseconds.
    const NOW: Duration = Duration::new(1_768_473_000, 42);

    /// Create an empty database at `path`, or open the one there, as a restore does.
    fn open_database(path: &Path) -> kubidmd_lib::be::Backend {
        let mut config = Configuration::new_for_test();
        config.db_path = Some(path.to_path_buf());
        let (_, be) = open_schema_and_backend(&config).expect("Failed to open the database");
        be
    }

    fn inode(path: &Path) -> u64 {
        std::fs::metadata(path).expect("No such file").ino()
    }

    fn mode(path: &Path) -> u32 {
        let metadata = std::fs::metadata(path).expect("No such file");
        metadata.permissions().mode() & 0o777
    }

    /// The names in `dir`, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("Failed to read the directory")
            .map(|entry| entry.expect("Failed to read the directory").file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn test_only_content_errors_replace_the_database() {
        assert!(has_unloadable_content(&OperationError::SerdeJsonError));
        assert!(has_unloadable_content(&OperationError::CorruptedEntry(1)));
        for err in [
            OperationError::SqliteError,
            OperationError::FsError,
            OperationError::BackendEngine,
            OperationError::InvalidState,
            OperationError::DB0004DatabaseTooOld,
        ] {
            assert!(!has_unloadable_content(&err), "{err:?}");
        }
    }

    /// The new file takes the place of the database with its owner and mode, and the old one is
    /// kept. The files a killed restore left are not in the way, and a file that already has
    /// the name of the kept database stays as it is.
    #[test]
    fn test_replacement_keeps_the_old_database() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("test.db");
        drop(open_database(&db_path));
        std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o640))
            .expect("Failed to set the mode");
        let old = inode(&db_path);
        std::fs::write(dir.path().join("test.db.restoring"), b"half").expect("write");
        std::fs::write(dir.path().join("test.db.restoring-wal"), b"half").expect("write");
        let taken = dir.path().join("test.db.replaced-20260115T103000Z");
        std::fs::write(&taken, b"an earlier one").expect("write");

        let replacement = Replacement::begin(&db_path).expect("Failed to begin");
        assert_eq!(mode(replacement.new_path()), 0o640);
        drop(open_database(replacement.new_path()));
        let new = inode(replacement.new_path());
        assert_eq!(inode(&db_path), old);

        let replaced = replacement.finish(NOW).expect("Failed to finish");
        drop(replacement);
        assert_eq!(
            replaced.kept.file_name().and_then(|name| name.to_str()),
            Some("test.db.replaced-20260115T103000Z-2")
        );
        assert_eq!(inode(&replaced.kept), old);
        assert_eq!(inode(&db_path), new);
        assert_eq!(mode(&db_path), 0o640);
        assert_eq!(std::fs::read(&taken).expect("read"), b"an earlier one");
        assert_eq!(
            names(dir.path()),
            [
                "test.db",
                "test.db.replaced-20260115T103000Z",
                "test.db.replaced-20260115T103000Z-2",
            ]
        );
        // Both are complete databases.
        drop(open_database(&db_path));
        drop(open_database(&replaced.kept));
    }

    /// A restore that was killed after the old database got its second name, and before the
    /// new file got the first one. The next restore works, and removes neither name.
    #[test]
    fn test_restore_after_a_kill_between_link_and_rename() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("test.db");
        drop(open_database(&db_path));
        let old = inode(&db_path);
        let killed = Replacement::begin(&db_path).expect("Failed to begin");
        let second_name = killed.keep_old(NOW).expect("Failed to link");
        drop(killed);
        std::fs::write(dir.path().join("test.db.restoring"), b"complete").expect("write");
        std::fs::hard_link(&db_path, dir.path().join("test.db.restoring-link")).expect("link");
        // The server can start in between.
        assert_eq!(inode(&db_path), old);
        drop(open_database(&db_path));

        let replacement = Replacement::begin(&db_path).expect("Failed to begin");
        drop(open_database(replacement.new_path()));
        let replaced = replacement.finish(NOW).expect("Failed to finish");
        drop(replacement);
        assert_ne!(replaced.kept, second_name);
        assert_eq!((inode(&replaced.kept), inode(&second_name)), (old, old));
        assert_ne!(inode(&db_path), old);
        assert_eq!(
            names(dir.path()),
            [
                "test.db",
                "test.db.replaced-20260115T103000Z",
                "test.db.replaced-20260115T103000Z-2",
            ]
        );
        drop(open_database(&db_path));
        drop(open_database(&second_name));
    }

    /// Given up before the end, everything is as before.
    #[test]
    fn test_dropped_replacement_changes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("test.db");
        drop(open_database(&db_path));
        let old = inode(&db_path);

        let replacement = Replacement::begin(&db_path).expect("Failed to begin");
        drop(open_database(replacement.new_path()));
        drop(replacement);
        assert_eq!(names(dir.path()), ["test.db"]);
        assert_eq!(inode(&db_path), old);

        // Nor when the new file is no database: it does not get in place.
        let replacement = Replacement::begin(&db_path).expect("Failed to begin");
        std::fs::write(replacement.new_path(), [b'x'; 4096]).expect("write");
        assert!(replacement.finish(NOW).is_err());
        drop(replacement);
        assert_eq!(names(dir.path()), ["test.db"]);
        assert_eq!(inode(&db_path), old);
        drop(open_database(&db_path));
    }

    /// A database that is open somewhere is not replaced, and nothing is created.
    #[test]
    fn test_database_in_use_is_not_replaced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("test.db");
        let in_use = open_database(&db_path);
        assert!(Replacement::begin(&db_path).is_err());
        assert!(!dir.path().join("test.db.restoring").exists());
        drop(in_use);
        assert!(Replacement::begin(&db_path).is_ok());

        assert!(Replacement::begin(&dir.path().join("missing.db")).is_err());
        assert_eq!(names(dir.path()), ["test.db"]);
    }

    /// A symbolic link stays one: the file it leads to is replaced, in its own directory.
    #[test]
    fn test_replacement_follows_a_symbolic_link() {
        let dir = tempfile::tempdir().expect("tempdir");
        let volume = dir.path().join("volume");
        std::fs::create_dir(&volume).expect("create_dir");
        drop(open_database(&volume.join("real.db")));
        let link = dir.path().join("link.db");
        symlink(volume.join("real.db"), &link).expect("symlink");

        let replacement = Replacement::begin(&link).expect("Failed to begin");
        drop(open_database(replacement.new_path()));
        replacement.finish(NOW).expect("Failed to finish");
        drop(replacement);

        assert!(link
            .symlink_metadata()
            .expect("No such file")
            .file_type()
            .is_symlink());
        assert_eq!(names(dir.path()), ["link.db", "volume"]);
        assert_eq!(
            names(&volume),
            ["real.db", "real.db.replaced-20260115T103000Z"]
        );
    }

    /// The second name is only removed while the database still has its first one.
    #[test]
    fn test_second_name_is_never_the_last_one_removed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("test.db");
        let kept = dir.path().join("test.db.replaced-1");
        std::fs::write(&db_path, b"old").expect("write");
        std::fs::hard_link(&db_path, &kept).expect("link");
        drop_second_name(&db_path, &kept);
        assert_eq!(names(dir.path()), ["test.db"]);

        std::fs::hard_link(&db_path, &kept).expect("link");
        std::fs::remove_file(&db_path).expect("remove");
        std::fs::write(&db_path, b"new").expect("write");
        drop_second_name(&db_path, &kept);
        assert_eq!(std::fs::read(&kept).expect("read"), b"old");
    }
}
