//! Kubidm: a database file without side files that no other connection has open, so that the
//! file alone is the whole database and can be renamed.

use super::idl_sqlite::sqlite_error;
use kubidm_proto::internal::OperationError;
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};

/// The files sqlite may keep next to the database at `path`: the write-ahead log, its index
/// and the rollback journal. What they hold is part of the database.
pub fn database_side_files(path: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    })
}

/// Holds the exclusive sqlite lock on a database file, see [`ExclusiveDatabaseFile::open`],
/// until it is dropped.
///
/// The locks of sqlite belong to the process and are lost when it closes any other handle to
/// the file: do not open the file by other means meanwhile. Linking and renaming it is fine.
pub struct ExclusiveDatabaseFile {
    _conn: Connection,
}

impl ExclusiveDatabaseFile {
    /// Fold the side files of the database at `path` into it, and lock it. This never creates
    /// a file and does not look at what the tables hold.
    ///
    /// Fails, and leaves the database usable, when any other connection has it open, in this
    /// process or another one, and on every file error. The database is left in the rollback
    /// journal mode, which needs no side file at rest: opening it as a backend turns the
    /// write-ahead log on again.
    pub fn open(path: &Path) -> Result<Self, OperationError> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sqlite_error)?;

        // Leaving the write-ahead log mode needs the database for itself: it fails as busy
        // while another connection is open, even an idle one.
        let journal_mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))
            .map_err(sqlite_error)?;
        if !journal_mode.eq_ignore_ascii_case("delete") {
            error!(
                %journal_mode,
                "Unable to turn off the write-ahead log of {}",
                path.display()
            );
            return Err(OperationError::SqliteError);
        }
        conn.execute_batch("BEGIN EXCLUSIVE")
            .map_err(sqlite_error)?;

        for side_file in database_side_files(path) {
            if side_file.try_exists().unwrap_or(true) {
                error!(
                    "{} is still there, the database is not in one file",
                    side_file.display()
                );
                return Err(OperationError::FsError);
            }
        }

        Ok(ExclusiveDatabaseFile { _conn: conn })
    }
}

#[cfg(test)]
mod tests {
    use super::{database_side_files, ExclusiveDatabaseFile};
    use rusqlite::Connection;
    use std::path::Path;

    /// A database in write-ahead log mode with one row, and its open connection.
    fn wal_database(path: &Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE t (id INTEGER PRIMARY KEY);
             INSERT INTO t (id) VALUES (42);",
        )
        .unwrap();
        conn
    }

    fn rows(path: &Path) -> Vec<i64> {
        let conn = Connection::open(path).unwrap();
        let mut stmt = conn.prepare("SELECT id FROM t").unwrap();
        let rows = stmt.query_map([], |row| row.get(0)).unwrap();
        rows.map(|row| row.unwrap()).collect()
    }

    #[test]
    fn test_exclusive_database_file_needs_the_database_for_itself() {
        sketching::test_init();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.db");
        let conn = wal_database(&path);

        // Another connection is open, and idle: refused, and that connection still works.
        assert!(ExclusiveDatabaseFile::open(&path).is_err());
        conn.execute("INSERT INTO t (id) VALUES (43)", []).unwrap();
        drop(conn);

        // Alone: everything is in the one file, and nothing else can use it.
        let exclusive = ExclusiveDatabaseFile::open(&path).unwrap();
        for side_file in database_side_files(&path) {
            assert!(!side_file.exists(), "{}", side_file.display());
        }
        let other = Connection::open(&path).unwrap();
        other.busy_timeout(std::time::Duration::ZERO).unwrap();
        assert!(other
            .query_row("SELECT id FROM t", [], |row| row.get::<_, i64>(0))
            .is_err());
        drop(other);
        drop(exclusive);
        assert_eq!(rows(&path), [42, 43]);
    }

    #[test]
    fn test_exclusive_database_file_creates_and_accepts_nothing_else() {
        sketching::test_init();
        let dir = tempfile::tempdir().unwrap();

        let missing = dir.path().join("missing.db");
        assert!(ExclusiveDatabaseFile::open(&missing).is_err());
        assert!(!missing.exists());

        let other = dir.path().join("other.db");
        let content = b"this is not a database, but it is long enough to have a header".repeat(9);
        std::fs::write(&other, &content).unwrap();
        assert!(ExclusiveDatabaseFile::open(&other).is_err());
        assert_eq!(std::fs::read(&other).unwrap(), content);
    }
}
