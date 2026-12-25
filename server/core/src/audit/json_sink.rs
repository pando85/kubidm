//! The JSON lines sink: one event per line to stdout or to a size-rotated file. Writes
//! happen on a dedicated thread, so a slow disk never blocks the async runtime.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::JoinHandle;

use super::config::AuditJsonConfig;
use super::metrics::SinkCounters;

pub(crate) struct JsonSink {
    tx: Option<SyncSender<Arc<str>>>,
    thread: Option<JoinHandle<()>>,
    counters: Arc<SinkCounters>,
}

impl JsonSink {
    pub(crate) fn start(config: &AuditJsonConfig, counters: Arc<SinkCounters>) -> io::Result<Self> {
        let mut writer = match config.file() {
            Some(path) => LineWriter::File(RotatingFile::open(
                path.to_path_buf(),
                config.max_file_size_bytes,
                config.max_files,
            )?),
            None => LineWriter::Stdout,
        };
        let (tx, rx) = mpsc::sync_channel(config.queue_capacity);
        let thread_counters = counters.clone();
        let thread = std::thread::Builder::new()
            .name("audit-json".to_string())
            .spawn(move || writer.run(&rx, &thread_counters))?;
        Ok(JsonSink {
            tx: Some(tx),
            thread: Some(thread),
            counters,
        })
    }

    /// Queue `line` for writing, or drop it if the queue is full.
    pub(crate) fn send(&self, line: &Arc<str>) {
        let Some(tx) = &self.tx else {
            return;
        };
        match tx.try_send(line.clone()) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => self.counters.dropped(1),
            Err(TrySendError::Disconnected(_)) => self.counters.failed(1),
        }
    }

    /// Write what is queued, then stop. Blocking: call it off the async runtime.
    pub(crate) fn shutdown(&mut self) {
        self.tx = None;
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                eprintln!("The audit JSON writer thread panicked");
            }
        }
    }
}

enum LineWriter {
    Stdout,
    File(RotatingFile),
}

impl LineWriter {
    fn run(&mut self, rx: &Receiver<Arc<str>>, counters: &SinkCounters) {
        while let Ok(line) = rx.recv() {
            self.write_counted(&line, counters);
            // Flush once the queue is empty, not after every line.
            while let Ok(line) = rx.try_recv() {
                self.write_counted(&line, counters);
            }
            if let Err(err) = self.flush() {
                counters.lost_some();
                eprintln!("Failed to flush the audit events: {err}");
            }
        }
        let _ = self.flush();
    }

    fn write_counted(&mut self, line: &str, counters: &SinkCounters) {
        match self.write_line(line) {
            Ok(()) => counters.emitted(1),
            Err(err) => {
                counters.failed(1);
                // Not through tracing: a log sink could loop the error back here.
                eprintln!("Failed to write an audit event: {err}");
            }
        }
    }

    fn write_line(&mut self, line: &str) -> io::Result<()> {
        match self {
            LineWriter::Stdout => {
                let mut stdout = io::stdout().lock();
                stdout.write_all(line.as_bytes())?;
                stdout.write_all(b"\n")
            }
            LineWriter::File(file) => file.write_line(line),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            LineWriter::Stdout => io::stdout().lock().flush(),
            LineWriter::File(file) => file.flush(),
        }
    }
}

/// A file that is rotated to `<path>.1`, `<path>.2`, ... once it would grow beyond
/// `max_size` bytes; `max_files` rotated files are kept.
pub(crate) struct RotatingFile {
    path: PathBuf,
    max_size: u64,
    max_files: usize,
    file: io::BufWriter<File>,
    size: u64,
}

impl RotatingFile {
    pub(crate) fn open(path: PathBuf, max_size: u64, max_files: usize) -> io::Result<Self> {
        let file = open_append(&path)?;
        let size = file.metadata()?.len();
        Ok(RotatingFile {
            path,
            max_size,
            max_files,
            file: io::BufWriter::new(file),
            size,
        })
    }

    pub(crate) fn write_line(&mut self, line: &str) -> io::Result<()> {
        let len = line.len() as u64 + 1;
        if self.size > 0 && self.size + len > self.max_size {
            self.rotate()?;
        }
        self.file.write_all(line.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.size += len;
        Ok(())
    }

    pub(crate) fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        let oldest = rotated(&self.path, self.max_files);
        match std::fs::remove_file(&oldest) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        for index in (1..self.max_files).rev() {
            let from = rotated(&self.path, index);
            if from.exists() {
                std::fs::rename(&from, rotated(&self.path, index + 1))?;
            }
        }
        std::fs::rename(&self.path, rotated(&self.path, 1))?;
        self.file = io::BufWriter::new(open_append(&self.path)?);
        self.size = 0;
        Ok(())
    }
}

fn rotated(path: &Path, index: usize) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

/// Open `path` to append, readable only by its owner when it is created.
fn open_append(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_by_size_and_keeps_max_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let mut file = RotatingFile::open(path.clone(), 100, 2).expect("open");
        let line = "x".repeat(59);
        for _ in 0..5 {
            file.write_line(&line).expect("write");
        }
        file.flush().expect("flush");

        // Each file holds one 60 byte line: the current one and two rotated ones remain.
        assert_eq!(std::fs::read_to_string(&path).expect("read").len(), 60);
        assert!(rotated(&path, 1).exists());
        assert!(rotated(&path, 2).exists());
        assert!(!rotated(&path, 3).exists());
    }

    #[test]
    fn appends_to_an_existing_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        std::fs::write(&path, "{}\n").expect("write");
        let mut file = RotatingFile::open(path.clone(), 4096, 2).expect("open");
        file.write_line("{\"a\":1}").expect("write");
        file.flush().expect("flush");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            "{}\n{\"a\":1}\n"
        );
    }

    #[test]
    fn a_full_queue_drops_without_blocking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let counters = Arc::new(SinkCounters::default());
        let config = AuditJsonConfig {
            path: Some(path.clone()),
            queue_capacity: 1,
            ..AuditJsonConfig::default()
        };
        let mut sink = JsonSink::start(&config, counters.clone()).expect("start");
        let line: Arc<str> = Arc::from("{\"event_type\":\"auth.failed\"}");
        for _ in 0..10_000 {
            sink.send(&line);
        }
        sink.shutdown();
        assert_eq!(
            counters.emitted_total() + counters.dropped_total(),
            10_000,
            "every event is either written or counted as dropped"
        );
        let written = std::fs::read_to_string(&path)
            .expect("read")
            .lines()
            .count() as u64;
        assert_eq!(written, counters.emitted_total());
    }
}
