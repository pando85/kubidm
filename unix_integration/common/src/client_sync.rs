use crate::{
    constants::DEFAULT_CONN_TIMEOUT,
    json_codec::JsonCodec,
    unix_proto::{ClientRequest, ClientResponse},
};
use bytes::BytesMut;
use std::{
    error::Error,
    io::{self, ErrorKind, Read, Write},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio_util::codec::{Decoder, Encoder};

pub use std::os::unix::net::UnixStream;

type ClientCodec = JsonCodec<ClientResponse, ClientRequest>;

#[derive(Clone)]
pub struct DaemonClientBlocking {
    inner: Arc<Mutex<DaemonClientBlockingInner>>,
}

struct DaemonClientBlockingInner {
    stream: UnixStream,
    codec: ClientCodec,
    default_timeout: u64,
    reconnect: bool,
}

impl From<UnixStream> for DaemonClientBlocking {
    fn from(stream: UnixStream) -> Self {
        DaemonClientBlocking {
            inner: Arc::new(Mutex::new(DaemonClientBlockingInner {
                stream,
                codec: ClientCodec::default(),
                default_timeout: DEFAULT_CONN_TIMEOUT,
                reconnect: false,
            })),
        }
    }
}

impl DaemonClientBlocking {
    pub fn new(path: &str, default_timeout: u64) -> Result<DaemonClientBlocking, Box<dyn Error>> {
        // Setup a subscriber incase one isn't setup.
        if cfg!(feature = "client_sync_tracing") {
            use tracing_subscriber::{filter::LevelFilter, fmt, prelude::*};

            let fmt_layer = fmt::layer().with_target(false);
            let filter_layer = LevelFilter::WARN;

            let _ = tracing_subscriber::registry()
                .with(filter_layer)
                .with(fmt_layer)
                .try_init();
        }

        trace!(%path);

        let stream = interruptable!(UnixStream::connect(path)).map_err(|err| {
            error!(
                ?err, %path,
                "Unix socket stream setup error",
            );
            Box::new(err)
        })?;

        Ok(DaemonClientBlocking {
            inner: Arc::new(Mutex::new(DaemonClientBlockingInner {
                stream,
                codec: ClientCodec::default(),
                default_timeout,
                reconnect: false,
            })),
        })
    }

    pub fn call_and_wait(
        &self,
        req: ClientRequest,
        timeout: Option<u64>,
    ) -> Result<ClientResponse, Box<dyn Error + '_>> {
        let mut guard = self.inner.lock().map_err(|err| {
            error!(?err, "critical, daemon client mutex has been poisoned!!!");
            Box::new(err)
        })?;

        if guard.reconnect {
            let peer_addr = guard.stream.peer_addr().map_err(|err| {
                error!(
                    ?err,
                    "critical, stream has no peer address, unable to reconnect!!!"
                );
                Box::new(err)
            })?;

            let mut new_stream =
                interruptable!(UnixStream::connect_addr(&peer_addr)).map_err(|err| {
                    error!(?err, ?peer_addr, "Unix socket stream setup error",);
                    Box::new(err)
                })?;

            debug!("Reconnection complete.");

            std::mem::swap(&mut guard.stream, &mut new_stream);
            guard.reconnect = false;
        }

        guard.call_and_wait(req, timeout).inspect_err(|_| {
            debug!("error occured during communication, will reconnect ...");
            guard.reconnect = true;
        })
    }
}

impl DaemonClientBlockingInner {
    fn call_and_wait(
        &mut self,
        req: ClientRequest,
        timeout: Option<u64>,
    ) -> Result<ClientResponse, Box<dyn Error>> {
        let timeout = Duration::from_secs(timeout.unwrap_or(self.default_timeout));

        self.stream
            .set_write_timeout(Some(timeout))
            .map_err(|err| {
                error!(
                    ?err,
                    "Unix socket stream setup error while setting write timeout",
                );
                Box::new(err)
            })?;

        // We want this to be blocking so that we wait for data to be ready
        self.stream.set_nonblocking(false).map_err(|err| {
            error!(
                ?err,
                "Unix socket stream setup error while setting nonblocking=false",
            );
            Box::new(err)
        })?;

        let mut data = BytesMut::new();

        self.codec.encode(req, &mut data).map_err(|err| {
            error!(?err, "codec encode error");
            Box::new(err)
        })?;

        interruptable!(self.stream.write_all(&data)).map_err(|err| {
            error!(?err, "stream write error");
            Box::new(err)
        })?;

        interruptable!(self.stream.flush()).map_err(|err| {
            error!(?err, "stream flush error");
            Box::new(err)
        })?;

        // Set our read timeout
        self.stream.set_read_timeout(Some(timeout)).map_err(|err| {
            error!(
                ?err,
                "Unix socket stream setup error while setting read timeout",
            );
            Box::new(err)
        })?;

        // We want this to be blocking so that we wait for data to be ready
        self.stream.set_nonblocking(false).map_err(|err| {
            error!(
                ?err,
                "Unix socket stream setup error while setting nonblocking=false",
            );
            Box::new(err)
        })?;

        trace!(read_timeout = ?self.stream.read_timeout(), write_timeout = ?self.stream.write_timeout());

        // Now wait on the response.
        data.clear();
        let start = Instant::now();

        loop {
            trace!("read loop");
            let durr = Instant::now().duration_since(start);
            if durr > timeout {
                error!("Socket timeout");
                // timed out, not enough activity.
                return Err(Box::new(io::Error::other("Timeout")));
            }

            let mut buffer = [0; 16 * 1024];

            // Would be a lot easier if we had peek ...
            // https://github.com/rust-lang/rust/issues/76923
            let closed = match self.stream.read(&mut buffer) {
                // The daemon has closed the connection, so there won't be more. What we have can
                // still be a whole answer.
                Ok(0) => true,
                Ok(count) => {
                    trace!("read {count} bytes");
                    data.extend_from_slice(&buffer[..count]);
                    false
                }

                Err(err) if err.kind() == ErrorKind::Interrupted => {
                    warn!("read from UDS interrupted, try again.");
                    std::thread::yield_now();
                    continue;
                }

                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    warn!("read from UDS would block, try again.");
                    // std::thread::sleep(Duration::from_millis(1));
                    std::thread::yield_now();
                    continue;
                }
                Err(err) => {
                    error!(?err, err_kind = ?err.kind(), "Stream read failure from {:?}", &self.stream);
                    // Failure!
                    return Err(Box::new(err));
                }
            };

            match self.codec.decode(&mut data) {
                // A whole frame is ready and present.
                Ok(Some(cr)) => {
                    trace!("read loop - ok");
                    return Ok(cr);
                }
                Ok(None) if closed => {
                    error!("The daemon closed the connection without an answer");
                    return Err(Box::new(io::Error::from(ErrorKind::UnexpectedEof)));
                }
                // Need more data
                Ok(None) => {
                    trace!("need more");
                    continue;
                }
                // Failed to decode for some reason
                Err(err) => {
                    error!(?err, "failed to decode response");
                    return Err(Box::new(err));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Send a request to a daemon that writes this and then closes the connection.
    fn call(answer: &'static [u8]) -> Option<ClientResponse> {
        let (socket, mut daemon) = UnixStream::pair().expect("socket pair");
        let daemon = std::thread::spawn(move || {
            let mut len = [0u8; 4];
            daemon.read_exact(&mut len).expect("request length");
            let mut request = vec![0; u32::from_be_bytes(len) as usize];
            daemon.read_exact(&mut request).expect("request");
            daemon.write_all(answer).expect("answer");
        });

        let start = Instant::now();
        let response = DaemonClientBlocking::from(socket)
            .call_and_wait(ClientRequest::Status, Some(120))
            .ok();
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "waited for an answer that can't come"
        );
        daemon.join().expect("daemon");
        response
    }

    /// An answer that fills the read buffer is complete, although the connection stays open.
    #[test]
    fn test_answer_fills_the_buffer() {
        let empty = serde_json::to_vec(&ClientResponse::SshKeys(vec![String::new()]))
            .expect("serialise")
            .len();
        let key = "k".repeat(16 * 1024 - 4 - empty);
        let answer =
            serde_json::to_vec(&ClientResponse::SshKeys(vec![key.clone()])).expect("serialise");
        let len = u32::try_from(answer.len()).expect("answer length");

        let (socket, mut daemon) = UnixStream::pair().expect("socket pair");
        daemon
            .write_all(&[len.to_be_bytes().as_slice(), &answer].concat())
            .expect("answer");

        let start = Instant::now();
        let response = DaemonClientBlocking::from(socket)
            .call_and_wait(ClientRequest::Status, Some(120))
            .expect("response");
        assert!(start.elapsed() < Duration::from_secs(60));
        assert!(matches!(response, ClientResponse::SshKeys(keys) if keys == [key.as_str()]));
        drop(daemon);
    }

    #[test]
    fn test_daemon_closes_the_connection() {
        assert!(call(b"").is_none());
        assert!(call(b"\0\0").is_none());
        assert!(call(b"\0\0\0\x04\"O").is_none());
        assert!(matches!(
            call(b"\0\0\0\x04\"Ok\""),
            Some(ClientResponse::Ok)
        ));
    }
}
