use crate::config::TcpAddressInfo;
use haproxy_protocol::{ProxyHdrV1, ProxyHdrV2, RemoteAddress};
use std::{io::ErrorKind, net::SocketAddr, time::Duration};
use tokio::{net::TcpStream, time::timeout};

/// The stream and the address of the client on it: the one a trusted proxy reports in its
/// PROXY protocol header, else the address of the connection.
///
/// The address is canonical: an IPv4 client of a dual stack listener is reported as
/// `::ffff:a.b.c.d`, and would match IPv6 networks and never IPv4 ones in the checks made
/// on it later, such as the source networks of a sign-in policy.
pub(crate) async fn process_client_addr(
    stream: TcpStream,
    connection_addr: SocketAddr,
    time_limit: Duration,
    trusted_tcp_info_ips: &TcpAddressInfo,
) -> Result<(TcpStream, SocketAddr), std::io::Error> {
    let (stream, client_addr) =
        read_client_addr(stream, connection_addr, time_limit, trusted_tcp_info_ips).await?;
    let client_addr = SocketAddr::new(client_addr.ip().to_canonical(), client_addr.port());
    Ok((stream, client_addr))
}

async fn read_client_addr(
    stream: TcpStream,
    connection_addr: SocketAddr,
    time_limit: Duration,
    trusted_tcp_info_ips: &TcpAddressInfo,
) -> Result<(TcpStream, SocketAddr), std::io::Error> {
    let canonical_conn_addr = connection_addr.ip().to_canonical();

    let hdr_result = match trusted_tcp_info_ips {
        TcpAddressInfo::ProxyV2(trusted)
            if trusted
                .iter()
                .any(|ip_cidr| ip_cidr.contains(&canonical_conn_addr)) =>
        {
            debug!("processing proxy-v2 header");
            timeout(time_limit, ProxyHdrV2::parse_from_read(stream))
                .await
                .map(|ok_result| ok_result.map(|(stream, hdr)| (stream, hdr.to_remote_addr())))
        }
        TcpAddressInfo::ProxyV1(trusted)
            if trusted
                .iter()
                .any(|ip_cidr| ip_cidr.contains(&canonical_conn_addr)) =>
        {
            debug!("processing proxy-v1 header");
            timeout(time_limit, ProxyHdrV1::parse_from_read(stream))
                .await
                .map(|ok_result| ok_result.map(|(stream, hdr)| (stream, hdr.to_remote_addr())))
        }
        TcpAddressInfo::ProxyV2(_) | TcpAddressInfo::ProxyV1(_) => {
            debug!("Ignoring proxy headers from untrusted connection");
            return Ok((stream, connection_addr));
        }
        TcpAddressInfo::None => {
            // Not configured, ignore
            return Ok((stream, connection_addr));
        }
    };

    match hdr_result {
        Ok(Ok((stream, remote_addr))) => {
            let remote_socket_addr = match remote_addr {
                RemoteAddress::Local => {
                    debug!("PROXY protocol liveness check - will not contain client data");
                    // This is a check from the proxy, so just use the connection address.
                    connection_addr
                }
                RemoteAddress::TcpV4 { src, dst: _ } => SocketAddr::from(src),
                RemoteAddress::TcpV6 { src, dst: _ } => SocketAddr::from(src),
                remote_addr => {
                    error!(?remote_addr, "remote address in proxy header is invalid");
                    return Err(std::io::Error::from(ErrorKind::ConnectionAborted));
                }
            };

            Ok((stream, remote_socket_addr))
        }
        Ok(Err(err)) => {
            error!(?connection_addr, ?err, "Unable to process proxy header");
            Err(std::io::Error::from(ErrorKind::ConnectionAborted))
        }
        Err(_) => {
            error!(?connection_addr, "Timeout receiving proxy header");
            Err(std::io::Error::from(ErrorKind::TimedOut))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    /// A connected pair of streams: the client's end and the server's end.
    async fn connected() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (client.expect("connect"), accepted.expect("accept").0)
    }

    fn addr(value: &str) -> SocketAddr {
        value.parse().expect("socket address")
    }

    #[tokio::test]
    async fn mapped_connection_address_is_canonical() {
        for (connection, expected) in [
            ("[::ffff:10.1.2.3]:5000", "10.1.2.3:5000"),
            ("10.1.2.3:5000", "10.1.2.3:5000"),
            ("[2001:db8::1]:5000", "[2001:db8::1]:5000"),
        ] {
            let (_client, server) = connected().await;
            let (_stream, client_addr) = process_client_addr(
                server,
                addr(connection),
                Duration::from_secs(5),
                &TcpAddressInfo::None,
            )
            .await
            .expect("client address");
            assert_eq!(client_addr, addr(expected));
        }
    }

    #[tokio::test]
    async fn mapped_proxy_header_address_is_canonical() {
        let (mut client, server) = connected().await;
        client
            .write_all(b"PROXY TCP6 ::ffff:10.1.2.3 ::1 5000 443\r\n")
            .await
            .expect("write");
        let trusted = TcpAddressInfo::ProxyV1(vec!["127.0.0.0/8".parse().expect("cidr")]);
        let (_stream, client_addr) = process_client_addr(
            server,
            addr("127.0.0.1:4000"),
            Duration::from_secs(5),
            &trusted,
        )
        .await
        .expect("client address");
        assert_eq!(client_addr, addr("10.1.2.3:5000"));
    }
}
