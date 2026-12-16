//! Fixed carrier policy: prefer BBR, use CUBIC when BBR is unavailable.
//! No runtime global TCP changes. Windows delegates to its native TCP
//! provider (normally CUBIC on supported deployments), never falsely reports
//! that a socket's controller was verified. Local/target TCP is not affected.
use std::{io, net::SocketAddr};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

pub(crate) use theia_platform::tcp_controller::{select, verify, Controller, Error};

fn new_socket(address: SocketAddr) -> Result<TcpSocket, Error> {
    let socket = crate::routing::carrier_socket::new_tcp(address)?;
    select(&socket)?;
    Ok(socket)
}

/// Select before connect and observe after connect; return the actual
/// controller when the platform exposes readback.
#[allow(dead_code)]
pub(crate) async fn connect(endpoint: &str) -> Result<(TcpStream, Controller), Error> {
    for address in tokio::net::lookup_host(endpoint).await? {
        let socket = new_socket(address)?;
        if let Ok(stream) = socket.connect(address).await {
            let controller = verify(&stream)?;
            return Ok((stream, controller));
        }
    }
    Err(Error::Network)
}

/// Product H2 socket factory. The optional scope admits exactly the
/// concrete socket and target before the first SYN. Its lease is retained
/// by the H2 driver task until that connection is destroyed.
pub(crate) async fn connect_carrier(
    endpoint: &str,
) -> Result<(TcpStream, Controller, crate::routing::carrier_socket::Lease), Error> {
    use crate::routing::carrier_socket;
    if carrier_socket::active() && endpoint.parse::<SocketAddr>().is_err() {
        // The native capture scope cannot silently send local DNS.
        return Err(Error::Unavailable);
    }
    for address in tokio::net::lookup_host(endpoint).await? {
        let socket = new_socket(address)?;
        let lease = carrier_socket::admit_tcp_dial(&socket, address).map_err(|error| {
            if error.kind() == io::ErrorKind::PermissionDenied {
                Error::Unavailable
            } else {
                Error::Network
            }
        })?;
        if let Ok(stream) = socket.connect(address).await {
            if stream.peer_addr().ok() != Some(address) {
                return Err(Error::Unavailable);
            }
            let controller = verify(&stream)?;
            return Ok((stream, controller, lease));
        }
    }
    Err(Error::Network)
}

pub(crate) fn bind(address: SocketAddr) -> Result<TcpListener, Error> {
    let socket = new_socket(address)?;
    #[cfg(target_os = "linux")]
    socket.set_reuseaddr(true)?;
    let listener = crate::routing::carrier_socket::listen_tcp(socket, address, 1024)?;
    verify(&listener)?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn preferred_controller_on_listener_and_both_tcp_peers() {
        let listener = bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let selected = verify(&listener).unwrap();
        let endpoint = listener.local_addr().unwrap().to_string();
        let (client, accepted) = tokio::join!(connect(&endpoint), listener.accept());
        let (mut client, actual) = client.unwrap();
        let (mut server, _) = accepted.unwrap();
        assert_eq!(actual, verify(&client).unwrap());
        assert_eq!(selected, verify(&server).unwrap());
        client.write_all(b"tcp").await.unwrap();
        let mut received = [0; 3];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"tcp");

        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let name = b"cubic\0";
            // SAFETY: live fd and static option buffer.
            assert_eq!(
                unsafe {
                    libc::setsockopt(
                        client.as_raw_fd(),
                        libc::IPPROTO_TCP,
                        libc::TCP_CONGESTION,
                        name.as_ptr().cast(),
                        name.len() as libc::socklen_t,
                    )
                },
                0
            );
            assert_eq!(verify(&client), Ok(Controller::Cubic));
            // If BBR is selectable, the preference must win over CUBIC.
            assert_eq!(select(&client).unwrap(), selected);
            let name = b"reno\0";
            // SAFETY: live fd and static option buffer.
            if unsafe {
                libc::setsockopt(
                    client.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_CONGESTION,
                    name.as_ptr().cast(),
                    name.len() as libc::socklen_t,
                )
            } == 0
            {
                assert_eq!(verify(&client), Err(Error::Unavailable));
            }
        }
        #[cfg(not(target_os = "linux"))]
        assert_eq!(actual, Controller::OsManaged);
    }
}
