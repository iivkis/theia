//! Shared bounded UDP socket I/O and liveness. Client SOCKS/Modify relay is separate.
use crate::protocol;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    time::{sleep_until, Instant},
};

const IDLE: Duration = Duration::from_secs(60);
pub(crate) struct Activity {
    last: Mutex<Instant>,
    idle: Duration,
}
impl Activity {
    pub(crate) fn new() -> Self {
        Self {
            last: Mutex::new(Instant::now()),
            idle: IDLE,
        }
    }
    pub(crate) fn touch(&self) {
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }
    fn deadline(&self) -> Instant {
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) + self.idle
    }
    pub(crate) async fn expire(&self) {
        loop {
            sleep_until(self.deadline()).await;
            if Instant::now() >= self.deadline() {
                return;
            }
        }
    }
}
#[cfg(feature = "server-runtime")]
pub(crate) enum Target {
    Tcp(tokio::net::TcpStream),
    Udp(UdpSocket),
}
pub(crate) async fn connect(address: SocketAddr) -> io::Result<UdpSocket> {
    let normalized = match address.ip() {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    };
    if address.port() == 0
        || normalized.is_unspecified()
        || normalized.is_multicast()
        || normalized == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)
    {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    crate::routing::carrier_socket::connect_plain_udp(address).await
}
#[cfg(any(feature = "server-runtime", test))]
pub(crate) async fn send_datagram(socket: &UdpSocket, data: &[u8]) -> io::Result<()> {
    if data.len() > protocol::MAX_DATAGRAM || socket.send(data).await? != data.len() {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(())
}

/// A pending socket must not retain permission to emit a datagram.
/// Recheck after each readiness wait, directly before the actual syscall.
/// WouldBlock retries readiness, never an already emitted datagram.
#[cfg(any(feature = "client-runtime", test))]
pub(crate) async fn send_checked<E>(
    socket: &UdpSocket,
    data: &[u8],
    destination: Option<SocketAddr>,
    mut check: impl FnMut() -> Result<(), E>,
    io_error: impl Fn(io::Error) -> E,
) -> Result<(), E> {
    if data.len() > protocol::MAX_DATAGRAM {
        return Err(io_error(io::Error::from(io::ErrorKind::InvalidData)));
    }
    loop {
        socket.writable().await.map_err(&io_error)?;
        check()?;
        let sent = match destination {
            Some(destination) => socket.try_send_to(data, destination),
            None => socket.try_send(data),
        };
        match sent {
            Ok(n) if n == data.len() => return Ok(()),
            Ok(_) => return Err(io_error(io::Error::from(io::ErrorKind::InvalidData))),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(io_error(error)),
        }
    }
}

#[cfg(any(feature = "client-runtime", test))]
mod client_relay;
#[cfg(any(feature = "client-runtime", test))]
pub(crate) use client_relay::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn checked_udp_send_refuses_revoked_connected_and_addressed_delivery() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for connected in [true, false] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = peer.local_addr().unwrap();
            let destination = if connected {
                socket.connect(address).await.unwrap();
                None
            } else {
                Some(address)
            };
            let allowed = AtomicBool::new(false);
            let check = || {
                if allowed.load(Ordering::Acquire) {
                    Ok(())
                } else {
                    Err(io::Error::from(io::ErrorKind::PermissionDenied))
                }
            };
            let error = send_checked(
                &socket,
                b"revoked",
                destination,
                check,
                std::convert::identity,
            )
            .await
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            let mut bytes = [0; 32];
            assert_eq!(
                peer.try_recv_from(&mut bytes).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            allowed.store(true, Ordering::Release);
            send_checked(
                &socket,
                b"fresh",
                destination,
                check,
                std::convert::identity,
            )
            .await
            .unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&bytes[..n], b"fresh");
        }
    }
}
