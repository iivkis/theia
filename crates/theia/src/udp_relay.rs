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
pub(crate) async fn send_datagram(socket: &UdpSocket, data: &[u8]) -> io::Result<()> {
    if data.len() > protocol::MAX_DATAGRAM || socket.send(data).await? != data.len() {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    Ok(())
}

#[cfg(any(feature = "client-runtime", windows, test))]
mod client_relay;
#[cfg(any(feature = "client-runtime", windows, test))]
pub(crate) use client_relay::*;
