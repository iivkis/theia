//! Local network generation, separate from TLS identity and authorization.
//! Observes OS routing/address/link notifications only. No remote probes,
//! DNS, packet payload, network names or identifiers in diagnostics.
use std::net::SocketAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Scope {
    source: SocketAddr,
    epoch: u64,
}

impl Scope {
    pub(crate) fn bind_address(self) -> SocketAddr {
        let mut source = self.source;
        source.set_port(0);
        source
    }

    pub(crate) fn matches_local(self, mut address: SocketAddr) -> bool {
        address.set_port(0);
        address == self.bind_address()
    }

    #[cfg(test)]
    pub(crate) fn fixture(source: SocketAddr, epoch: u64) -> Self {
        Self { source, epoch }
    }
}

#[cfg(test)]
impl std::str::FromStr for Scope {
    type Err = std::net::AddrParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Ok(Self::fixture(raw.parse()?, 0))
    }
}

/// Bracket source selection with two observations. A transition or an
/// unavailable observer prevents reuse and negative-cache publication.
pub(crate) use theia_platform::network_generation::generation;

// Diagnostic totals only: never expose callback rows or identifiers.
#[cfg(windows)]
pub(crate) fn report_notification_counts(stage: &'static str) {
    let (route, interface, address) = theia_platform::network_generation::counts();
    crate::diag!(
        Info,
        "tun_runtime",
        "network_notifications",
        "stage" = crate::diagnostics::Value::Label(stage),
        "route_notifications" = crate::diagnostics::Value::Count(route),
        "interface_notifications" = crate::diagnostics::Value::Count(interface),
        "address_notifications" = crate::diagnostics::Value::Count(address)
    );
}

pub(crate) fn observe(remote: SocketAddr) -> Option<Scope> {
    let before = generation()?;
    let source = crate::routing::carrier_socket::route_source(remote)?;
    let after = generation()?;
    (before == after).then_some(Scope {
        source,
        epoch: after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_ip_in_a_different_generation_is_not_the_same_scope() {
        let source = "192.0.2.1:0".parse().unwrap();
        assert!(Scope::fixture(source, 1) == Scope::fixture(source, 1));
        assert!(Scope::fixture(source, 1) != Scope::fixture(source, 2));
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[test]
    fn loopback_observation_does_not_send_datagrams() {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_nonblocking(true).unwrap();
        let remote = peer.local_addr().unwrap();
        // An actual concurrent network change can make a single observation
        // unavailable. Retry within a bounded number of local observations.
        assert!((0..16).any(|_| observe(remote).is_some()));
        assert_eq!(
            peer.recv_from(&mut [0; 1]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
