//! Common destination ACL for server and standalone local egress.
use std::net::{IpAddr, Ipv4Addr};

/// Fail-closed address policy. IPv4-mapped IPv6 must be checked as IPv4.
/// Private/loopback, link-local, multicast, reserved and documentation ranges
/// are rejected by default; only explicit allow_private_ips permits them.
pub fn allowed_destination(ip: IpAddr, allow_private_ips: bool) -> bool {
    if let IpAddr::V6(v6) = ip {
        if let Some(mapped) = v6.to_ipv4_mapped() {
            return allowed_destination(IpAddr::V4(mapped), allow_private_ips);
        }
    }
    if allow_private_ips {
        return !ip.is_unspecified() && !ip.is_multicast();
    }
    match ip {
        IpAddr::V4(v4) => allowed_v4(v4),
        IpAddr::V6(v6) => {
            let segments = v6.segments();
            let global_unicast = (segments[0] & 0xe000) == 0x2000;
            let documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
            // Reject transition/tunneling and special-use ranges rather than
            // relying on embedded IPv4 routing or future address assignments.
            let special = (segments[0] == 0x2001 && segments[1] < 0x0200)
                || segments[0] == 0x2002
                || (segments[0] == 0x3fff && segments[1] < 0x1000);
            global_unicast && !documentation && !special
        }
    }
}

fn allowed_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, d] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && (b == 0 || b == 168 || (b == 88 && c == 99)))
        || (a == 198 && ((b == 18 || b == 19) || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113)
        || (a == 192 && b == 0 && c == 2)
        || (a == 255 && b == 255 && c == 255 && d == 255))
}

/// Resolve only an already-authorized SmartTheia direct route. A supplied
/// pin set (including an empty set) is authoritative: never resolve the
/// hostname again. Standalone Anti-DPI instead uses protected DoH pins and
/// its public-address ACL. Protocol-specific socket admission stays with
/// the caller, including UDP's broadcast prohibition.
#[cfg(any(feature = "client-runtime", test))]
pub(crate) async fn direct_candidates(
    address: crate::protocol::Address,
    port: u16,
    pinned: Option<Vec<IpAddr>>,
) -> Result<Vec<std::net::SocketAddr>, crate::net::error::ClientError> {
    use crate::{
        net::error::ClientError,
        protocol::{Address, ErrorCode},
    };
    use std::net::SocketAddr;
    const MAX_CANDIDATES: usize = 64;
    if port == 0 {
        return Err(ClientError::Protocol);
    }
    let candidates: Vec<SocketAddr> = if let Some(ips) = pinned {
        if ips.len() > MAX_CANDIDATES {
            return Err(ClientError::Open(ErrorCode::ResourceLimit));
        }
        ips.into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect()
    } else {
        match address {
            Address::V4(ip) => vec![SocketAddr::from((ip, port))],
            Address::V6(ip) => vec![SocketAddr::from((ip, port))],
            Address::Dns(name) => tokio::net::lookup_host((name.as_str(), port))
                .await
                .map_err(|_| ClientError::Open(ErrorCode::DialFailed))?
                .take(MAX_CANDIDATES + 1)
                .collect(),
        }
    };
    if candidates.len() > MAX_CANDIDATES {
        return Err(ClientError::Open(ErrorCode::ResourceLimit));
    }
    Ok(candidates
        .into_iter()
        .filter(|addr| !addr.ip().is_unspecified() && !addr.ip().is_multicast())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        net::error::ClientError,
        protocol::{Address, ErrorCode},
    };
    use std::net::SocketAddr;

    #[tokio::test]
    async fn direct_candidates_preserve_pins_order_and_never_resolve_an_empty_pin_set() {
        let v6: IpAddr = "::1".parse().unwrap();
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        // Invalid DNS name is intentional: any implicit lookup is a failure.
        let name = Address::Dns("not a hostname".into());
        let pins = vec![
            v6,
            "0.0.0.0".parse().unwrap(),
            v4,
            "224.0.0.1".parse().unwrap(),
        ];
        assert_eq!(
            direct_candidates(name.clone(), 443, Some(pins))
                .await
                .unwrap(),
            vec![SocketAddr::new(v6, 443), SocketAddr::new(v4, 443)]
        );
        assert!(direct_candidates(name.clone(), 443, Some(Vec::new()))
            .await
            .unwrap()
            .is_empty());
        assert!(matches!(
            direct_candidates(name.clone(), 443, Some(vec![v4; 65])).await,
            Err(ClientError::Open(ErrorCode::ResourceLimit))
        ));
        assert!(matches!(
            direct_candidates(name, 0, Some(vec![v4])).await,
            Err(ClientError::Protocol)
        ));
        assert_eq!(
            direct_candidates(Address::V4([127, 0, 0, 1]), 80, None)
                .await
                .unwrap(),
            vec![SocketAddr::new(v4, 80)]
        );
        assert_eq!(
            direct_candidates(
                Address::V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                80,
                None
            )
            .await
            .unwrap(),
            vec![SocketAddr::new(v6, 80)]
        );
    }
}
