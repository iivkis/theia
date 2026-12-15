//! Reserve both native sockets on the exact same loopback port.
//! Windows can exclude a different range for TCP and UDP. Try both native
//! ephemeral allocators, then sample the dynamic range in a random order.
use std::{
    io,
    net::{SocketAddr, TcpListener, UdpSocket},
};

pub fn reserve_shared_port() -> (TcpListener, UdpSocket) {
    reserve_shared_port_with(UdpSocket::bind, UdpSocket::local_addr)
}

/// Retain the actual UDP owner, including a production QUIC endpoint,
/// throughout selection. Never release a reservation to bind it again.
pub fn reserve_shared_port_with<T>(
    mut bind_udp: impl FnMut(SocketAddr) -> io::Result<T>,
    udp_addr: impl Fn(&T) -> io::Result<SocketAddr>,
) -> (TcpListener, T) {
    let ephemeral: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut rejected_udp = Vec::new();
    let mut rejected_tcp = Vec::new();
    let mut last_error = None;
    for _ in 0..64 {
        match bind_udp(ephemeral) {
            Ok(udp) => match TcpListener::bind(udp_addr(&udp).expect("bound UDP endpoint address"))
            {
                Ok(tcp) => return (tcp, udp),
                Err(error) => {
                    last_error = Some(error);
                    rejected_udp.push(udp);
                }
            },
            Err(error) => last_error = Some(error),
        }
        match TcpListener::bind(ephemeral) {
            Ok(tcp) => match bind_udp(tcp.local_addr().unwrap()) {
                Ok(udp) => return (tcp, udp),
                Err(error) => {
                    last_error = Some(error);
                    rejected_tcp.push(tcp);
                }
            },
            Err(error) => last_error = Some(error),
        }
    }
    drop(rejected_tcp);
    drop(rejected_udp);
    // The OS allocators can be restricted to disjoint pools. Walk all ports
    // in the IANA dynamic range in a randomized permutation, not fixed ports.
    let mut random = [0u8; 4];
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new()
        .fill(&mut random)
        .expect("randomize shared port search");
    let start = u16::from_ne_bytes([random[0], random[1]]) & 0x3fff;
    let stride = (u16::from_ne_bytes([random[2], random[3]]) & 0x3fff) | 1;
    for step in 0u16..16384 {
        let port = 49152 + (start.wrapping_add(step.wrapping_mul(stride)) & 0x3fff);
        let address = SocketAddr::from(([127, 0, 0, 1], port));
        let tcp = match TcpListener::bind(address) {
            Ok(tcp) => tcp,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };
        match bind_udp(address) {
            Ok(udp) => return (tcp, udp),
            Err(error) => last_error = Some(error),
        }
    }
    panic!("reserve common native TCP/UDP loopback port: {last_error:?}");
}
