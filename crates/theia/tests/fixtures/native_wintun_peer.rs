//! Independent, bounded packet peer for the hosted Wintun smoke.
//! No production TCP/IP or DNS parser is used as the expected-value oracle.
//! Caller has already proved that the destination is on the owned adapter.
use std::{
    io,
    net::{IpAddr, SocketAddr, UdpSocket},
    os::windows::io::AsRawSocket,
    thread,
    time::{Duration, Instant},
};
use theia::routing::{
    tun_stack::{PacketRing, MTU},
    wintun::Ring,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpSocket,
    time::timeout,
};
use windows_sys::Win32::Networking::WinSock::{
    getsockopt, setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF,
};

// Independent native ABI pressure oracle. The production Driver is still
// alive and pins the verified DLL; open only the exact adapter it owns.
// Reserve buffers without submission, so no IP packet enters the host.
// Ending the saturated session is the cancellation boundary; the caller
// then starts the production Ring on the very same adapter and exchanges
// real packets. No routing or WFP changes are made here.
pub(super) fn exhaust_unsubmitted(adapter: &theia::routing::wintun::Adapter) {
    use std::{os::windows::ffi::OsStrExt, path::PathBuf};
    use windows_sys::Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, HANDLE},
        NetworkManagement::{
            IpHelper::{GetIfEntry2, MIB_IF_ROW2},
            Ndis::NET_LUID_LH,
        },
        System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
    };
    type Open = unsafe extern "system" fn(*const u16) -> HANDLE;
    type Close = unsafe extern "system" fn(HANDLE);
    type Luid = unsafe extern "system" fn(HANDLE, *mut NET_LUID_LH);
    type Start = unsafe extern "system" fn(HANDLE, u32) -> HANDLE;
    type End = unsafe extern "system" fn(HANDLE);
    type Allocate = unsafe extern "system" fn(HANDLE, u32) -> *mut u8;

    let clock = Instant::now();
    let path = PathBuf::from(std::env::var_os("ProgramFiles").unwrap())
        .join("TheiaAntiDpi")
        .join("wintun.dll");
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // Borrow the existing verified module; do not load a second DLL.
    let module = unsafe { GetModuleHandleW(wide.as_ptr()) };
    assert!(!module.is_null());
    macro_rules! symbol {
        ($name:literal,$ty:ty) => {{
            let p = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) }.unwrap();
            unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p) }
        }};
    }
    let open = symbol!("WintunOpenAdapter", Open);
    let close = symbol!("WintunCloseAdapter", Close);
    let luid = symbol!("WintunGetAdapterLUID", Luid);
    let start = symbol!("WintunStartSession", Start);
    let end = symbol!("WintunEndSession", End);
    let allocate = symbol!("WintunAllocateSendPacket", Allocate);
    struct OwnedHandle(HANDLE, unsafe extern "system" fn(HANDLE));
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe { (self.1)(self.0) };
        }
    }

    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceIndex = adapter.interface_index().unwrap();
    assert_eq!(unsafe { GetIfEntry2(&mut row) }, 0);
    assert_eq!(unsafe { row.InterfaceLuid.Value }, unsafe {
        adapter.luid().Value
    });
    assert!(row.Alias[0] != 0 && row.Alias.contains(&0));
    let handle = unsafe { open(row.Alias.as_ptr()) };
    assert!(!handle.is_null(), "native pressure adapter open failed");
    let opened = OwnedHandle(handle, close);
    let mut actual: NET_LUID_LH = unsafe { std::mem::zeroed() };
    unsafe { luid(opened.0, &mut actual) };
    assert_eq!(unsafe { actual.Value }, unsafe { adapter.luid().Value });

    // Match the production 2 MiB capacity and MTU. No buffer is submitted;
    // hence the kernel cannot consume our reservations concurrently.
    let handle = unsafe { start(opened.0, 0x20_0000) };
    assert!(!handle.is_null(), "native pressure session start failed");
    let session = OwnedHandle(handle, end);
    let mut count = 0usize;
    for _ in 0..4096 {
        let slot = unsafe { allocate(session.0, MTU as u32) };
        if slot.is_null() {
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(ERROR_BUFFER_OVERFLOW as i32)
            );
            break;
        }
        count += 1;
    }
    assert!(
        count > 0 && count < 4096,
        "actual driver ring must saturate within its capacity"
    );
    let slot = unsafe { allocate(session.0, MTU as u32) };
    assert!(slot.is_null());
    assert_eq!(
        io::Error::last_os_error().raw_os_error(),
        Some(ERROR_BUFFER_OVERFLOW as i32)
    );
    // Call the shared production send operation on the actually saturated
    // session. The submit callback must not run even once. A successful
    // unexpected allocation remains unsubmitted and RAII ends the session.
    let frame = [0u8; MTU];
    for _ in 0..3 {
        let sent = unsafe {
            native_send::try_send_packet(
                &frame,
                MTU,
                |length| allocate(session.0, length),
                |_| panic!("full ring unexpectedly submitted a packet"),
            )
        };
        assert_eq!(sent.unwrap(), false);
    }
    eprintln!("native Wintun production send rejects saturated ring PASS");
    // End cancels outstanding unsubmitted reservations. Never dereference
    // them or call SendPacket; no stale pointer escapes this function.
    drop(session);
    drop(opened);
    assert_eq!(adapter.interface_index().unwrap(), row.InterfaceIndex);
    eprintln!(
        "native Wintun allocation exhaustion and session cancellation PASS count={count} ms={}",
        clock.elapsed().as_millis()
    );
}

// This is the same source used by Ring::try_send, not a second ABI
// implementation. Only the fixture supplies the saturated session.
#[path = "../../src/routing/wintun/send.rs"]
mod native_send;

const DNS: u16 = 53;
const SYN: u8 = 2;
const ACK: u8 = 16;
const FIN: u8 = 1;
const RST: u8 = 4;
const PSH: u8 = 8;

fn pin(socket: &impl AsRawSocket, local: IpAddr, index: u32) {
    let (level, option, encoded) = if local.is_ipv4() {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    };
    let raw = socket.as_raw_socket() as usize;
    assert_eq!(
        unsafe { setsockopt(raw, level, option, (&encoded as *const u32).cast(), 4) },
        0
    );
    let mut actual = 0u32;
    let mut len = 4;
    assert_eq!(
        unsafe {
            getsockopt(
                raw,
                level,
                option,
                (&mut actual as *mut u32).cast(),
                &mut len,
            )
        },
        0
    );
    assert_eq!((actual, len), (index, 4));
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = bytes.chunks(2).fold(0u32, |acc, word| {
        acc + u32::from(u16::from_be_bytes([word[0], *word.get(1).unwrap_or(&0)]))
    });
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn transport_checksum(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> u16 {
    let mut bytes = Vec::new();
    match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            bytes.extend_from_slice(&a.octets());
            bytes.extend_from_slice(&b.octets());
            bytes.extend_from_slice(&[0, protocol]);
            bytes.extend_from_slice(&(segment.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            bytes.extend_from_slice(&a.octets());
            bytes.extend_from_slice(&b.octets());
            bytes.extend_from_slice(&(segment.len() as u32).to_be_bytes());
            bytes.extend_from_slice(&[0, 0, 0, protocol]);
        }
        _ => panic!("fixture family mismatch"),
    }
    bytes.extend_from_slice(segment);
    checksum(&bytes)
}

fn frame(src: IpAddr, dst: IpAddr, protocol: u8, segment: &[u8]) -> Vec<u8> {
    let mut bytes = match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mut ip = vec![0u8; 20];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&((20 + segment.len()) as u16).to_be_bytes());
            ip[8] = 64;
            ip[9] = protocol;
            ip[12..16].copy_from_slice(&a.octets());
            ip[16..20].copy_from_slice(&b.octets());
            let sum = checksum(&ip);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            ip
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mut ip = vec![0u8; 40];
            ip[0] = 0x60;
            ip[4..6].copy_from_slice(&(segment.len() as u16).to_be_bytes());
            ip[6] = protocol;
            ip[7] = 64;
            ip[8..24].copy_from_slice(&a.octets());
            ip[24..40].copy_from_slice(&b.octets());
            ip
        }
        _ => panic!("fixture family mismatch"),
    };
    bytes.extend_from_slice(segment);
    assert!(bytes.len() <= MTU);
    bytes
}

fn segment(packet: &[u8], src: IpAddr, dst: IpAddr, protocol: u8) -> Option<&[u8]> {
    match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b))
            if packet.len() >= 20
                && packet[0] >> 4 == 4
                && packet[9] == protocol
                && packet[12..16] == a.octets()
                && packet[16..20] == b.octets() =>
        {
            let header = usize::from(packet[0] & 15) * 4;
            assert!(header >= 20 && header <= packet.len());
            assert_eq!(u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff, 0);
            assert_eq!(
                usize::from(u16::from_be_bytes([packet[2], packet[3]])),
                packet.len()
            );
            Some(&packet[header..])
        }
        (IpAddr::V6(a), IpAddr::V6(b))
            if packet.len() >= 40
                && packet[0] >> 4 == 6
                && packet[6] == protocol
                && packet[8..24] == a.octets()
                && packet[24..40] == b.octets() =>
        {
            assert_eq!(
                usize::from(u16::from_be_bytes([packet[4], packet[5]])),
                packet.len() - 40
            );
            Some(&packet[40..])
        }
        _ => None,
    }
}

fn receive(
    ring: &mut Ring,
    local: IpAddr,
    peer: IpAddr,
    protocol: u8,
    port: u16,
    deadline: Instant,
) -> Vec<u8> {
    let mut packet = [0; MTU];
    loop {
        let received = ring.receive(&mut packet).unwrap();
        if let Some(bytes) = received
            .and_then(|n| segment(&packet[..n], local, peer, protocol))
            .filter(|bytes| bytes.len() >= 4 && u16::from_be_bytes([bytes[2], bytes[3]]) == port)
        {
            return bytes.to_vec();
        }
        assert!(Instant::now() < deadline, "native peer receive deadline");
        thread::sleep(Duration::from_millis(2));
    }
}

fn dns_pair(id: u16) -> (Vec<u8>, Vec<u8>) {
    // An independently encoded A query for fixture.invalid, and a
    // fixed TEST-NET answer. Never use the system resolver or a public DNS.
    let mut query = Vec::from(id.to_be_bytes());
    query.extend_from_slice(&[
        1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'f', b'i', b'x', b't', b'u', b'r', b'e', 7, b'i', b'n',
        b'v', b'a', b'l', b'i', b'd', 0, 0, 1, 0, 1,
    ]);
    let mut answer = query.clone();
    answer[2..4].copy_from_slice(&[0x81, 0x80]);
    answer[6..8].copy_from_slice(&[0, 1]);
    answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 99]);
    (query, answer)
}

fn udp_reply(src: IpAddr, dst: IpAddr, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = vec![0u8; 8 + payload.len()];
    let len = udp.len() as u16;
    udp[..2].copy_from_slice(&DNS.to_be_bytes());
    udp[2..4].copy_from_slice(&port.to_be_bytes());
    udp[4..6].copy_from_slice(&len.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let sum = transport_checksum(src, dst, 17, &udp);
    let sum = if sum == 0 { u16::MAX } else { sum };
    udp[6..8].copy_from_slice(&sum.to_be_bytes());
    assert_eq!(transport_checksum(src, dst, 17, &udp), 0);
    frame(src, dst, 17, &udp)
}

// Two simultaneous independent sockets to the same target, replied to in
// reverse order. Exact transaction ID, ports and payload must be preserved.
fn dns_udp(ring: &mut Ring, local: IpAddr, peer: IpAddr, index: u32) {
    let lanes = [0x1234, 0x5678].map(|id| {
        let socket = UdpSocket::bind(SocketAddr::new(local, 0)).unwrap();
        pin(&socket, local, index);
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket.connect(SocketAddr::new(peer, DNS)).unwrap();
        let port = socket.local_addr().unwrap().port();
        let (query, answer) = dns_pair(id);
        assert_eq!(socket.send(&query).unwrap(), query.len());
        (socket, port, query, answer)
    });
    assert_ne!(lanes[0].1, lanes[1].1);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seen = [false; 2];
    for _ in 0..2 {
        let udp = receive(ring, local, peer, 17, DNS, deadline);
        assert!(udp.len() >= 8);
        let port = u16::from_be_bytes([udp[0], udp[1]]);
        let i = lanes.iter().position(|lane| lane.1 == port).unwrap();
        assert!(!seen[i]);
        seen[i] = true;
        assert_eq!(usize::from(u16::from_be_bytes([udp[4], udp[5]])), udp.len());
        assert_eq!(&udp[8..], lanes[i].2.as_slice());
    }
    assert_eq!(seen, [true; 2]);
    for (_, port, _, answer) in lanes.iter().rev() {
        assert!(ring
            .try_send(&udp_reply(peer, local, *port, answer))
            .unwrap());
    }
    for (socket, _, _, answer) in &lanes {
        let mut actual = [0; 512];
        let n = socket.recv(&mut actual).unwrap();
        assert_eq!(&actual[..n], answer.as_slice());
    }
}

// A bounded burst verifies queue continuity after invalid-frame rejection,
// not forced exhaustion of the asynchronously drained native driver ring.
fn udp_burst(ring: &mut Ring, local: IpAddr, peer: IpAddr, index: u32) {
    for frame in [Vec::new(), vec![0; MTU + 1]] {
        assert_eq!(
            ring.try_send(&frame).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    let socket = UdpSocket::bind(SocketAddr::new(local, 0)).unwrap();
    pin(&socket, local, index);
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket.connect(SocketAddr::new(peer, DNS)).unwrap();
    let port = socket.local_addr().unwrap().port();
    const COUNT: usize = 32;
    let pairs: Vec<_> = (0..COUNT).map(|i| dns_pair(0x7000 + i as u16)).collect();
    for (query, _) in &pairs {
        assert_eq!(socket.send(query).unwrap(), query.len());
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut seen = [false; COUNT];
    for _ in 0..COUNT {
        let udp = receive(ring, local, peer, 17, DNS, deadline);
        assert!(udp.len() >= 10);
        assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), port);
        assert_eq!(usize::from(u16::from_be_bytes([udp[4], udp[5]])), udp.len());
        let id = u16::from_be_bytes([udp[8], udp[9]]);
        let i = usize::from(id.checked_sub(0x7000).unwrap());
        assert!(i < COUNT && !seen[i]);
        assert_eq!(&udp[8..], pairs[i].0.as_slice());
        seen[i] = true;
    }
    assert!(seen.iter().all(|v| *v));
    for (_, answer) in pairs.iter().rev() {
        assert!(ring
            .try_send(&udp_reply(peer, local, port, answer))
            .unwrap());
    }
    seen.fill(false);
    for _ in 0..COUNT {
        let mut actual = [0; 512];
        let n = socket.recv(&mut actual).unwrap();
        assert!(n >= 2);
        let id = u16::from_be_bytes([actual[0], actual[1]]);
        let i = usize::from(id.checked_sub(0x7000).unwrap());
        assert!(i < COUNT && !seen[i]);
        assert_eq!(&actual[..n], pairs[i].1.as_slice());
        seen[i] = true;
    }
    assert!(seen.iter().all(|v| *v));
}

// Cancel a genuinely pending native socket receive, then verify that a
// delayed reply for the abandoned tuple cannot satisfy the new exchange.
fn cancel_udp(ring: &mut Ring, local: IpAddr, peer: IpAddr, index: u32) {
    use std::{future::Future, task::Poll};
    let old = UdpSocket::bind(SocketAddr::new(local, 0)).unwrap();
    let next = UdpSocket::bind(SocketAddr::new(local, 0)).unwrap();
    for socket in [&old, &next] {
        pin(socket, local, index);
        socket.connect(SocketAddr::new(peer, DNS)).unwrap();
    }
    let old_port = old.local_addr().unwrap().port();
    let next_port = next.local_addr().unwrap().port();
    assert_ne!(old_port, next_port);
    let (old_query, old_answer) = dns_pair(0xcafe);
    let (next_query, next_answer) = dns_pair(0xbeef);
    assert_eq!(old.send(&old_query).unwrap(), old_query.len());
    let outgoing = receive(
        ring,
        local,
        peer,
        17,
        DNS,
        Instant::now() + Duration::from_secs(5),
    );
    assert!(outgoing.len() >= 8);
    assert_eq!(u16::from_be_bytes([outgoing[0], outgoing[1]]), old_port);
    assert_eq!(&outgoing[8..], old_query.as_slice());
    old.set_nonblocking(true).unwrap();

    let (stop, cancelled) = tokio::sync::oneshot::channel();
    let (entered, pending) = std::sync::mpsc::channel();
    thread::scope(|scope| {
        let task = scope.spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                timeout(Duration::from_secs(5), async {
                    let socket = tokio::net::UdpSocket::from_std(old).unwrap();
                    let mut buffer = [0; 512];
                    let read = socket.recv(&mut buffer);
                    tokio::pin!(read);
                    let mut entered = Some(entered);
                    let observed = std::future::poll_fn(|cx| match read.as_mut().poll(cx) {
                        Poll::Pending => {
                            if let Some(entered) = entered.take() {
                                entered.send(()).unwrap();
                            }
                            Poll::<()>::Pending
                        }
                        Poll::Ready(_) => panic!("abandoned request unexpectedly completed"),
                    });
                    tokio::select! {
                        _ = observed => unreachable!(),
                        result = cancelled => result.unwrap(),
                    }
                })
                .await
                .expect("native cancellation deadline");
            });
        });
        pending.recv_timeout(Duration::from_secs(3)).unwrap();
        stop.send(()).unwrap();
        task.join().unwrap();
    });

    next.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    assert_eq!(next.send(&next_query).unwrap(), next_query.len());
    let outgoing = receive(
        ring,
        local,
        peer,
        17,
        DNS,
        Instant::now() + Duration::from_secs(5),
    );
    assert!(outgoing.len() >= 8);
    assert_eq!(u16::from_be_bytes([outgoing[0], outgoing[1]]), next_port);
    assert_eq!(&outgoing[8..], next_query.as_slice());
    assert!(ring
        .try_send(&udp_reply(peer, local, old_port, &old_answer))
        .unwrap());
    assert!(ring
        .try_send(&udp_reply(peer, local, next_port, &next_answer))
        .unwrap());
    let mut actual = [0; 512];
    let n = next.recv(&mut actual).unwrap();
    assert_eq!(&actual[..n], next_answer.as_slice());
}

struct TcpPacket {
    port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    data: Vec<u8>,
}
fn tcp_read(
    ring: &mut Ring,
    local: IpAddr,
    peer: IpAddr,
    port: u16,
    deadline: Instant,
) -> TcpPacket {
    let raw = receive(ring, local, peer, 6, port, deadline);
    assert!(raw.len() >= 20);
    let offset = usize::from(raw[12] >> 4) * 4;
    assert!(offset >= 20 && offset <= raw.len());
    TcpPacket {
        port: u16::from_be_bytes([raw[0], raw[1]]),
        seq: u32::from_be_bytes(raw[4..8].try_into().unwrap()),
        ack: u32::from_be_bytes(raw[8..12].try_into().unwrap()),
        flags: raw[13],
        data: raw[offset..].to_vec(),
    }
}

struct TcpPeer {
    local: IpAddr,
    remote: IpAddr,
    port: u16,
    client_port: u16,
    seq: u32,
    ack: u32,
}
impl TcpPeer {
    fn send(&self, ring: &mut Ring, flags: u8, data: &[u8]) {
        let mut tcp = vec![0; 20 + data.len()];
        tcp[..2].copy_from_slice(&self.port.to_be_bytes());
        tcp[2..4].copy_from_slice(&self.client_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&self.seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&self.ack.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&8192u16.to_be_bytes());
        tcp[20..].copy_from_slice(data);
        let sum = transport_checksum(self.remote, self.local, 6, &tcp);
        tcp[16..18].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(transport_checksum(self.remote, self.local, 6, &tcp), 0);
        assert!(ring
            .try_send(&frame(self.remote, self.local, 6, &tcp))
            .unwrap());
    }
}

fn dns_tcp(ring: &mut Ring, local: IpAddr, peer: IpAddr, index: u32) {
    let (query, answer) = dns_pair(0x9abc);
    let mut request = Vec::from((query.len() as u16).to_be_bytes());
    request.extend_from_slice(&query);
    let mut response = Vec::from((answer.len() as u16).to_be_bytes());
    response.extend_from_slice(&answer);
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                timeout(Duration::from_secs(15), async {
                    let socket = if local.is_ipv4() {
                        TcpSocket::new_v4()
                    } else {
                        TcpSocket::new_v6()
                    }
                    .unwrap();
                    socket.bind(SocketAddr::new(local, 0)).unwrap();
                    pin(&socket, local, index);
                    let mut stream = socket.connect(SocketAddr::new(peer, DNS)).await.unwrap();
                    stream.write_all(&request).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut bytes = vec![0; response.len()];
                    stream.read_exact(&mut bytes).await.unwrap();
                    assert_eq!(bytes, response);
                    assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
                })
                .await
                .expect("native TCP client deadline");
            });
        });
        let deadline = Instant::now() + Duration::from_secs(12);
        let first = tcp_read(ring, local, peer, DNS, deadline);
        assert_eq!(first.flags & (SYN | ACK | RST), SYN);
        assert!(first.data.is_empty());
        // Deliberately drop the first SYN. Require a real retransmission.
        let retry = tcp_read(ring, local, peer, DNS, deadline);
        assert_eq!(retry.flags & (SYN | ACK | RST), SYN);
        assert_eq!((retry.port, retry.seq), (first.port, first.seq));
        let mut remote = TcpPeer {
            local,
            remote: peer,
            port: DNS,
            client_port: retry.port,
            seq: 0x1234_5678,
            ack: retry.seq.wrapping_add(1),
        };
        remote.send(ring, SYN | ACK, &[]);
        remote.seq = remote.seq.wrapping_add(1);
        let mut received = Vec::new();
        loop {
            let packet = tcp_read(ring, local, peer, DNS, deadline);
            assert_eq!(packet.port, remote.client_port);
            assert_eq!(packet.flags & (RST | SYN | ACK), ACK);
            assert_eq!(packet.ack, remote.seq);
            if packet.seq != remote.ack {
                // A retransmitted old segment cannot append duplicate bytes.
                assert!(remote.ack.wrapping_sub(packet.seq) <= 8192);
                remote.send(ring, ACK, &[]);
                continue;
            }
            received.extend_from_slice(&packet.data);
            assert!(request.starts_with(&received));
            remote.ack = remote.ack.wrapping_add(packet.data.len() as u32);
            let finished = packet.flags & FIN != 0;
            if finished {
                remote.ack = remote.ack.wrapping_add(1);
            }
            if !packet.data.is_empty() || finished {
                remote.send(ring, ACK, &[]);
            }
            if finished {
                break;
            }
        }
        assert_eq!(received, request);
        // Server can still deliver a complete response after client FIN.
        remote.send(ring, ACK | PSH | FIN, &response);
        remote.seq = remote.seq.wrapping_add(response.len() as u32 + 1);
        loop {
            let packet = tcp_read(ring, local, peer, DNS, deadline);
            assert_eq!(packet.port, remote.client_port);
            assert_eq!(packet.flags & (ACK | RST), ACK);
            if packet.ack == remote.seq {
                break;
            }
        }
        worker.join().unwrap();
    });
}

fn tcp_reset(ring: &mut Ring, local: IpAddr, peer: IpAddr, index: u32) {
    const PORT: u16 = 49125;
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                timeout(Duration::from_secs(5), async {
                    let socket = if local.is_ipv4() {
                        TcpSocket::new_v4()
                    } else {
                        TcpSocket::new_v6()
                    }
                    .unwrap();
                    socket.bind(SocketAddr::new(local, 0)).unwrap();
                    pin(&socket, local, index);
                    let error = socket
                        .connect(SocketAddr::new(peer, PORT))
                        .await
                        .unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
                })
                .await
                .expect("native TCP reset deadline");
            });
        });
        let syn = tcp_read(
            ring,
            local,
            peer,
            PORT,
            Instant::now() + Duration::from_secs(5),
        );
        assert_eq!(syn.flags & (SYN | ACK | RST), SYN);
        let reset = TcpPeer {
            local,
            remote: peer,
            port: PORT,
            client_port: syn.port,
            seq: 0,
            ack: syn.seq.wrapping_add(1),
        };
        reset.send(ring, RST | ACK, &[]);
        // A dropped refusal is indistinguishable from loss at this
        // boundary. Answer each actual retransmitted SYN, not a timer-
        // generated packet, and still require ConnectionRefused.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut frame = [0; MTU];
        let mut retries = 0u32;
        while !worker.is_finished() {
            if let Some(raw) = ring
                .receive(&mut frame)
                .unwrap()
                .and_then(|n| segment(&frame[..n], local, peer, 6))
                .filter(|raw| raw.len() >= 20 && u16::from_be_bytes([raw[2], raw[3]]) == PORT)
            {
                assert_eq!(u16::from_be_bytes([raw[0], raw[1]]), syn.port);
                assert_eq!(u32::from_be_bytes(raw[4..8].try_into().unwrap()), syn.seq);
                assert_eq!(raw[13] & (SYN | ACK | RST), SYN);
                reset.send(ring, RST | ACK, &[]);
                retries += 1;
            }
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        eprintln!("native TCP refusal SYN retries={retries}");
        worker.join().unwrap();
    });
}

// Real hosted Wintun -> production FlowStack -> native loopback UDP
// carriers -> production FlowStack -> Wintun -> original OS sockets.
// A test-owned bridge connects only loopback sockets. This proves native
// L3 transport composition, not the privileged actor/Guard or relay policy.
fn production_stack_udp_concurrent(ring: &mut Ring, local: IpAddr, peer: IpAddr, index: u32) {
    use theia::routing::tun_stack::flow_stack::{
        Error, FlowId, FlowStack, Ingress, OutputKind, Read, Transport,
    };

    const COUNT: usize = 4;
    const PORT: u16 = 49126;
    let loopback: IpAddr = if local.is_ipv4() {
        "127.0.0.1".parse().unwrap()
    } else {
        "::1".parse().unwrap()
    };
    let origin = UdpSocket::bind(SocketAddr::new(loopback, 0)).unwrap();
    origin
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let lanes: Vec<_> = (0..COUNT)
        .map(|i| {
            let app = UdpSocket::bind(SocketAddr::new(local, 0)).unwrap();
            pin(&app, local, index);
            app.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            app.connect(SocketAddr::new(peer, PORT)).unwrap();
            let carrier = UdpSocket::bind(SocketAddr::new(loopback, 0)).unwrap();
            carrier.connect(origin.local_addr().unwrap()).unwrap();
            carrier
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let request = vec![0x31 + i as u8; 16 + i];
            let response = vec![0x91 + i as u8; MTU / 2 + i];
            (app, carrier, request, response)
        })
        .collect();
    let mut stack = FlowStack::new(
        local.is_ipv4().then_some(local),
        local.is_ipv6().then_some(local),
        0x7468656961,
    )
    .unwrap();
    // All four OS applications submit before any flow is admitted.
    for (app, _, request, _) in &lanes {
        assert_eq!(app.send(request).unwrap(), request.len());
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ids: [Option<FlowId>; COUNT] = [None; COUNT];
    let mut packet = [0; MTU];
    while ids.iter().any(Option::is_none) {
        assert!(Instant::now() < deadline, "native stack ingress deadline");
        let Some(n) = ring.receive(&mut packet).unwrap() else {
            thread::sleep(Duration::from_millis(1));
            continue;
        };
        let Some(udp) = segment(&packet[..n], local, peer, 17)
            .filter(|udp| udp.len() >= 8 && u16::from_be_bytes([udp[2], udp[3]]) == PORT)
        else {
            continue;
        };
        let port = u16::from_be_bytes([udp[0], udp[1]]);
        let i = lanes
            .iter()
            .position(|lane| lane.0.local_addr().unwrap().port() == port)
            .unwrap();
        assert!(ids[i].is_none(), "duplicate native ingress");
        assert_eq!(&udp[8..], lanes[i].2.as_slice());
        let Ingress::New(id, tuple) = stack.ingest(&packet[..n], true).unwrap() else {
            panic!("expected unique native flow");
        };
        assert_eq!(tuple.source, lanes[i].0.local_addr().unwrap());
        assert_eq!(tuple.destination, SocketAddr::new(peer, PORT));
        assert_eq!(tuple.transport, Transport::Udp);
        ids[i] = Some(id);
    }
    let ids = ids.map(Option::unwrap);
    stack.poll(0).unwrap();
    assert!(stack.peek_output().unwrap().is_none());
    let mut bytes = [0; MTU];
    for id in ids {
        assert_eq!(stack.read(id, &mut bytes), Err(Error::Backpressure));
        stack.admit(id).unwrap();
    }
    stack.poll(1).unwrap();
    for (i, id) in ids.into_iter().enumerate() {
        let request = &lanes[i].2;
        assert_eq!(stack.read(id, &mut bytes), Ok(Read::Data(request.len())));
        assert_eq!(&bytes[..request.len()], request.as_slice());
        assert_eq!(
            lanes[i].1.send(&bytes[..request.len()]).unwrap(),
            request.len()
        );
        assert_eq!(stack.read(id, &mut bytes), Ok(Read::Pending));
    }
    // The independent native origin records each actual carrier request
    // and replies in reverse lane order, not in OS arrival order.
    let mut observed = [None; COUNT];
    for _ in 0..COUNT {
        let (n, from) = origin.recv_from(&mut bytes).unwrap();
        let i = lanes
            .iter()
            .position(|lane| lane.1.local_addr().unwrap() == from)
            .unwrap();
        assert!(observed[i].replace(from).is_none());
        assert_eq!(&bytes[..n], lanes[i].2.as_slice());
    }
    for i in (0..COUNT).rev() {
        assert_eq!(
            origin.send_to(&lanes[i].3, observed[i].unwrap()).unwrap(),
            lanes[i].3.len()
        );
    }
    let replies: Vec<_> = lanes
        .iter()
        .map(|(_, carrier, _, expected)| {
            let n = carrier.recv(&mut bytes).unwrap();
            assert_eq!(&bytes[..n], expected.as_slice());
            bytes[..n].to_vec()
        })
        .collect();

    // Hold a real stack output ticket without injecting it. Revoke the
    // exact lane before publication; a stale ticket may never be committed.
    assert_eq!(stack.write(ids[0], &replies[0]).unwrap(), replies[0].len());
    stack.poll(2).unwrap();
    let held = {
        let (meta, _) = stack.peek_output().unwrap().expect("held UDP output");
        assert_eq!(meta.flow, ids[0]);
        meta.ticket
    };
    stack.revoke(ids[0]).unwrap();
    assert_eq!(stack.commit_output(held), Err(Error::Stale));
    assert_eq!(stack.write(ids[0], &replies[0]), Err(Error::Closed));
    assert!(stack.peek_output().unwrap().is_none());
    stack.reap(ids[0]).unwrap();

    for i in (1..COUNT).rev() {
        assert_eq!(stack.write(ids[i], &replies[i]).unwrap(), replies[i].len());
    }
    stack.poll(3).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = [false; COUNT];
    let mut pending = None;
    let mut held_frame: Option<Vec<u8>> = None;
    let mut controlled_pressure = 3;
    while delivered[1..].iter().any(|sent| !sent) {
        let (meta, frame) = stack.peek_output().unwrap().expect("queued UDP output");
        if let Some(ticket) = pending {
            assert_eq!(meta.ticket, ticket);
        }
        let i = ids.iter().position(|id| *id == meta.flow).unwrap();
        assert!(i != 0 && !delivered[i]);
        assert_eq!(meta.kind, OutputKind::Payload);
        assert_eq!(meta.tuple.source, lanes[i].0.local_addr().unwrap());
        assert_eq!(meta.tuple.destination, SocketAddr::new(peer, PORT));
        let udp = segment(frame, peer, local, 17).unwrap();
        assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), PORT);
        assert_eq!(
            u16::from_be_bytes([udp[2], udp[3]]),
            lanes[i].0.local_addr().unwrap().port()
        );
        assert_eq!(usize::from(u16::from_be_bytes([udp[4], udp[5]])), udp.len());
        assert_eq!(transport_checksum(peer, local, 17, udp), 0);
        if local.is_ipv4() {
            assert_eq!(checksum(&frame[..20]), 0);
        }
        assert_eq!(&udp[8..], lanes[i].3.as_slice());
        if let Some(expected) = &held_frame {
            assert_eq!(frame, expected.as_slice(), "retry changed queued bytes");
        }
        // Controlled failed allocations on the first ticket, followed by
        // the real native ring. The separate raw ABI fixture exercises
        // actual driver saturation; this proves exact retry semantics,
        // not that this particular production session filled naturally.
        let sent = if controlled_pressure != 0 {
            controlled_pressure -= 1;
            false
        } else {
            ring.try_send(frame).unwrap()
        };
        if sent {
            stack.commit_output(meta.ticket).unwrap();
            assert_eq!(stack.commit_output(meta.ticket), Err(Error::Stale));
            pending = None;
            held_frame = None;
            delivered[i] = true;
        } else {
            pending = Some(meta.ticket);
            held_frame = Some(frame.to_vec());
            thread::sleep(Duration::from_millis(1));
        }
        assert!(Instant::now() < deadline, "native stack output deadline");
    }
    assert!(stack.peek_output().unwrap().is_none());
    for (i, (app, _, _, response)) in lanes.iter().enumerate() {
        if i != 0 {
            let n = app.recv(&mut bytes).unwrap();
            assert_eq!(&bytes[..n], response.as_slice());
            stack.revoke(ids[i]).unwrap();
            stack.reap(ids[i]).unwrap();
        }
        app.set_nonblocking(true).unwrap();
        assert!(matches!(app.recv(&mut bytes), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    }
    assert!(stack.ids().is_empty());
    assert_eq!(controlled_pressure, 0);
    eprintln!(
        "native Wintun {} UDP controlled backpressure retry PASS",
        if local.is_ipv4() { "IPv4" } else { "IPv6" }
    );
}

// Run the actual production TCP pump over the verified Wintun ring and
// shared FlowStack, using two real application sockets and loopback carriers.
// The relay bridge deliberately has no physical egress or policy authority;
// the guarded relay and NativeTcpPermit remain covered by separate fixtures.
fn production_pump_tcp_concurrent(ring: &mut Ring, local: IpAddr, peer: IpAddr, index: u32) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use theia::routing::{
        tcp_pump::{TcpPump, TCP_PIPE_BYTES},
        tun_stack::flow_stack::{Error, FlowId, FlowStack, Ingress, Transport},
    };
    use tokio::{
        io::DuplexStream,
        net::{TcpListener, TcpStream},
        sync::Barrier,
    };

    const PORT: u16 = 49127;
    async fn lane(
        local: IpAddr,
        index: u32,
        loopback: IpAddr,
    ) -> (TcpSocket, TcpPump, DuplexStream, TcpStream, TcpStream) {
        let app = if local.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }
        .unwrap();
        app.bind(SocketAddr::new(local, 0)).unwrap();
        pin(&app, local, index);
        let listener = TcpListener::bind(SocketAddr::new(loopback, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let (carrier, remote) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (pipe, relay) = tokio::io::duplex(TCP_PIPE_BYTES);
        (
            app,
            TcpPump::new(pipe),
            relay,
            carrier.unwrap(),
            remote.unwrap().0,
        )
    }

    async fn application(
        app: TcpSocket,
        peer: SocketAddr,
        request: &[u8],
        response: &[u8],
        done: &AtomicBool,
    ) {
        let mut stream = app.connect(peer).await.unwrap();
        stream.write_all(request).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut received = vec![0; response.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, response);
        assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
        done.store(true, Ordering::Release);
    }

    async fn origin(mut remote: TcpStream, request: &[u8], response: &[u8], barrier: &Barrier) {
        let mut received = vec![0; request.len()];
        remote.read_exact(&mut received).await.unwrap();
        assert_eq!(received, request);
        assert_eq!(remote.read(&mut [0; 1]).await.unwrap(), 0);
        // No return payload until both separate native peers observed
        // their exact request and the corresponding half-close.
        barrier.wait().await;
        remote.write_all(response).await.unwrap();
        remote.shutdown().await.unwrap();
    }

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        timeout(Duration::from_secs(8), async {
            let loopback = if local.is_ipv4() {
                "127.0.0.1".parse().unwrap()
            } else {
                "::1".parse().unwrap()
            };
            let (app_a, pump_a, mut relay_a, mut carrier_a, remote_a) =
                lane(local, index, loopback).await;
            let (app_b, pump_b, mut relay_b, mut carrier_b, remote_b) =
                lane(local, index, loopback).await;
            let sources = [app_a.local_addr().unwrap(), app_b.local_addr().unwrap()];
            assert_ne!(sources[0], sources[1]);
            assert!(sources.iter().all(|addr| addr.port() != 0));
            let destination = SocketAddr::new(peer, PORT);
            let requests = [vec![0x21; 16], vec![0x22; 17]];
            let responses = [
                vec![0xa1; 31],
                (0..TCP_PIPE_BYTES * 2 + 17)
                    .map(|i| (i % 251) as u8)
                    .collect::<Vec<_>>(),
            ];
            let barrier = Barrier::new(2);
            let done = [AtomicBool::new(false), AtomicBool::new(false)];
            let driver = async {
                let mut stack = FlowStack::new(
                    local.is_ipv4().then_some(local),
                    local.is_ipv6().then_some(local),
                    0x746370,
                )
                .unwrap();
                let mut pumps = [pump_a, pump_b];
                let mut ids: [Option<FlowId>; 2] = [None; 2];
                let mut uploaded = [0; 2];
                let mut downloaded = [0; 2];
                let mut staged = [0; 2];
                let mut packet = [0; MTU];
                let mut pending = None;
                let clock = Instant::now();
                loop {
                    // Bounded ring batch; unrelated OS background frames
                    // never enter the isolated in-memory fixture stack.
                    for _ in 0..32 {
                        let Some(n) = ring.receive(&mut packet).unwrap() else {
                            break;
                        };
                        let Some(tcp) = segment(&packet[..n], local, peer, 6).filter(|tcp| {
                            tcp.len() >= 20 && u16::from_be_bytes([tcp[2], tcp[3]]) == PORT
                        }) else {
                            continue;
                        };
                        let source = SocketAddr::new(local, u16::from_be_bytes([tcp[0], tcp[1]]));
                        let i = sources.iter().position(|addr| *addr == source).unwrap();
                        match stack.ingest(&packet[..n], true).unwrap() {
                            Ingress::New(id, tuple) => {
                                assert!(ids[i].replace(id).is_none());
                                assert_eq!(tuple.source, source);
                                assert_eq!(tuple.destination, destination);
                                assert_eq!(tuple.transport, Transport::Tcp);
                                stack.admit(id).unwrap();
                            }
                            Ingress::Existing(id) => assert_eq!(ids[i], Some(id)),
                        }
                    }
                    // Use the real monotonic clock with real kernel TCP.
                    let ms = i64::try_from(clock.elapsed().as_millis()).unwrap();
                    stack.poll(ms).unwrap();
                    for i in 0..2 {
                        if let Some(id) = ids[i].filter(|_| !pumps[i].drained()) {
                            pumps[i]
                                .step(
                                    &mut stack,
                                    id,
                                    &mut uploaded[i],
                                    &mut downloaded[i],
                                    &mut staged[i],
                                )
                                .unwrap();
                        }
                    }
                    stack.poll(ms).unwrap();
                    for _ in 0..32 {
                        let Some((meta, frame)) = stack.peek_output().unwrap() else {
                            break;
                        };
                        if let Some(ticket) = pending {
                            assert_eq!(meta.ticket, ticket);
                        }
                        let i = ids.iter().position(|id| *id == Some(meta.flow)).unwrap();
                        assert_eq!(meta.tuple.source, sources[i]);
                        assert_eq!(meta.tuple.destination, destination);
                        let tcp = segment(frame, peer, local, 6).unwrap();
                        assert_eq!(u16::from_be_bytes([tcp[0], tcp[1]]), PORT);
                        assert_eq!(u16::from_be_bytes([tcp[2], tcp[3]]), sources[i].port());
                        assert_eq!(transport_checksum(peer, local, 6, tcp), 0);
                        if local.is_ipv4() {
                            assert_eq!(checksum(&frame[..20]), 0);
                        }
                        if !ring.try_send(frame).unwrap() {
                            pending = Some(meta.ticket);
                            break;
                        }
                        stack.commit_output(meta.ticket).unwrap();
                        assert_eq!(stack.commit_output(meta.ticket), Err(Error::Stale));
                        pending = None;
                    }
                    if done.iter().all(|v| v.load(Ordering::Acquire))
                        && pumps.iter().all(TcpPump::drained)
                        && stack.peek_output().unwrap().is_none()
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                for i in 0..2 {
                    assert_eq!(uploaded[i], requests[i].len() as u64);
                    assert_eq!(downloaded[i], responses[i].len() as u64);
                    assert_eq!(staged[i], responses[i].len() as u64);
                    let id = ids[i].unwrap();
                    stack.revoke(id).unwrap();
                    stack.reap(id).unwrap();
                }
                assert!(stack.ids().is_empty());
            };
            let ((), (), (), (), carrier_a, carrier_b, ()) = tokio::join!(
                application(app_a, destination, &requests[0], &responses[0], &done[0]),
                application(app_b, destination, &requests[1], &responses[1], &done[1]),
                origin(remote_a, &requests[0], &responses[0], &barrier),
                origin(remote_b, &requests[1], &responses[1], &barrier),
                tokio::io::copy_bidirectional(&mut relay_a, &mut carrier_a),
                tokio::io::copy_bidirectional(&mut relay_b, &mut carrier_b),
                driver,
            );
            assert_eq!(
                carrier_a.unwrap(),
                (requests[0].len() as u64, responses[0].len() as u64)
            );
            assert_eq!(
                carrier_b.unwrap(),
                (requests[1].len() as u64, responses[1].len() as u64)
            );
        })
        .await
        .expect("bounded native Wintun production TCP pump");
    });
}

pub(super) fn exercise(ring: &mut Ring, local: IpAddr, peer: IpAddr) {
    let index = ring.interface_index().unwrap();
    let family = if local.is_ipv4() { "IPv4" } else { "IPv6" };
    for (name, check) in [
        (
            "DNS UDP concurrent flows",
            dns_udp as fn(&mut Ring, IpAddr, IpAddr, u32),
        ),
        ("DNS UDP bounded burst", udp_burst),
        ("DNS UDP cancellation recovery", cancel_udp),
        ("DNS TCP retransmission half-close", dns_tcp),
        ("TCP refused reset", tcp_reset),
        (
            "production stack UDP concurrent carrier",
            production_stack_udp_concurrent,
        ),
        (
            "production pump TCP concurrent carrier",
            production_pump_tcp_concurrent,
        ),
    ] {
        let clock = Instant::now();
        check(ring, local, peer, index);
        eprintln!(
            "native peer {family} {name} PASS ms={}",
            clock.elapsed().as_millis()
        );
    }
}

#[test]
fn independent_peer_checksum_known_vector() {
    // RFC-style Internet checksum with an odd-length tail.
    assert_eq!(checksum(&[0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7]), 0x220d);
    assert_eq!(checksum(&[1, 2, 3]), 0xfbfd);
}

#[test]
fn independent_peer_dns_fixture_has_exact_question_and_answer() {
    let (query, answer) = dns_pair(0x1234);
    assert_eq!(
        query.as_slice(),
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07fixture\x07invalid\x00\x00\x01\x00\x01"
    );
    assert_eq!(
        answer.as_slice(),
        b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07fixture\x07invalid\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04\xc0\x00\x02\x63"
    );
    for (peer, local) in [
        (
            "192.0.2.2".parse::<IpAddr>().unwrap(),
            "192.0.2.1".parse::<IpAddr>().unwrap(),
        ),
        (
            "2001:db8:7468:6569::2".parse().unwrap(),
            "2001:db8:7468:6569::1".parse().unwrap(),
        ),
    ] {
        let reply = udp_reply(peer, local, 49126, &answer);
        let udp = segment(&reply, peer, local, 17).unwrap();
        assert_eq!(&udp[..4], &[0, 53, 0xbf, 0xe6]);
        assert_eq!(&udp[8..], answer.as_slice());
        assert_eq!(transport_checksum(peer, local, 17, udp), 0);
        assert!(segment(&reply, local, peer, 17).is_none());
    }
}
