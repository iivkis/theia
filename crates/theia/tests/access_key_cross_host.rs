//! Access-key cross-host E2E: real Linux (WSL2 VM) server -> native Windows client.
//! The dedicated CI job supplies a separate Linux kernel/network namespace,
//! real Linux server executable, trusted CA and a per-run 256-bit bearer.
//! This test is intentionally ignored outside that mandatory CI job.
#![cfg(windows)]

#[cfg(target_arch = "x86_64")]
#[path = "fixtures/native_wintun_peer.rs"]
mod native_wintun_peer;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::{
    fs,
    net::{SocketAddr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
use theia::{
    client_import,
    config::{self, ClientDocument, Config, IngressMode, Transport},
    invite::Invitation,
    tui_editor::Editor,
    Role,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout},
};

// Reuse the already compiled Windows harness for the native installer job.
// Loading the pinned real DLL resolves every production ABI symbol.
#[cfg(target_arch = "x86_64")]
#[test]
#[ignore = "requires verified installed Wintun on the disposable installer CI runner"]
fn installed_wintun_loads_native_abi_and_rejects_wrong_digest() {
    drop(load_installed_wintun());
}

#[cfg(target_arch = "x86_64")]
fn load_installed_wintun() -> theia::routing::wintun::Driver {
    assert_eq!(std::env::var("CI").as_deref(), Ok("true"));
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    let root = PathBuf::from(std::env::var_os("ProgramFiles").unwrap()).join("TheiaAntiDpi");
    assert!(!root.join("setup-pending").exists());
    let manifest = fs::read_to_string(root.join("install.toml")).unwrap();
    let pin = manifest
        .lines()
        .find_map(|line| {
            line.strip_prefix("dll_sha256 = \"")
                .and_then(|value| value.strip_suffix('"'))
        })
        .unwrap();
    assert_eq!(pin.len(), 64);
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&pin[i * 2..i * 2 + 2], 16).unwrap();
    }
    let path = root.join("wintun.dll");
    let mut wrong = digest;
    wrong[0] ^= 1;
    use theia::routing::wintun::Driver;
    // SAFETY: mandatory installer harness verified the pinned official
    // package signature and protected installation ACLs before invocation.
    assert!(unsafe { Driver::load_verified(&path, wrong) }.is_err());
    unsafe { Driver::load_verified(&path, digest) }.unwrap()
}

// This component smoke test deliberately does not activate the product
// owner, install WFP filters, default routes or DNS. The UDP exchange below
// uses only the newly created adapter and a reserved documentation subnet.
// Full Connect/Disconnect stays in the isolated guest.
#[cfg(target_arch = "x86_64")]
#[test]
#[ignore = "requires verified installed Wintun on the disposable installer CI runner"]
fn installed_wintun_native_adapter_and_ring_lifecycle() {
    use windows_sys::{
        core::GUID,
        Win32::{
            NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2},
            System::Com::CoCreateGuid,
        },
    };

    let driver = load_installed_wintun();
    let mut guid = GUID::default();
    assert_eq!(unsafe { CoCreateGuid(&mut guid) }, 0);
    let adapter = driver
        .create_adapter(guid)
        .expect("native Wintun adapter creation");
    let index = adapter.interface_index().expect("native adapter index");
    native_wintun_peer::exhaust_unsubmitted(&adapter);
    let mut ring = adapter
        .start()
        .expect("native Wintun session after saturated session cancellation");
    assert_eq!(ring.interface_index().unwrap(), index);
    // Independent OS readback while the actual adapter and ring are live.
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceIndex = index;
    assert_eq!(unsafe { GetIfEntry2(&mut row) }, 0);
    assert_eq!(row.InterfaceIndex, index);
    assert_eq!(row.InterfaceGuid.data1, guid.data1);
    assert_eq!(row.InterfaceGuid.data2, guid.data2);
    assert_eq!(row.InterfaceGuid.data3, guid.data3);
    assert_eq!(row.InterfaceGuid.data4, guid.data4);
    native_wintun_udp_roundtrip(&mut ring);
    native_wintun_ipv6_udp_roundtrip(&mut ring);
    // Ring::drop ends the session; Adapter::drop closes the native adapter.
    // The PowerShell parent independently verifies absence after the test.
    drop(ring);
}

// Independent test-only IPv4 UDP peer on the native ring. No public target,
// firewall exception, global capture or production guard bypass.
#[cfg(target_arch = "x86_64")]
fn native_wintun_udp_roundtrip(ring: &mut theia::routing::wintun::Ring) {
    use std::{
        net::{Ipv4Addr, UdpSocket},
        os::windows::io::AsRawSocket,
        ptr, thread,
        time::Instant,
    };
    use theia::routing::tun_stack::{PacketRing, MTU};
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::*,
        Networking::WinSock::{
            getsockopt, setsockopt, IpDadStatePreferred, IpDadStateTentative, IpPrefixOriginManual,
            IpSuffixOriginManual, NlroManual, AF_INET, IPPROTO_IP, IP_UNICAST_IF,
            MIB_IPPROTO_NETMGMT, SOCKADDR_INET,
        },
    };

    const LOCAL: [u8; 4] = [192, 0, 2, 1];
    const PEER: [u8; 4] = [192, 0, 2, 2];
    const PORT: u16 = 49123;
    const PAYLOAD: &[u8] = b"theia-native-ring-smoke";
    fn sockaddr(ip: [u8; 4]) -> SOCKADDR_INET {
        let mut addr = SOCKADDR_INET::default();
        let raw = unsafe {
            std::slice::from_raw_parts_mut((&mut addr as *mut SOCKADDR_INET).cast::<u8>(), 28)
        };
        raw[..2].copy_from_slice(&AF_INET.to_ne_bytes());
        raw[4..8].copy_from_slice(&ip);
        addr
    }
    fn ip4(addr: &SOCKADDR_INET) -> [u8; 4] {
        assert_eq!(unsafe { addr.si_family }, AF_INET);
        let raw =
            unsafe { std::slice::from_raw_parts((addr as *const SOCKADDR_INET).cast::<u8>(), 28) };
        raw[4..8].try_into().unwrap()
    }
    // A non-default route overlapping the fixture subnet is a conflict,
    // including an exact host route or a broader existing private route.
    let mut table = ptr::null_mut::<MIB_IPFORWARD_TABLE2>();
    assert_eq!(unsafe { GetIpForwardTable2(AF_INET, &mut table) }, 0);
    assert!(!table.is_null());
    struct Routes(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for Routes {
        fn drop(&mut self) {
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
    let table = Routes(table);
    let count = unsafe { (*table.0).NumEntries } as usize;
    assert!(count <= 65536);
    let rows = unsafe { ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>() };
    for i in 0..count {
        let prefix = unsafe { &(*rows.add(i)).DestinationPrefix };
        let n = prefix.PrefixLength;
        assert!(n <= 32);
        if n > 0 {
            let shift = 32 - n.min(30);
            assert_ne!(
                u32::from_be_bytes(ip4(&prefix.Prefix)) >> shift,
                u32::from_be_bytes(LOCAL) >> shift,
                "fixture subnet overlaps an existing route"
            );
        }
    }
    drop(table);

    // Only the new adapter receives this address. Windows creates its local
    // connected /30 route; no explicit route or gateway is installed.
    let index = ring.interface_index().unwrap();
    let mut addr = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe { InitializeUnicastIpAddressEntry(&mut addr) };
    addr.InterfaceIndex = index;
    addr.InterfaceLuid = *ring.luid();
    addr.Address = sockaddr(LOCAL);
    addr.PrefixOrigin = IpPrefixOriginManual;
    addr.SuffixOrigin = IpSuffixOriginManual;
    addr.OnLinkPrefixLength = 30;
    addr.ValidLifetime = u32::MAX;
    addr.PreferredLifetime = u32::MAX;
    addr.SkipAsSource = false;
    assert_eq!(unsafe { CreateUnicastIpAddressEntry(&addr) }, 0);
    struct OwnedAddress(MIB_UNICASTIPADDRESS_ROW, bool);
    impl Drop for OwnedAddress {
        fn drop(&mut self) {
            if self.1 {
                unsafe { DeleteUnicastIpAddressEntry(&self.0) };
            }
        }
    }
    let mut owned = OwnedAddress(addr, true);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut observed = owned.0;
        assert_eq!(unsafe { GetUnicastIpAddressEntry(&mut observed) }, 0);
        assert_eq!(observed.InterfaceIndex, index);
        assert_eq!(ip4(&observed.Address), LOCAL);
        assert_eq!(observed.OnLinkPrefixLength, 30);
        if observed.DadState == IpDadStatePreferred {
            break;
        }
        assert_eq!(observed.DadState, IpDadStateTentative);
        assert!(Instant::now() < deadline, "fixture address DAD timed out");
        thread::sleep(Duration::from_millis(50));
    }

    // Require a connected route and bind/pin the actual socket to the new
    // interface before sending. Refuse all fallback or default-route traffic.
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    assert_eq!(
        unsafe {
            GetBestRoute2(
                ring.luid(),
                index,
                &sockaddr(LOCAL),
                &sockaddr(PEER),
                0,
                &mut route,
                &mut source,
            )
        },
        0
    );
    assert_eq!(route.InterfaceIndex, index);
    assert_eq!(unsafe { route.InterfaceLuid.Value }, unsafe {
        ring.luid().Value
    });
    assert_eq!(route.DestinationPrefix.PrefixLength, 30);
    assert_eq!(ip4(&route.DestinationPrefix.Prefix), [192, 0, 2, 0]);
    assert_eq!(ip4(&route.NextHop), [0; 4]);
    assert_eq!(ip4(&source), LOCAL);

    let socket = UdpSocket::bind((Ipv4Addr::from(LOCAL), 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let raw = socket.as_raw_socket() as usize;
    let encoded = index.to_be();
    assert_eq!(
        unsafe {
            setsockopt(
                raw,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&encoded as *const u32).cast(),
                4,
            )
        },
        0
    );
    let mut actual = 0u32;
    let mut len = 4;
    assert_eq!(
        unsafe {
            getsockopt(
                raw,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&mut actual as *mut u32).cast(),
                &mut len,
            )
        },
        0
    );
    assert_eq!((actual, len), (index, 4));
    let local_port = socket.local_addr().unwrap().port();
    socket.connect((Ipv4Addr::from(PEER), PORT)).unwrap();
    assert_eq!(socket.send(PAYLOAD).unwrap(), PAYLOAD.len());

    // Observe the actual OS-produced packet from the ring, ignoring only
    // unrelated native background packets, with a bounded polling deadline.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut packet = [0u8; MTU];
    loop {
        if let Some(n) = ring.receive(&mut packet).unwrap() {
            if n >= 28
                && packet[0] >> 4 == 4
                && packet[9] == 17
                && packet[12..16] == LOCAL
                && packet[16..20] == PEER
            {
                let ihl = usize::from(packet[0] & 15) * 4;
                assert!(ihl >= 20 && n >= ihl + 8);
                assert_eq!(u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff, 0);
                assert_eq!(usize::from(u16::from_be_bytes([packet[2], packet[3]])), n);
                let udp = &packet[ihl..n];
                assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), local_port);
                assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), PORT);
                assert_eq!(usize::from(u16::from_be_bytes([udp[4], udp[5]])), udp.len());
                assert_eq!(&udp[8..], PAYLOAD);
                break;
            }
        }
        assert!(Instant::now() < deadline, "native ring did not receive UDP");
        thread::sleep(Duration::from_millis(5));
    }

    // Return a test-only IPv4 UDP datagram; checksum zero is permitted for
    // IPv4 UDP. The IPv4 header itself has a complete independent checksum.
    let mut reply = vec![0u8; 28 + PAYLOAD.len()];
    let total = reply.len() as u16;
    reply[0] = 0x45;
    reply[2..4].copy_from_slice(&total.to_be_bytes());
    reply[8] = 64;
    reply[9] = 17;
    reply[12..16].copy_from_slice(&PEER);
    reply[16..20].copy_from_slice(&LOCAL);
    let sum = reply[..20]
        .as_chunks::<2>()
        .0
        .iter()
        .fold(0u32, |acc, word| acc + u32::from(u16::from_be_bytes(*word)));
    let sum = (sum & 0xffff) + (sum >> 16);
    let checksum = !(((sum & 0xffff) + (sum >> 16)) as u16);
    reply[10..12].copy_from_slice(&checksum.to_be_bytes());
    reply[20..22].copy_from_slice(&PORT.to_be_bytes());
    reply[22..24].copy_from_slice(&local_port.to_be_bytes());
    reply[24..26].copy_from_slice(&(total - 20).to_be_bytes());
    reply[28..].copy_from_slice(PAYLOAD);
    assert!(ring.try_send(&reply).unwrap());
    let mut received = [0u8; 128];
    let n = socket.recv(&mut received).unwrap();
    assert_eq!(&received[..n], PAYLOAD);
    drop(socket);
    native_wintun_peer::exercise(
        ring,
        Ipv4Addr::from(LOCAL).into(),
        Ipv4Addr::from(PEER).into(),
    );
    assert_eq!(unsafe { DeleteUnicastIpAddressEntry(&owned.0) }, 0);
    owned.1 = false;
    eprintln!("native Wintun UDP roundtrip PASS");

    // Reproduce the host-prefix address and separate on-link subnet
    // route shape of the product, using only the isolated test subnet.
    // No default route or global capture is installed.
    // Read the Windows-generated route inventory independently of the
    // production classifier; never print an address on another adapter.
    addr.OnLinkPrefixLength = 32;
    assert_eq!(unsafe { CreateUnicastIpAddressEntry(&addr) }, 0);
    let mut host = OwnedAddress(addr, true);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut observed = host.0;
        assert_eq!(unsafe { GetUnicastIpAddressEntry(&mut observed) }, 0);
        assert_eq!(observed.InterfaceIndex, index);
        assert_eq!(ip4(&observed.Address), LOCAL);
        assert_eq!(observed.OnLinkPrefixLength, 32);
        if observed.DadState == IpDadStatePreferred {
            break;
        }
        assert_eq!(observed.DadState, IpDadStateTentative);
        assert!(
            Instant::now() < deadline,
            "host-prefix address DAD timed out"
        );
        thread::sleep(Duration::from_millis(50));
    }
    let mut subnet = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut subnet) };
    subnet.InterfaceLuid = *ring.luid();
    subnet.InterfaceIndex = index;
    subnet.DestinationPrefix.Prefix = sockaddr([192, 0, 2, 0]);
    subnet.DestinationPrefix.PrefixLength = 30;
    subnet.SitePrefixLength = 30;
    subnet.NextHop = sockaddr([0; 4]);
    subnet.ValidLifetime = u32::MAX;
    subnet.PreferredLifetime = u32::MAX;
    subnet.Metric = 0;
    subnet.Protocol = MIB_IPPROTO_NETMGMT;
    subnet.Publish = false;
    subnet.AutoconfigureAddress = false;
    subnet.Loopback = false;
    subnet.Origin = NlroManual;
    subnet.Immortal = true;
    assert_eq!(unsafe { CreateIpForwardEntry2(&subnet) }, 0);
    struct OwnedRoute(MIB_IPFORWARD_ROW2, bool);
    impl Drop for OwnedRoute {
        fn drop(&mut self) {
            if self.1 {
                unsafe { DeleteIpForwardEntry2(&self.0) };
            }
        }
    }
    let mut owned_route = OwnedRoute(subnet, true);
    let mut observed = subnet;
    assert_eq!(unsafe { GetIpForwardEntry2(&mut observed) }, 0);
    assert_eq!(observed.InterfaceIndex, index);
    assert_eq!(ip4(&observed.DestinationPrefix.Prefix), [192, 0, 2, 0]);
    assert_eq!(observed.DestinationPrefix.PrefixLength, 30);
    assert_eq!(observed.Protocol, MIB_IPPROTO_NETMGMT);
    assert_eq!(ip4(&observed.NextHop), [0; 4]);

    let mut table = ptr::null_mut::<MIB_IPFORWARD_TABLE2>();
    assert_eq!(unsafe { GetIpForwardTable2(AF_INET, &mut table) }, 0);
    assert!(!table.is_null());
    let table = Routes(table);
    let count = unsafe { (*table.0).NumEntries } as usize;
    assert!(count <= 65536);
    let rows = unsafe { ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>() };
    let mut host_route_seen = false;
    for i in 0..count {
        let row = unsafe { &*rows.add(i) };
        if unsafe { row.InterfaceLuid.Value != ring.luid().Value } {
            continue;
        }
        assert_eq!(row.InterfaceIndex, index);
        let prefix = row.DestinationPrefix.PrefixLength;
        assert!(
            (1..=32).contains(&prefix),
            "unexpected fixture default route"
        );
        let ip = ip4(&row.DestinationPrefix.Prefix);
        let class = if ip == LOCAL {
            "fixture"
        } else if ip == [192, 0, 2, 3] {
            "directed_broadcast"
        } else if ip == [192, 0, 2, 0] {
            "fixture_subnet"
        } else if ip == [255; 4] {
            "broadcast"
        } else if Ipv4Addr::from(ip).is_multicast() {
            "multicast"
        } else if Ipv4Addr::from(ip).is_link_local() {
            "link_local"
        } else if ip == [0; 4] {
            "unspecified"
        } else {
            "other"
        };
        let next = unsafe {
            std::slice::from_raw_parts((&row.NextHop as *const SOCKADDR_INET).cast::<u8>(), 28)
        };
        let zero = next.iter().all(|byte| *byte == 0);
        let typed_zero = unsafe { row.NextHop.si_family } == AF_INET && next[2..8] == [0; 6];
        eprintln!(
            "native host-prefix route: class={class} prefix={prefix} protocol={} origin={} next_family={} on_link={} publish={} loopback={}",
            row.Protocol, row.Origin, unsafe { row.NextHop.si_family },
            zero || typed_zero, row.Publish, row.Loopback
        );
        if ip == LOCAL && prefix == 32 {
            assert!(zero || typed_zero);
            assert!(!row.Publish);
            host_route_seen = true;
        }
    }
    assert!(host_route_seen, "native host-prefix route missing");
    drop(table);
    assert_eq!(unsafe { DeleteIpForwardEntry2(&owned_route.0) }, 0);
    owned_route.1 = false;
    assert_eq!(unsafe { DeleteUnicastIpAddressEntry(&host.0) }, 0);
    host.1 = false;
    eprintln!("native Wintun host-prefix inventory PASS");
}

// Exercise the real Windows IPv6 path on the same disposable adapter.
// The independent ring peer uses a documentation prefix and never dials
// a physical network. Unlike IPv4, IPv6 UDP requires a pseudoheader checksum.
#[cfg(target_arch = "x86_64")]
fn native_wintun_ipv6_udp_roundtrip(ring: &mut theia::routing::wintun::Ring) {
    use std::{
        net::{Ipv6Addr, UdpSocket},
        os::windows::io::AsRawSocket,
        ptr, thread,
        time::Instant,
    };
    use theia::routing::tun_stack::{PacketRing, MTU};
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::*,
        Networking::WinSock::{
            getsockopt, setsockopt, IpDadStatePreferred, IpDadStateTentative, IpPrefixOriginManual,
            IpSuffixOriginManual, AF_INET6, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKADDR_INET,
        },
    };

    let local = Ipv6Addr::new(0x2001, 0xdb8, 0x7468, 0x6569, 0, 0, 0, 1).octets();
    let peer = Ipv6Addr::new(0x2001, 0xdb8, 0x7468, 0x6569, 0, 0, 0, 2).octets();
    let mut network = local;
    network[15] = 0;
    const PORT: u16 = 49124;

    fn sockaddr(ip: [u8; 16]) -> SOCKADDR_INET {
        let mut addr = SOCKADDR_INET::default();
        let raw = unsafe {
            std::slice::from_raw_parts_mut((&mut addr as *mut SOCKADDR_INET).cast::<u8>(), 28)
        };
        raw[..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        raw[8..24].copy_from_slice(&ip);
        addr
    }
    fn ip6(addr: &SOCKADDR_INET) -> [u8; 16] {
        assert_eq!(unsafe { addr.si_family }, AF_INET6);
        let raw =
            unsafe { std::slice::from_raw_parts((addr as *const SOCKADDR_INET).cast::<u8>(), 28) };
        raw[8..24].try_into().unwrap()
    }
    struct Routes(*mut MIB_IPFORWARD_TABLE2);
    impl Drop for Routes {
        fn drop(&mut self) {
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
    let mut table = ptr::null_mut::<MIB_IPFORWARD_TABLE2>();
    assert_eq!(unsafe { GetIpForwardTable2(AF_INET6, &mut table) }, 0);
    assert!(!table.is_null());
    let table = Routes(table);
    let count = unsafe { (*table.0).NumEntries } as usize;
    assert!(count <= 65536);
    let rows = unsafe { ptr::addr_of!((*table.0).Table).cast::<MIB_IPFORWARD_ROW2>() };
    for i in 0..count {
        let prefix = unsafe { &(*rows.add(i)).DestinationPrefix };
        let n = prefix.PrefixLength;
        assert!(n <= 128);
        if n > 0 {
            let shift = 128 - n.min(126);
            assert_ne!(
                u128::from_be_bytes(ip6(&prefix.Prefix)) >> shift,
                u128::from_be_bytes(local) >> shift,
                "IPv6 fixture subnet overlaps an existing route"
            );
        }
    }
    drop(table);

    let index = ring.interface_index().unwrap();
    let mut addr = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe { InitializeUnicastIpAddressEntry(&mut addr) };
    addr.InterfaceIndex = index;
    addr.InterfaceLuid = *ring.luid();
    addr.Address = sockaddr(local);
    addr.PrefixOrigin = IpPrefixOriginManual;
    addr.SuffixOrigin = IpSuffixOriginManual;
    addr.OnLinkPrefixLength = 126;
    addr.ValidLifetime = u32::MAX;
    addr.PreferredLifetime = u32::MAX;
    addr.SkipAsSource = false;
    assert_eq!(unsafe { CreateUnicastIpAddressEntry(&addr) }, 0);
    struct OwnedAddress(MIB_UNICASTIPADDRESS_ROW, bool);
    impl Drop for OwnedAddress {
        fn drop(&mut self) {
            if self.1 {
                unsafe { DeleteUnicastIpAddressEntry(&self.0) };
            }
        }
    }
    let mut owned = OwnedAddress(addr, true);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut observed = owned.0;
        assert_eq!(unsafe { GetUnicastIpAddressEntry(&mut observed) }, 0);
        assert_eq!(observed.InterfaceIndex, index);
        assert_eq!(ip6(&observed.Address), local);
        assert_eq!(observed.OnLinkPrefixLength, 126);
        if observed.DadState == IpDadStatePreferred {
            break;
        }
        assert_eq!(observed.DadState, IpDadStateTentative);
        assert!(Instant::now() < deadline, "IPv6 fixture DAD timed out");
        thread::sleep(Duration::from_millis(50));
    }
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    assert_eq!(
        unsafe {
            GetBestRoute2(
                ring.luid(),
                index,
                &sockaddr(local),
                &sockaddr(peer),
                0,
                &mut route,
                &mut source,
            )
        },
        0
    );
    assert_eq!(route.InterfaceIndex, index);
    assert_eq!(unsafe { route.InterfaceLuid.Value }, unsafe {
        ring.luid().Value
    });
    assert_eq!(route.DestinationPrefix.PrefixLength, 126);
    assert_eq!(ip6(&route.DestinationPrefix.Prefix), network);
    assert_eq!(ip6(&route.NextHop), [0; 16]);
    assert_eq!(ip6(&source), local);

    let socket = UdpSocket::bind((Ipv6Addr::from(local), 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let raw = socket.as_raw_socket() as usize;
    // IPV6_UNICAST_IF uses host byte order (unlike the IPv4 setter).
    assert_eq!(
        unsafe {
            setsockopt(
                raw,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                (&index as *const u32).cast(),
                4,
            )
        },
        0
    );
    let mut actual = 0u32;
    let mut len = 4;
    assert_eq!(
        unsafe {
            getsockopt(
                raw,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                (&mut actual as *mut u32).cast(),
                &mut len,
            )
        },
        0
    );
    assert_eq!((actual, len), (index, 4));
    let local_port = socket.local_addr().unwrap().port();
    socket.connect((Ipv6Addr::from(peer), PORT)).unwrap();

    // Independent checksum oracle, including odd-length data and carry.
    fn udp_checksum(src: &[u8; 16], dst: &[u8; 16], udp: &[u8]) -> u16 {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(src);
        bytes.extend_from_slice(dst);
        bytes.extend_from_slice(&(udp.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, 17]);
        bytes.extend_from_slice(udp);
        if bytes.len() % 2 != 0 {
            bytes.push(0);
        }
        let mut sum = bytes.as_chunks::<2>().0.iter().fold(0u32, |acc, word| {
            acc + u32::from(u16::from_be_bytes([word[0], word[1]]))
        });
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
    for payload in [vec![0x31], vec![0x5a; 31], vec![0xa7; 1200]] {
        assert_eq!(socket.send(&payload).unwrap(), payload.len());
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut packet = [0u8; MTU];
        loop {
            if let Some(n) = ring.receive(&mut packet).unwrap() {
                if n >= 48
                    && packet[0] >> 4 == 6
                    && packet[6] == 17
                    && packet[8..24] == local
                    && packet[24..40] == peer
                {
                    assert_eq!(
                        usize::from(u16::from_be_bytes([packet[4], packet[5]])),
                        n - 40
                    );
                    let udp = &packet[40..n];
                    assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), local_port);
                    assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), PORT);
                    assert_eq!(usize::from(u16::from_be_bytes([udp[4], udp[5]])), udp.len());
                    assert_eq!(&udp[8..], payload.as_slice());
                    break;
                }
            }
            assert!(
                Instant::now() < deadline,
                "native ring did not receive IPv6 UDP"
            );
            thread::sleep(Duration::from_millis(5));
        }
        let udp_len = (8 + payload.len()) as u16;
        let mut reply = vec![0u8; 40 + usize::from(udp_len)];
        reply[0] = 0x60;
        reply[4..6].copy_from_slice(&udp_len.to_be_bytes());
        reply[6] = 17;
        reply[7] = 64;
        reply[8..24].copy_from_slice(&peer);
        reply[24..40].copy_from_slice(&local);
        reply[40..42].copy_from_slice(&PORT.to_be_bytes());
        reply[42..44].copy_from_slice(&local_port.to_be_bytes());
        reply[44..46].copy_from_slice(&udp_len.to_be_bytes());
        reply[48..].copy_from_slice(&payload);
        let checksum = udp_checksum(&peer, &local, &reply[40..]);
        let checksum = if checksum == 0 { u16::MAX } else { checksum };
        reply[46..48].copy_from_slice(&checksum.to_be_bytes());
        assert_eq!(udp_checksum(&peer, &local, &reply[40..]), 0);
        assert!(ring.try_send(&reply).unwrap());
        let mut received = [0u8; 1280];
        let n = socket.recv(&mut received).unwrap();
        assert_eq!(&received[..n], payload.as_slice());
    }
    drop(socket);
    native_wintun_peer::exercise(
        ring,
        Ipv6Addr::from(local).into(),
        Ipv6Addr::from(peer).into(),
    );
    assert_eq!(unsafe { DeleteUnicastIpAddressEntry(&owned.0) }, 0);
    owned.1 = false;
    eprintln!("native Wintun IPv6 UDP roundtrip PASS");
}

// Independent native SCM oracle: query the kernel-returned owner, group
// and ACL directly, not the production installation verifier or sc sdshow.
#[cfg(target_arch = "x86_64")]
#[test]
#[ignore = "requires installed owner on the disposable installer CI runner"]
fn installed_owner_has_exact_native_security_descriptor() {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Security::{
            GetAce, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
            GetSecurityDescriptorGroup, GetSecurityDescriptorOwner, IsWellKnownSid,
            WinBuiltinAdministratorsSid, WinLocalSystemSid, ACCESS_ALLOWED_ACE, ACL,
        },
        Storage::FileSystem::READ_CONTROL,
        System::Services::*,
    };

    assert_eq!(std::env::var("CI").as_deref(), Ok("true"));
    assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    assert_eq!(
        std::env::var("RUNNER_ENVIRONMENT").as_deref(),
        Ok("github-hosted")
    );
    struct Handle(SC_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseServiceHandle(self.0) };
        }
    }
    let manager = Handle(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) });
    assert!(!manager.0.is_null());
    let name: Vec<u16> = "TheiaAntiDpiOwner".encode_utf16().chain([0]).collect();
    let service = Handle(unsafe { OpenServiceW(manager.0, name.as_ptr(), READ_CONTROL) });
    assert!(!service.0.is_null());

    let mut buffer = [0u64; 1024];
    let mut needed = 0;
    let sd = buffer.as_mut_ptr().cast();
    unsafe {
        // OWNER | GROUP | DACL, in bytes, not machine words.
        assert_ne!(
            QueryServiceObjectSecurity(service.0, 7, sd, 8192, &mut needed),
            0
        );
        let mut owner = null_mut();
        let mut group = null_mut();
        let mut acl: *mut ACL = null_mut();
        let (mut present, mut defaulted) = (0, 0);
        assert_ne!(
            GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted),
            0
        );
        assert_ne!(
            GetSecurityDescriptorGroup(sd, &mut group, &mut defaulted),
            0
        );
        assert!(!owner.is_null() && !group.is_null());
        assert_ne!(
            IsWellKnownSid(owner, WinBuiltinAdministratorsSid),
            0,
            "SCM owner"
        );
        assert_ne!(
            IsWellKnownSid(group, WinBuiltinAdministratorsSid),
            0,
            "SCM group"
        );
        assert_ne!(
            GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted),
            0
        );
        assert!(present != 0 && !acl.is_null());
        let (mut control, mut revision) = (0, 0);
        assert_ne!(
            GetSecurityDescriptorControl(sd, &mut control, &mut revision),
            0
        );
        assert_ne!(control & 0x1000, 0, "protected DACL");
        assert_eq!((*acl).AceCount, 2);
        let mut principals = Vec::new();
        for index in 0..2 {
            let mut raw = null_mut();
            assert_ne!(GetAce(acl, index, &mut raw), 0);
            assert!(!raw.is_null());
            let ace = &*raw.cast::<ACCESS_ALLOWED_ACE>();
            assert_eq!(ace.Header.AceType, 0);
            assert_eq!(ace.Header.AceFlags, 0);
            assert_eq!(ace.Mask, 0x000f01ff);
            let sid = std::ptr::addr_of!(ace.SidStart).cast_mut().cast();
            if IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 {
                principals.push("BA");
            } else {
                assert_ne!(IsWellKnownSid(sid, WinLocalSystemSid), 0);
                principals.push("SY");
            }
        }
        principals.sort_unstable();
        assert_eq!(principals, ["BA", "SY"]);
    }
}

struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn reserve_address() -> (TcpListener, SocketAddr) {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    (socket, address)
}

async fn await_client(address: SocketAddr, client: &mut Running) {
    timeout(Duration::from_secs(12), async {
        loop {
            assert!(
                client.0.try_wait().unwrap().is_none(),
                "native Windows client exited before binding"
            );
            if TcpStream::connect(address).await.is_ok() {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("Windows local proxy startup deadline");
}

async fn response_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        assert!(bytes.len() < 8192, "unbounded HTTP response");
        bytes.push(stream.read_u8().await.expect("HTTP response must arrive"));
    }
    bytes
}

async fn http_connect(proxy: SocketAddr, origin: u16, successful: bool) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let request =
        format!("CONNECT 127.0.0.1:{origin} HTTP/1.1\r\nHost: 127.0.0.1:{origin}\r\n\r\n");
    stream.write_all(request.as_bytes()).await.unwrap();
    let reply = response_head(&mut stream).await;
    if !successful {
        assert!(
            !reply.starts_with(b"HTTP/1.1 200"),
            "unauthorized/invalid TLS tunnel must not return CONNECT 200"
        );
        return;
    }
    assert_eq!(reply, b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let payload = vec![0x5a; 128 * 1024];
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(
        echoed,
        [b"linux-tcp-origin:".as_slice(), payload.as_slice()].concat(),
        "cross-OS HTTP CONNECT response did not come from the Linux application"
    );
}

async fn socks5_connect(proxy: SocketAddr, origin: u16, successful: bool) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    stream.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&origin.to_be_bytes());
    stream.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await.unwrap();
    if !successful {
        assert_ne!(reply[1], 0, "unauthorized SOCKS5 tunnel must be denied");
        return;
    }
    assert_eq!(reply[0..2], [5, 0]);
    let payload = vec![0xa5; 128 * 1024];
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(
        echoed,
        [b"linux-tcp-origin:".as_slice(), payload.as_slice()].concat(),
        "cross-OS SOCKS5 response did not come from the Linux application"
    );
}

// Exercise the real Windows SOCKS5 UDP ingress and the independent Linux
// application using the already authenticated XHTTP profile. The TCP control
// stream owns this association; do not bypass the production UDP relay.
async fn socks5_udp(proxy: SocketAddr, origin: u16) {
    let mut control = TcpStream::connect(proxy).await.unwrap();
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut associate = vec![5, 3, 0, 1, 127, 0, 0, 1];
    associate.extend_from_slice(&socket.local_addr().unwrap().port().to_be_bytes());
    control.write_all(&associate).await.unwrap();
    let mut reply = [0; 10];
    control.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    assert_ne!(port, 0);
    let relay = SocketAddr::from(([127, 0, 0, 1], port));
    let mut header = vec![0, 0, 0, 1, 127, 0, 0, 1];
    header.extend_from_slice(&origin.to_be_bytes());
    // A zero-length first datagram must establish the same association
    // and be delivered as data, not treated as EOF or a missing packet.
    for payload in [
        b"".as_slice(),
        b"native-cross-host-udp-first".as_slice(),
        b"".as_slice(),
        b"native-cross-host-udp-last".as_slice(),
    ] {
        let request = [header.as_slice(), payload].concat();
        assert_eq!(
            socket.send_to(&request, relay).await.unwrap(),
            request.len()
        );
        let mut response = [0; 2048];
        let (size, source) = timeout(Duration::from_secs(8), socket.recv_from(&mut response))
            .await
            .expect("cross-OS UDP reply deadline")
            .unwrap();
        assert_eq!(source, relay);
        let expected = [header.as_slice(), b"linux-udp-origin:".as_slice(), payload].concat();
        assert_eq!(&response[..size], expected.as_slice());
    }
    control.shutdown().await.unwrap();
}

struct CrossOsFixture<'a> {
    source: &'a Config,
    endpoint: &'a str,
    token: &'a [u8; 32],
    ca: &'a Path,
    origin: u16,
}

async fn client_scenario(
    fixture: &CrossOsFixture<'_>,
    transport: Transport,
    invalid_token: bool,
    invalid_ca: bool,
) {
    let source = fixture.source;
    let endpoint = fixture.endpoint;
    let token = fixture.token;
    let ca = fixture.ca;
    let origin = fixture.origin;
    let label = format!(
        "{}-{}-{}",
        match transport {
            Transport::H2 => "h2",
            Transport::H3 => "h3",
            Transport::Auto => panic!("explicit H2/H3 required"),
        },
        invalid_token,
        invalid_ca
    );
    let dir = Directory(std::env::temp_dir().join(format!(
        "theia-access-key-cross-os-{}-{label}",
        std::process::id()
    )));
    fs::create_dir(&dir.0).unwrap();
    let config_path = dir.0.join("client.toml");
    fs::write(&config_path, include_str!("../../../examples/client.toml")).unwrap();

    // The invitation is issued by production code from the running Linux
    // server's exact grant/digest model, never synthesized from test metadata.
    let mut issued = Invitation::issued_from_server(source, "cross", "cross-user", token).unwrap();
    issued.endpoint = endpoint.to_owned();
    issued.transport = transport;
    let confidential_uri = zeroize::Zeroizing::new(issued.encode().unwrap());
    let invitation = client_import::read_source(&confidential_uri).unwrap();
    assert!(invitation.has_token());
    assert!(!format!("{invitation:?}").contains(&URL_SAFE_NO_PAD.encode(token)));

    let mut editor = Editor::load(Role::Client, &config_path).unwrap();
    let ca_ref = format!("file:{}", ca.display());
    if invalid_token {
        let mut public = Invitation::public_from_server(source, "cross").unwrap();
        public.endpoint = endpoint.to_owned();
        public.transport = transport;
        let link = public.encode().unwrap();
        let decoded = client_import::read_source(&link).unwrap();
        assert!(!decoded.has_token());
        let missing = editor.import_invitation(&decoded, Some(&ca_ref), None);
        assert!(missing.is_err());
        editor
            .import_invitation(
                &decoded,
                Some(&ca_ref),
                Some("env:THEIA_ACCESS_KEY_XHOST_WRONG_TOKEN"),
            )
            .unwrap();
    } else {
        editor.import_invitation(&invitation, None, None).unwrap();
    }
    assert!(
        editor
            .import_invitation(&invitation, Some(&ca_ref), None)
            .is_err(),
        "duplicate profile ID must be rejected"
    );
    let Config::Client(mut client_doc) = config::read_file(&config_path).unwrap() else {
        panic!("import must write a client TOML");
    };
    assert_eq!(client_doc.client.profiles.len(), 2);
    assert_eq!(client_doc.client.active_profile, "home");
    let imported = &client_doc.client.profiles[1];
    assert_eq!(imported.transport, transport);
    if invalid_token {
        assert_eq!(
            imported.auth_token,
            "env:THEIA_ACCESS_KEY_XHOST_WRONG_TOKEN"
        );
    } else {
        assert!(imported.auth_token.starts_with("file:"));
        assert_eq!(imported.tls_ca, invitation.trust_reference());
    }
    assert_eq!(client_doc.client.ingress_mode, IngressMode::SystemProxy);
    assert_ne!(client_doc.client.profiles[0].direct_dpi, Some(true));
    assert!(!fs::read_to_string(&config_path)
        .unwrap()
        .contains(&URL_SAFE_NO_PAD.encode(token)));

    client_doc.client.active_profile = invitation.id.clone();
    if invalid_ca {
        use sha2::{Digest, Sha256};
        let wrong_ca = std::env::var("THEIA_ACCESS_KEY_XHOST_WRONG_CA").unwrap();
        let pem = fs::read(wrong_ca).unwrap();
        let cert = rustls_pemfile::certs(&mut std::io::BufReader::new(pem.as_slice()))
            .next()
            .unwrap()
            .unwrap();
        client_doc.client.profiles[1].tls_ca =
            Some(format!("anchor-sha256:{:x}", Sha256::digest(cert.as_ref())));
    }
    let successful = !invalid_token && !invalid_ca;
    run_client(&config_path, client_doc, origin, successful).await;
    if invalid_token {
        // The failed client is now stopped. Use the same saved profile,
        // not a new import or a manual overwrite of its auth reference.
        let mut editor = Editor::load(Role::Client, &config_path).unwrap();
        let before = config::read_file(&config_path).unwrap();
        editor.refresh_credential(&invitation).unwrap();
        let after = config::read_file(&config_path).unwrap();
        let Config::Client(mut expected) = before else {
            panic!("client");
        };
        let Config::Client(updated) = after else {
            panic!("client");
        };
        assert_eq!(
            expected.client.profiles[1].auth_token,
            "env:THEIA_ACCESS_KEY_XHOST_WRONG_TOKEN"
        );
        let new_ref = &updated.client.profiles[1].auth_token;
        let new_file = Path::new(new_ref.strip_prefix("file:").unwrap());
        let bytes = zeroize::Zeroizing::new(fs::read_to_string(new_file).unwrap());
        assert!(bytes.as_str() == URL_SAFE_NO_PAD.encode(token));
        expected.client.profiles[1].auth_token = new_ref.clone();
        assert_eq!(updated, expected);
        run_client(&config_path, updated, origin, true).await;
    }
}

// The Linux fixture key never crosses to Windows. Construct a public
// invitation from independently transferred public trust material and
// provision the known per-run bearer via an explicit env reference.
async fn explicit_xhttp_client_scenario(
    fixture: &CrossOsFixture<'_>,
    transport: Transport,
    stream_up: bool,
) {
    let endpoint = fixture.endpoint.parse::<SocketAddr>().unwrap();
    let wrong_ca = std::env::var("THEIA_ACCESS_KEY_XHOST_WRONG_CA").unwrap();

    let dir = Directory(std::env::temp_dir().join(format!(
        "theia-reality-cross-os-{}-{transport:?}-{stream_up}",
        std::process::id()
    )));
    fs::create_dir(&dir.0).unwrap();
    let config_path = dir.0.join("client.toml");
    let source = include_str!("../../../examples/client.toml");
    fs::write(&config_path, source).unwrap();
    let Config::Client(doc) = config::parse(source).unwrap() else {
        panic!("client fixture");
    };
    let mut profile = doc.client.profiles[0].clone();
    profile.id = if stream_up {
        "cross-split"
    } else {
        "cross-one"
    }
    .into();
    profile.server = endpoint.to_string();
    profile.server_name = "localhost".into();
    profile.transport = transport;
    profile.xhttp_mode = Some(if stream_up {
        config::XhttpMode::StreamUp
    } else {
        config::XhttpMode::StreamOne
    });
    let uri = Invitation::public_from_profile(&profile)
        .unwrap()
        .encode()
        .unwrap();
    let invitation = client_import::read_source(&uri).unwrap();
    assert_eq!(invitation.security_mode(), profile.security_mode);
    assert!(!invitation.has_token());

    let mut editor = Editor::load(Role::Client, &config_path).unwrap();
    let ca = format!("file:{}", fixture.ca.display());
    editor
        .import_invitation(
            &invitation,
            Some(&ca),
            Some("env:THEIA_REALITY_XHOST_TOKEN"),
        )
        .unwrap();
    let Config::Client(mut imported) = config::read_file(&config_path).unwrap() else {
        panic!("imported client");
    };
    assert_eq!(imported.client.active_profile, "home");
    assert_eq!(
        imported.client.profiles[1].security_mode,
        profile.security_mode
    );
    assert_eq!(imported.client.profiles[1].transport, transport);
    imported.client.active_profile = profile.id;
    run_client(&config_path, imported.clone(), fixture.origin, true).await;

    let mut invalid = imported.clone();
    invalid.client.profiles[1].tls_ca = Some(format!("file:{wrong_ca}"));
    run_client(&config_path, invalid, fixture.origin, false).await;
    // A valid CA and bearer must not authorize an unknown inbound route.
    imported.client.profiles[1].path_prefix = Some("/v1/incorrect-cross-host".into());
    run_client(&config_path, imported, fixture.origin, false).await;
}

async fn reality_client_scenario(
    uri: &str,
    fingerprint: [u8; 32],
    transport: Transport,
    origin: u16,
) {
    use theia::{
        descriptor::ClientPolicy,
        reality_bootstrap::{self, EnrollmentMaterial, ImportApproval},
        reality_config::{self, ClientRequest, Request},
        security_profile::SecurityMode,
    };
    let now = theia::reference_health::unix_now().unwrap();
    let dir = Directory(std::env::temp_dir().join(format!(
        "theia-authenticated-reality-cross-os-{}-{transport:?}",
        std::process::id()
    )));
    fs::create_dir(&dir.0).unwrap();
    let config_path = dir.0.join("client.toml");
    let enrollment = dir.0.join("enrollment.toml");
    let trust = dir.0.join("trust.toml");
    let absent_admission = dir.0.join("not-supplied");
    let original = include_str!("../../../examples/client.toml");
    fs::write(&config_path, original).unwrap();

    let invitation = reality_bootstrap::Invitation::decode(uri, now).unwrap();
    assert!(invitation.has_token());
    assert_eq!(invitation.fingerprint(), fingerprint);
    let approval = ImportApproval {
        document_sha256: reality_bootstrap::digest(uri),
        identity_sha256: fingerprint,
    };
    let material = EnrollmentMaterial {
        admission_path: &absent_admission,
        expected_admission: None,
        external_token: None,
    };
    let policy = ClientPolicy {
        transport,
        xhttp_mode: config::XhttpMode::Auto,
    };
    for bad in [
        ImportApproval {
            identity_sha256: [0; 32],
            ..approval
        },
        ImportApproval {
            document_sha256: [0; 32],
            ..approval
        },
    ] {
        assert!(
            reality_bootstrap::import(uri, bad, &enrollment, &trust, material, policy, now)
                .is_err()
        );
        assert!(!enrollment.exists() && !trust.exists());
        assert_eq!(fs::read_to_string(&config_path).unwrap(), original);
    }
    reality_bootstrap::import(uri, approval, &enrollment, &trust, material, policy, now).unwrap();
    assert!(
        !absent_admission.exists(),
        "self-contained key required external material"
    );
    let request = Request::Client(ClientRequest {
        enrollment,
        identity_sha256: fingerprint,
        id: "cross-reality".into(),
    });
    let review = reality_config::prepare(&config_path, &request, now).unwrap();
    assert_eq!(fs::read_to_string(&config_path).unwrap(), original);
    assert!(reality_config::apply(&config_path, &request, [0; 32], now).is_err());
    assert_eq!(fs::read_to_string(&config_path).unwrap(), original);
    reality_config::apply(&config_path, &request, review.approval_sha256(), now).unwrap();

    let Config::Client(mut doc) = config::read_file(&config_path).unwrap() else {
        panic!("registered client");
    };
    assert_eq!(doc.client.active_profile, "home");
    let imported = &doc.client.profiles[1];
    assert_eq!(imported.id, "cross-reality");
    assert_eq!(imported.security_mode, SecurityMode::SmartReality);
    assert_eq!(imported.transport, transport);
    assert!(imported.tls_ca.is_none() && imported.reality_profile.is_some());
    assert!(imported.auth_token.starts_with("file:"));
    assert!(reality_config::validate_client(imported, now).is_ok());
    let mut invalid = imported.clone();
    invalid.transport = if transport == Transport::H2 {
        Transport::H3
    } else {
        Transport::H2
    };
    assert!(reality_config::validate_client(&invalid, now).is_err());
    let credential = PathBuf::from(imported.auth_token.strip_prefix("file:").unwrap());
    assert!(!fs::read_to_string(&config_path).unwrap().contains(uri));

    // Registration is local only. Start the actual selected native client
    // explicitly, and use the independent Linux TCP/UDP application oracle.
    doc.client.active_profile = "cross-reality".into();
    run_client(&config_path, doc.clone(), origin, true).await;
    if transport == Transport::H2 {
        // A separate refusal on the disposable imported credential must
        // not expose a successful local listener after changing the bearer.
        fs::write(credential, URL_SAFE_NO_PAD.encode([0x99; 32])).unwrap();
        run_client(&config_path, doc, origin, false).await;
    }
    eprintln!("REALITY_CROSS_HOST_{transport:?}_PASS");
}

async fn run_client(
    config_path: &Path,
    mut client_doc: ClientDocument,
    origin: u16,
    successful: bool,
) {
    let (http_socket, http) = reserve_address();
    let (socks_socket, socks) = reserve_address();
    client_doc.client.proxy.http_listen = http.to_string();
    client_doc.client.proxy.socks5_listen = socks.to_string();
    config::atomic_write(config_path, &Config::Client(client_doc)).unwrap();
    drop(http_socket);
    drop(socks_socket);

    let client_bin = std::env::var_os("THEIA_ACCESS_KEY_CLIENT_BIN")
        .expect("CI must supply its compiled native Windows client");
    let mut process = Running(
        Command::new(client_bin)
            .args(["client", "run", "--config"])
            .arg(config_path)
            .env_remove("THEIA_AUTH_TOKEN")
            .env(
                "THEIA_REALITY_XHOST_TOKEN",
                std::env::var("THEIA_ACCESS_KEY_XHOST_TOKEN").unwrap(),
            )
            .env(
                "THEIA_ACCESS_KEY_XHOST_WRONG_TOKEN",
                URL_SAFE_NO_PAD.encode([0x99; 32]),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    if !successful {
        // Mandatory authenticated routing preflight now rejects wrong CA or
        // bearer before either listener is exposed.
        timeout(Duration::from_secs(15), async {
            loop {
                assert!(TcpStream::connect(http).await.is_err());
                assert!(TcpStream::connect(socks).await.is_err());
                if let Some(status) = process.0.try_wait().unwrap() {
                    assert!(!status.success());
                    break;
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("invalid client must fail closed before binding");
        return;
    }
    await_client(http, &mut process).await;
    await_client(socks, &mut process).await;
    http_connect(http, origin, successful).await;
    socks5_connect(socks, origin, successful).await;
    socks5_udp(socks, origin).await;
    // The identical domain rule selects the native Windows listener rather
    // than the Linux VM origin. The distinctive reply proves the local dial.
    let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    let listener = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.unwrap();
        stream.write_all(b"native-client-origin").await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let mut direct = TcpStream::connect(http).await.unwrap();
    direct
        .write_all(
            format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    assert_eq!(
        response_head(&mut direct).await,
        b"HTTP/1.1 200 Connection Established\r\n\r\n"
    );
    let mut result = Vec::new();
    direct.read_to_end(&mut result).await.unwrap();
    assert_eq!(result, b"native-client-origin");
    listener.await.unwrap();
    let mut blocked = TcpStream::connect(http).await.unwrap();
    blocked
        .write_all(
            format!(
                "CONNECT blocked.invalid:{port} HTTP/1.1\r\nHost: blocked.invalid:{port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    assert!(!response_head(&mut blocked)
        .await
        .starts_with(b"HTTP/1.1 200"));
    assert!(process.0.try_wait().unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "required by the dedicated native Windows + Linux VM cross-OS CI job"]
async fn linux_server_windows_client_access_key_h2_h3_open_ok() {
    timeout(Duration::from_secs(240), async {
        assert_eq!(std::env::var("THEIA_ACCESS_KEY_XHOST_RUN").unwrap(), "yes");
        // The guest issued this confidential key through its registered
        // production command. stdin is a private bounded pipe, not argv,
        // an artifact, a log, or a separately supplied credential file.
        use std::io::Read as _;
        let mut secret = zeroize::Zeroizing::new(Vec::new());
        std::io::stdin()
            .take((theia::reality_bootstrap::MAX_URI + 1) as u64)
            .read_to_end(&mut secret)
            .unwrap();
        assert!(!secret.is_empty() && secret.len() <= theia::reality_bootstrap::MAX_URI);
        let reality_uri = std::str::from_utf8(&secret).unwrap();
        let fingerprint_hex = std::env::var("THEIA_REALITY_XHOST_IDENTITY").unwrap();
        assert_eq!(fingerprint_hex.len(), 64);
        assert!(fingerprint_hex.bytes().all(|b| b.is_ascii_hexdigit()));
        let mut fingerprint = [0; 32];
        for (i, byte) in fingerprint.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&fingerprint_hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        // Start after the host observed actual Linux server readiness.
        // Overlap Own-TLS work with the real 121s replay barrier.
        let replay_deadline = tokio::time::Instant::now() + Duration::from_secs(121);
        let endpoint = std::env::var("THEIA_ACCESS_KEY_XHOST_ENDPOINT").unwrap();
        let target = endpoint.parse::<SocketAddr>().unwrap();
        assert!(!target.ip().is_loopback() && !target.ip().is_unspecified());
        let origin: u16 = std::env::var("THEIA_ACCESS_KEY_XHOST_ORIGIN_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let server_config = std::env::var("THEIA_ACCESS_KEY_XHOST_SERVER_CONFIG").unwrap();
        let trusted_ca = PathBuf::from(std::env::var("THEIA_ACCESS_KEY_XHOST_CA").unwrap());
        let token_b64 = std::env::var("THEIA_ACCESS_KEY_XHOST_TOKEN").unwrap();
        let token: [u8; 32] = URL_SAFE_NO_PAD
            .decode(token_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let mut config = config::read_file(Path::new(&server_config)).unwrap();
        let Config::Server(server) = &mut config else {
            panic!("server fixture");
        };
        // The independently transferred public certificate is the actual
        // server certificate; its private key remains on the Linux node.
        server
            .server
            .inbounds
            .iter_mut()
            .find(|inbound| inbound.id == "cross")
            .unwrap()
            .tls_cert = format!("file:{}", trusted_ca.display());
        let fixture = CrossOsFixture {
            source: &config,
            endpoint: &endpoint,
            token: &token,
            ca: &trusted_ca,
            origin,
        };
        // Each lane owns its own config, credentials, proxy sockets and
        // process. Keep scenarios within a lane sequential, but overlap
        // independent H2/H3/Auto lanes against the same bounded server.
        async fn lane(fixture: &CrossOsFixture<'_>, transport: Transport) {
            if transport != Transport::Auto {
                client_scenario(fixture, transport, false, false).await;
                client_scenario(fixture, transport, true, false).await;
                client_scenario(fixture, transport, false, true).await;
            }
            for stream_up in [false, true] {
                explicit_xhttp_client_scenario(fixture, transport, stream_up).await;
            }
        }
        tokio::join!(
            lane(&fixture, Transport::H2),
            lane(&fixture, Transport::H3),
            lane(&fixture, Transport::Auto)
        );
        tokio::time::sleep_until(replay_deadline).await;
        tokio::join!(
            reality_client_scenario(reality_uri, fingerprint, Transport::H2, origin),
            reality_client_scenario(reality_uri, fingerprint, Transport::H3, origin),
            reality_client_scenario(reality_uri, fingerprint, Transport::Auto, origin)
        );
    })
    .await
    .expect("cross-OS Linux/Windows Access-key acceptance deadline");
}
