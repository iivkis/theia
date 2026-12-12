//! Windows socket ownership primitives shared by native ingress backends.
//! No WinDivert API, driver, filter or capture dependency.
use std::{io, net::UdpSocket};

pub(crate) struct WinsockLease;
impl WinsockLease {
    pub(crate) fn start() -> io::Result<Self> {
        use windows_sys::Win32::Networking::WinSock::{WSAStartup, WSADATA};
        let mut data: WSADATA = unsafe { std::mem::zeroed() };
        let status = unsafe { WSAStartup(0x0202, &mut data) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        Ok(Self)
    }
}
impl Drop for WinsockLease {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Networking::WinSock::WSACleanup();
        }
    }
}

pub(crate) fn exclusive(socket: &impl std::os::windows::io::AsRawSocket) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
    };
    let on = 1i32;
    let rc = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&on as *const i32).cast(),
            4,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}
pub(crate) fn verify_carrier_socket(
    socket: &impl std::os::windows::io::AsRawSocket,
) -> io::Result<()> {
    use windows_sys::Win32::{
        Foundation::{GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT},
        Networking::WinSock::{
            getsockopt, WSAGetLastError, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, SO_REUSEADDR,
        },
    };
    let raw = socket.as_raw_socket() as usize;
    let mut flags = 0u32;
    if unsafe { GetHandleInformation(raw as HANDLE, &mut flags) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & HANDLE_FLAG_INHERIT != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let option = |name: i32| -> io::Result<i32> {
        let mut value = 0i32;
        let mut len = 4i32;
        if unsafe {
            getsockopt(
                raw,
                SOL_SOCKET,
                name,
                (&mut value as *mut i32).cast(),
                &mut len,
            )
        } != 0
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        if len != 4 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(value)
    };
    if option(SO_EXCLUSIVEADDRUSE)? == 0 || option(SO_REUSEADDR)? != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}
pub(crate) fn prepare_carrier_tcp(socket: &tokio::net::TcpSocket) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};
    if unsafe {
        SetHandleInformation(
            socket.as_raw_socket() as usize as HANDLE,
            HANDLE_FLAG_INHERIT,
            0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    exclusive(socket)?;
    verify_carrier_socket(socket)
}
pub(crate) fn bind_carrier_udp(address: std::net::SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    // The socket must remain valid beyond this call. Hold one
    // process-lifetime WSAStartup reference (OS releases it at exit).
    static WINSOCK: std::sync::OnceLock<Result<WinsockLease, i32>> = std::sync::OnceLock::new();
    if let Err(code) =
        WINSOCK.get_or_init(|| WinsockLease::start().map_err(|e| e.raw_os_error().unwrap_or(1)))
    {
        return Err(io::Error::from_raw_os_error(*code));
    }
    let socket = bind_udp(address)?;
    verify_carrier_socket(&socket)?;
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}
pub(crate) fn bind_udp(address: std::net::SocketAddr) -> io::Result<UdpSocket> {
    use std::os::windows::io::{AsRawSocket, FromRawSocket};
    use windows_sys::Win32::Networking::WinSock::{
        bind, WSAGetLastError, WSASocketW, AF_INET, AF_INET6, INVALID_SOCKET, IPPROTO_UDP,
        SOCKADDR_INET, SOCK_DGRAM, WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED,
    };
    let family = if address.is_ipv4() { AF_INET } else { AF_INET6 };
    let raw = unsafe {
        WSASocketW(
            i32::from(family),
            SOCK_DGRAM,
            IPPROTO_UDP,
            std::ptr::null(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if raw == INVALID_SOCKET {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    let socket = unsafe { UdpSocket::from_raw_socket(raw as _) };
    exclusive(&socket)?;
    let mut addr: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    let bytes = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut addr as *mut SOCKADDR_INET).cast::<u8>(),
            std::mem::size_of::<SOCKADDR_INET>(),
        )
    };
    if bytes.len() != 28 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    bytes[..2].copy_from_slice(&family.to_ne_bytes());
    bytes[2..4].copy_from_slice(&address.port().to_be_bytes());
    let length = match address {
        std::net::SocketAddr::V4(v4) => {
            bytes[4..8].copy_from_slice(&v4.ip().octets());
            16
        }
        std::net::SocketAddr::V6(v6) => {
            if v6.scope_id() != 0 || v6.flowinfo() != 0 {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            bytes[8..24].copy_from_slice(&v6.ip().octets());
            28
        }
    };
    let rc = unsafe {
        bind(
            socket.as_raw_socket() as usize,
            (&addr as *const SOCKADDR_INET).cast(),
            length,
        )
    };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(socket)
}

/// Physical interface identity is selected before TUN route installation.
/// The exact GUID/LUID/index must still exist at each source observation and
/// before registration. No default route lookup can silently select Wintun.
#[derive(Clone, Copy)]
pub struct PhysicalInterface {
    guid: windows_sys::core::GUID,
    luid: u64,
    index: u32,
}
impl PhysicalInterface {
    pub fn pin(index: u32) -> io::Result<Self> {
        use windows_sys::Win32::NetworkManagement::{
            IpHelper::{ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid},
            Ndis::NET_LUID_LH,
        };
        let mut luid = NET_LUID_LH::default();
        let mut guid = windows_sys::core::GUID::default();
        if index == 0
            || unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) } != 0
            || unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) } != 0
            || unsafe { luid.Value } == 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let this = Self {
            guid,
            luid: unsafe { luid.Value },
            index,
        };
        this.verify()?;
        Ok(this)
    }
    pub fn index(self) -> u32 {
        self.index
    }
    pub fn luid(self) -> u64 {
        self.luid
    }
    pub fn verify(self) -> io::Result<()> {
        use windows_sys::Win32::NetworkManagement::{
            IpHelper::{
                ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid, GetIfEntry2, MIB_IF_ROW2,
            },
            Ndis::{IfOperStatusUp, NET_LUID_LH},
        };
        let mut luid = NET_LUID_LH::default();
        let mut guid = windows_sys::core::GUID::default();
        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: self.index,
            ..Default::default()
        };
        if unsafe { ConvertInterfaceIndexToLuid(self.index, &mut luid) } != 0
            || unsafe { luid.Value } != self.luid
            || unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) } != 0
            || guid.data1 != self.guid.data1
            || guid.data2 != self.guid.data2
            || guid.data3 != self.guid.data3
            || guid.data4 != self.guid.data4
            || unsafe { GetIfEntry2(&mut row) } != 0
            || unsafe { row.InterfaceLuid.Value } != self.luid
            || row.OperStatus != IfOperStatusUp
            || row.InterfaceAndOperStatusFlags._bitfield & 1 == 0
            || row.TunnelType != 0
            || !matches!(row.Type, 6 | 71)
        {
            // Ethernet or IEEE 802.11 only
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
    pub fn source(self, peer: std::net::SocketAddr) -> io::Result<std::net::SocketAddr> {
        self.verify()?;
        let (source, index) = super::carrier_socket::windows_route_binding_on(peer, self.index)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        self.verify()?;
        if index != self.index || source.ip().is_loopback() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(source)
    }
    /// Called after exclusive local bind, before a WFP tuple permit and
    /// connect/first send. Verify the exact interface in host byte order.
    pub fn pin_socket(
        self,
        socket: &impl std::os::windows::io::AsRawSocket,
        peer: std::net::SocketAddr,
        mut local: std::net::SocketAddr,
    ) -> io::Result<()> {
        verify_carrier_socket(socket)?;
        self.verify()?;
        local.set_port(0);
        if local != self.source(peer)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        pin_unicast_interface(socket, peer.is_ipv4(), self.index)?;
        self.verify()
    }
}

fn pin_unicast_interface(
    socket: &impl std::os::windows::io::AsRawSocket,
    ipv4: bool,
    index: u32,
) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        getsockopt, setsockopt, WSAGetLastError, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF,
        IP_UNICAST_IF,
    };
    if index == 0 || (ipv4 && index > 0x00ff_ffff) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // WinSock IP_UNICAST_IF takes a network-order index on set, but
    // returns a HOST-order index on get. IPV6_UNICAST_IF uses host order
    // in both directions. Never compare the readback to the encoded input.
    let (level, option, value) = if ipv4 {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    } else {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    };
    let raw = socket.as_raw_socket() as usize;
    if unsafe { setsockopt(raw, level, option, (&value as *const u32).cast(), 4) } != 0 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    let mut actual = 0u32;
    let mut length = 4;
    if unsafe {
        getsockopt(
            raw,
            level,
            option,
            (&mut actual as *mut u32).cast(),
            &mut length,
        )
    } != 0
        || length != 4
        || actual != index
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    // Real Winsock readback on an ordinary loopback socket. No WFP filter,
    // admin rights, route mutation or external target is needed in CI.
    #[tokio::test]
    async fn unicast_interface_pin_reads_host_order_for_both_families() {
        for target in ["127.0.0.1:443", "[::1]:443"] {
            let target: SocketAddr = target.parse().unwrap();
            let (source, index) =
                super::super::carrier_socket::windows_route_binding(target).unwrap();
            assert!(source.ip().is_loopback());
            let udp = UdpSocket::bind(source).unwrap();
            pin_unicast_interface(&udp, target.is_ipv4(), index).unwrap();
            let tcp = if target.is_ipv4() {
                tokio::net::TcpSocket::new_v4().unwrap()
            } else {
                tokio::net::TcpSocket::new_v6().unwrap()
            };
            tcp.bind(source).unwrap();
            pin_unicast_interface(&tcp, target.is_ipv4(), index).unwrap();
            assert!(pin_unicast_interface(&udp, target.is_ipv4(), 0).is_err());
        }
    }
}
