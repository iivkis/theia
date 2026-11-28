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
pub(crate) fn verify_carrier_socket(socket: &impl std::os::windows::io::AsRawSocket) -> io::Result<()> {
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
pub(crate) fn bind_carrier_udp(
    address: std::net::SocketAddr,
) -> io::Result<tokio::net::UdpSocket> {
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
