//! Read-only OS network change generation, independent of source selection.
//! No notification payload or network identifiers escape this boundary.

#[cfg(windows)]
pub use platform::counts;
pub use platform::epoch as generation;

#[cfg(target_os = "linux")]
mod platform {
    use std::{
        io, mem,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        sync::{Mutex, OnceLock},
    };

    #[derive(Default)]
    struct Observer {
        socket: Option<OwnedFd>,
        epoch: u64,
    }

    fn subscribe() -> io::Result<OwnedFd> {
        // SAFETY: a Linux route notification socket; no writes or requests.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: socket returned a new uniquely owned descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: zero is valid for the integer fields and padding of sockaddr_nl.
        let mut address: libc::sockaddr_nl = unsafe { mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        address.nl_groups = (libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_ROUTE
            | libc::RTMGRP_IPV4_RULE) as u32
            | (1 << 18); // RTNLGRP_IPV6_RULE (group 19).
                         // SAFETY: a fully initialized address, borrowed only during bind.
        let status = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_nl).cast(),
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if status != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(fd)
    }

    impl Observer {
        fn changed(&mut self) -> Option<()> {
            self.epoch = self.epoch.checked_add(1)?;
            Some(())
        }

        fn poll(&mut self) -> Option<u64> {
            if self.socket.is_none() {
                self.socket = Some(subscribe().ok()?);
                self.changed()?;
            }
            // Every message on the subscribed groups is evidence of change.
            // Discard it, including identifiers, rather than parsing payload.
            // MSG_TRUNC consumes the datagram even if the buffer is smaller.
            let fd = self.socket.as_ref()?.as_raw_fd();
            let mut byte = 0u8;
            for _ in 0..256 {
                // SAFETY: fd is owned by self; writable one-byte buffer.
                let n = unsafe {
                    libc::recv(
                        fd,
                        (&mut byte as *mut u8).cast(),
                        1,
                        libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                    )
                };
                if n > 0 {
                    self.changed()?;
                    continue;
                }
                if n < 0 {
                    let error = io::Error::last_os_error();
                    match error.raw_os_error() {
                        Some(libc::EAGAIN) => return Some(self.epoch),
                        Some(libc::EINTR) => continue,
                        Some(libc::ENOBUFS) => {
                            // Notification loss invalidates all prior evidence.
                            self.changed()?;
                            continue;
                        }
                        _ => {}
                    }
                }
                // On an unexpected socket failure, reopen on next observation
                // under a new epoch. Never resurrect an earlier cache entry.
                self.socket = None;
                self.changed()?;
                return None;
            }
            // A notification storm is not a stable network.
            None
        }
    }

    #[cfg(test)]
    #[test]
    fn generation_never_wraps_at_saturation() {
        let mut observer = Observer {
            socket: None,
            epoch: u64::MAX - 1,
        };
        assert_eq!(observer.changed(), Some(()));
        assert_eq!(observer.epoch, u64::MAX);
        assert_eq!(observer.changed(), None);
        assert_eq!(observer.epoch, u64::MAX);
    }

    pub fn epoch() -> Option<u64> {
        static OBSERVER: OnceLock<Mutex<Observer>> = OnceLock::new();
        OBSERVER
            .get_or_init(|| Mutex::new(Observer::default()))
            .lock()
            .ok()?
            .poll()
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use std::{
        ffi::c_void,
        ptr,
        sync::{
            atomic::{AtomicU64, Ordering},
            OnceLock,
        },
    };
    use windows_sys::Win32::{
        Foundation::HANDLE,
        NetworkManagement::IpHelper::{
            CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyRouteChange2,
            NotifyUnicastIpAddressChange, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
            MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
        },
        Networking::WinSock::AF_UNSPEC,
    };

    static EPOCH: AtomicU64 = AtomicU64::new(1);
    static ROUTE: AtomicU64 = AtomicU64::new(0);
    static INTERFACE: AtomicU64 = AtomicU64::new(0);
    static ADDRESS: AtomicU64 = AtomicU64::new(0);

    pub fn counts() -> (u64, u64, u64) {
        (
            ROUTE.load(Ordering::Acquire),
            INTERFACE.load(Ordering::Acquire),
            ADDRESS.load(Ordering::Acquire),
        )
    }

    fn changed() {
        // Saturation disables caching instead of reusing an old generation.
        let mut current = EPOCH.load(Ordering::Acquire);
        while let Err(actual) = EPOCH.compare_exchange_weak(
            current,
            current.saturating_add(1),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            current = actual;
        }
    }

    unsafe extern "system" fn route(
        _: *const c_void,
        _: *const MIB_IPFORWARD_ROW2,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        ROUTE.fetch_add(1, Ordering::Relaxed);
        changed();
    }

    unsafe extern "system" fn interface(
        _: *const c_void,
        _: *const MIB_IPINTERFACE_ROW,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        INTERFACE.fetch_add(1, Ordering::Relaxed);
        changed();
    }

    unsafe extern "system" fn address(
        _: *const c_void,
        _: *const MIB_UNICASTIPADDRESS_ROW,
        _: MIB_NOTIFICATION_TYPE,
    ) {
        ADDRESS.fetch_add(1, Ordering::Relaxed);
        changed();
    }

    fn subscribe() -> bool {
        let mut handles: [HANDLE; 3] = [ptr::null_mut(); 3];
        // SAFETY: callbacks use process-lifetime static atomics only, never
        // dereference OS pointers or caller context. Registrations are
        // bounded to one set for this process, released by the OS at exit.
        unsafe {
            let results = [
                NotifyRouteChange2(AF_UNSPEC, Some(route), ptr::null(), false, &mut handles[0]),
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(interface),
                    ptr::null(),
                    false,
                    &mut handles[1],
                ),
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(address),
                    ptr::null(),
                    false,
                    &mut handles[2],
                ),
            ];
            if results.iter().all(|status| *status == 0) {
                return true;
            }
            for (status, handle) in results.into_iter().zip(handles) {
                if status == 0 && !handle.is_null() {
                    let _ = CancelMibChangeNotify2(handle);
                }
            }
        }
        false
    }

    pub fn epoch() -> Option<u64> {
        static SUBSCRIBED: OnceLock<bool> = OnceLock::new();
        if !*SUBSCRIBED.get_or_init(subscribe) {
            return None;
        }
        let value = EPOCH.load(Ordering::Acquire);
        (value != u64::MAX).then_some(value)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod platform {
    pub fn epoch() -> Option<u64> {
        None
    }
}
