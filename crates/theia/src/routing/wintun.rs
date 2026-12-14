//! Native Wintun 0.14.1 L3 adapter/session ABI. No WinDivert dependency.
//! Adapter creation belongs to PlatformOwner, after durable intent and Guard.
//! The caller must attest the official archive/signature and protect its
//! installation directory before loading the pinned DLL.
pub mod capture;
pub(super) mod device;
mod send;
pub use super::windows_carrier::PhysicalInterface;

use super::tun_stack::{PacketRing, MTU};
use crate::diagnostics::io_stage;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{self, Read},
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    ptr,
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{FreeLibrary, ERROR_NO_MORE_ITEMS, HANDLE, HMODULE},
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceGuidToLuid, ConvertInterfaceLuidToGuid, ConvertInterfaceLuidToIndex,
            },
            Ndis::NET_LUID_LH,
        },
        System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
    },
};

type Create = unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> HANDLE;
type Close = unsafe extern "system" fn(HANDLE);
type Luid = unsafe extern "system" fn(HANDLE, *mut NET_LUID_LH);
type Start = unsafe extern "system" fn(HANDLE, u32) -> HANDLE;
type End = unsafe extern "system" fn(HANDLE);
type Receive = unsafe extern "system" fn(HANDLE, *mut u32) -> *mut u8;
type Release = unsafe extern "system" fn(HANDLE, *const u8);
type Allocate = unsafe extern "system" fn(HANDLE, u32) -> *mut u8;
type SendPacket = unsafe extern "system" fn(HANDLE, *const u8);

struct Library(HMODULE);
impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}

fn wide(text: &std::ffi::OsStr) -> io::Result<Vec<u16>> {
    let mut result: Vec<u16> = text.encode_wide().collect();
    if result.is_empty() || result.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    result.push(0);
    Ok(result)
}
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn pin(path: &Path, digest: [u8; 32]) -> io::Result<File> {
    if !path.is_absolute() || digest == [0; 32] {
        return Err(denied());
    }
    // Reject reparse points in the complete ancestry. The protected
    // installation owner is responsible for preventing ancestry mutation.
    for entry in path.ancestors() {
        if entry.as_os_str().is_empty() {
            break;
        }
        if std::fs::symlink_metadata(entry)?.file_attributes() & 0x400 != 0 {
            return Err(denied());
        }
    }
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .custom_flags(0x0020_0000)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.file_attributes() & 0x400 != 0
        || !(4096..=16 * 1024 * 1024).contains(&meta.len())
    {
        return Err(denied());
    }
    let mut hash = Sha256::new();
    let mut buf = [0; 16384];
    let mut count = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        count += n as u64;
        if count > meta.len() {
            return Err(denied());
        }
        hash.update(&buf[..n]);
    }
    let actual: [u8; 32] = hash.finalize().into();
    if count != meta.len() || actual != digest {
        return Err(denied());
    }
    Ok(file)
}

pub struct Driver {
    create: Create,
    close: Close,
    luid: Luid,
    start: Start,
    end: End,
    receive: Receive,
    release: Release,
    allocate: Allocate,
    send: SendPacket,
    _library: Library,
    _pin: File,
}
// The pinned DLL and immutable function table move with their unique owner.
// No concurrently shared native handle or callback crosses this boundary.
unsafe impl Send for Driver {}

impl Driver {
    /// Load only from a protected installation record, not from IPC/user
    /// configuration. The caller must have validated the official archive
    /// and Authenticode and secured every path component against writers.
    ///
    /// # Safety
    /// The caller attests the installation provenance and trusted ancestry.
    /// The digest must be the exact x64 DLL from that verified package.
    pub unsafe fn load_verified(path: &Path, digest: [u8; 32]) -> io::Result<Self> {
        if path.file_name().and_then(|n| n.to_str()) != Some("wintun.dll") {
            return Err(denied());
        }
        let pinned = pin(path, digest)?;
        let name = wide(path.as_os_str())?;
        let module =
            unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let library = Library(module);
        macro_rules! symbol {
            ($name:literal,$ty:ty) => {{
                let p = unsafe { GetProcAddress(library.0, concat!($name, "\0").as_ptr()) }
                    .ok_or(io::ErrorKind::Unsupported)?;
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(p) }
            }};
        }
        Ok(Self {
            create: symbol!("WintunCreateAdapter", Create),
            close: symbol!("WintunCloseAdapter", Close),
            luid: symbol!("WintunGetAdapterLUID", Luid),
            start: symbol!("WintunStartSession", Start),
            end: symbol!("WintunEndSession", End),
            receive: symbol!("WintunReceivePacket", Receive),
            release: symbol!("WintunReleaseReceivePacket", Release),
            allocate: symbol!("WintunAllocateSendPacket", Allocate),
            send: symbol!("WintunSendPacket", SendPacket),
            _library: library,
            _pin: pinned,
        })
    }

    /// The GUID is generated and persisted by the machine owner before
    /// creating any OS object. Refuse an existing adapter rather than
    /// silently attaching to it. Never call WintunDeleteDriver.
    pub fn create_adapter(self, guid: GUID) -> io::Result<Adapter> {
        if same_guid(&guid, &GUID::default()) {
            return Err(denied());
        }
        io_stage("tun_owner", "wintun_pnp_absence", || {
            if device::present(&guid)? {
                return Err(denied());
            }
            Ok(())
        })?;
        let name = adapter_name(&guid);
        // A failed GUID conversion alone is not proof of absence. Windows
        // documents ERROR_INVALID_PARAMETER for unknown/invalid GUIDs.
        // Require independent PnP absence and a successful full table scan
        // for BOTH identifiers; a successful inverse lookup is still a conflict.
        io_stage("tun_owner", "wintun_interface_absence", || {
            capture::check_interface_absent(&guid, &name)
        })?;
        io_stage("tun_owner", "wintun_guid_lookup", || {
            check_guid_lookup_absent(&guid)
        })?;
        let name = wide(std::ffi::OsStr::new(&name))?;
        let kind = wide(std::ffi::OsStr::new("Theia"))?;
        let handle = io_stage("tun_owner", "wintun_native_create", || {
            let handle = unsafe { (self.create)(name.as_ptr(), kind.as_ptr(), &guid) };
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(handle)
        })?;
        let mut adapter = Adapter {
            driver: self,
            handle,
            guid,
            luid: unsafe { std::mem::zeroed() },
        };
        unsafe {
            (adapter.driver.luid)(handle, &mut adapter.luid);
        }
        io_stage("tun_owner", "wintun_identity_readback", || {
            adapter.interface_index()
        })?;
        Ok(adapter)
    }
}

/// Valid only after a successful complete GUID/alias inventory and PnP
/// absence check. Reject a success, a nonzero returned LUID, and every
/// other failure. Never interpret an arbitrary conversion failure as absence.
fn check_guid_lookup_absent(guid: &GUID) -> io::Result<()> {
    let mut existing: NET_LUID_LH = unsafe { std::mem::zeroed() };
    let code = unsafe { ConvertInterfaceGuidToLuid(guid, &mut existing) };
    crate::diag!(
        Info,
        "tun_owner",
        "wintun_guid_lookup_result",
        "os_code" = crate::diagnostics::Value::Count(u64::from(code))
    );
    classify_absent_lookup(code, unsafe { existing.Value })
}

/// Confirm only IP-interface absence. Recovery still independently
/// checks the exact PnP device, which can remain after this mapping vanishes.
pub(in crate::routing) fn confirm_interface_lookup_absent(
    guid: &GUID,
    code: u32,
    luid: u64,
) -> io::Result<()> {
    classify_absent_lookup(code, luid)?;
    capture::check_interface_absent(guid, &adapter_name(guid))
}

fn classify_absent_lookup(code: u32, luid: u64) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND,
    };
    if luid != 0 || code == 0 {
        return Err(denied());
    }
    if matches!(
        code,
        ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND | ERROR_INVALID_PARAMETER
    ) {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub struct Adapter {
    driver: Driver,
    handle: HANDLE,
    guid: GUID,
    luid: NET_LUID_LH,
}
unsafe impl Send for Adapter {}
impl Drop for Adapter {
    fn drop(&mut self) {
        unsafe {
            (self.driver.close)(self.handle);
        }
    }
}
fn adapter_name(guid: &GUID) -> String {
    format!(
        "Theia-{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        guid.data4[2],
        guid.data4[3],
        guid.data4[4],
        guid.data4[5],
        guid.data4[6],
        guid.data4[7]
    )
}

fn same_guid(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}
impl Adapter {
    pub fn interface_index(&self) -> io::Result<u32> {
        let mut guid = GUID::default();
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        let mut index = 0;
        if unsafe { self.luid.Value } == 0
            || unsafe { ConvertInterfaceLuidToGuid(&self.luid, &mut guid) } != 0
            || !same_guid(&self.guid, &guid)
            || unsafe { ConvertInterfaceGuidToLuid(&self.guid, &mut luid) } != 0
            || unsafe { luid.Value != self.luid.Value }
            || unsafe { ConvertInterfaceLuidToIndex(&self.luid, &mut index) } != 0
            || index == 0
        {
            return Err(denied());
        }
        Ok(index)
    }
    pub fn guid(&self) -> &GUID {
        &self.guid
    }
    pub fn luid(&self) -> &NET_LUID_LH {
        &self.luid
    }
    /// The machine owner keeps ownership of the adapter through the ring.
    pub fn start(self) -> io::Result<Ring> {
        self.interface_index()?;
        let session = unsafe { (self.driver.start)(self.handle, 0x20_0000) };
        if session.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Ring {
            adapter: self,
            session,
            #[cfg(test)]
            test_reservations: Vec::new(),
        })
    }
}
pub struct Ring {
    adapter: Adapter,
    session: HANDLE,
    #[cfg(test)]
    test_reservations: Vec<*mut u8>,
}
unsafe impl Send for Ring {}
impl Drop for Ring {
    fn drop(&mut self) {
        unsafe {
            (self.adapter.driver.end)(self.session);
        }
    }
}
impl Ring {
    pub fn interface_index(&self) -> io::Result<u32> {
        self.adapter.interface_index()
    }
    pub fn guid(&self) -> &GUID {
        self.adapter.guid()
    }
    pub fn luid(&self) -> &NET_LUID_LH {
        self.adapter.luid()
    }
}
// Only the unit-test binary can reserve driver buffers without submitting
// them. Ring owns every reservation; dropping it cancels all outstanding
// reservations. Never expose a raw pointer or a runtime hook.
#[cfg(test)]
impl Ring {
    pub(crate) fn exhaust_unsubmitted_for_test(&mut self) -> usize {
        use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
        assert!(self.test_reservations.is_empty());
        // First fill with MTU packets, then consume the remaining space
        // down to the minimum IPv4 header size. A SYN/ACK cannot fit once
        // a 20-byte allocation has failed.
        for size in [MTU as u32, 20] {
            let mut exhausted = false;
            for _ in 0..4096 {
                let packet = unsafe { (self.adapter.driver.allocate)(self.session, size) };
                if packet.is_null() {
                    assert_eq!(
                        io::Error::last_os_error().raw_os_error(),
                        Some(ERROR_BUFFER_OVERFLOW as i32)
                    );
                    exhausted = true;
                    break;
                }
                // The pinned Wintun 0.14.1 receive loop discards IP
                // versions other than 4/6 before indicating an NDIS packet.
                // Initialize every reservation, but do not submit yet.
                unsafe { ptr::write_bytes(packet, 0, size as usize) };
                self.test_reservations.push(packet);
            }
            assert!(exhausted, "native ring did not saturate within capacity");
        }
        assert!(!self.test_reservations.is_empty());
        self.test_reservations.len()
    }

    pub(crate) fn release_test_reservations(&mut self) {
        assert!(!self.test_reservations.is_empty());
        // Submit only initialized zero-version records, on this exact
        // live session in allocation order. Wintun 0.14.1 drops these
        // before NDIS indication (driver/wintun.c, skipNbl). The actual
        // actor retry observes the native allocator, not a mocked flag.
        for packet in self.test_reservations.drain(..) {
            unsafe { (self.adapter.driver.send)(self.session, packet) };
        }
    }

    pub(crate) fn assert_isolated_test_interface(&self) {
        use windows_sys::Win32::{
            NetworkManagement::IpHelper::{GetIpInterfaceEntry, MIB_IPINTERFACE_ROW},
            Networking::WinSock::{AF_INET, AF_INET6},
        };
        let index = self.interface_index().unwrap();
        for family in [AF_INET, AF_INET6] {
            let mut row = MIB_IPINTERFACE_ROW {
                Family: family,
                InterfaceLuid: *self.luid(),
                ..Default::default()
            };
            assert_eq!(unsafe { GetIpInterfaceEntry(&mut row) }, 0);
            assert_eq!(row.InterfaceIndex, index);
            assert_eq!(unsafe { row.InterfaceLuid.Value }, unsafe {
                self.luid().Value
            });
            assert!(!row.ForwardingEnabled && !row.WeakHostReceive && !row.WeakHostSend);
        }
    }
}

impl PacketRing for Ring {
    fn receive(&mut self, out: &mut [u8]) -> io::Result<Option<usize>> {
        let mut size = 0u32;
        let api = &self.adapter.driver;
        let packet = unsafe { (api.receive)(self.session, &mut size) };
        if packet.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        let n = size as usize;
        let used = if n != 0 && n <= MTU && n <= out.len() {
            unsafe {
                ptr::copy_nonoverlapping(packet, out.as_mut_ptr(), n);
            }
            n
        } else {
            0
        };
        // Exactly one release, even when the frame is unsupported.
        unsafe {
            (api.release)(self.session, packet);
        }
        Ok(Some(used))
    }
    fn try_send(&mut self, frame: &[u8]) -> io::Result<bool> {
        let api = &self.adapter.driver;
        // SAFETY: this live Ring owns the session; the allocation and
        // submission callbacks refer to that exact pinned native ABI.
        unsafe {
            send::try_send_packet(
                frame,
                MTU,
                |length| (api.allocate)(self.session, length),
                |packet| (api.send)(self.session, packet),
            )
        }
    }
}

#[cfg(test)]
mod create_tests {
    use super::*;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND,
    };

    #[test]
    fn inverse_lookup_requires_known_absence_and_zero_luid() {
        for code in [
            ERROR_FILE_NOT_FOUND,
            ERROR_NOT_FOUND,
            ERROR_INVALID_PARAMETER,
        ] {
            assert!(classify_absent_lookup(code, 0).is_ok());
            assert!(classify_absent_lookup(code, 1).is_err());
        }
        assert!(classify_absent_lookup(0, 0).is_err());
        assert!(classify_absent_lookup(0, 1).is_err());
        assert!(classify_absent_lookup(ERROR_ACCESS_DENIED, 0).is_err());
    }

    #[test]
    fn fresh_guid_native_absence_is_read_only() {
        let mut guid = GUID::default();
        assert_eq!(
            unsafe { windows_sys::Win32::System::Com::CoCreateGuid(&mut guid) },
            0
        );
        assert!(!same_guid(&guid, &GUID::default()));
        assert!(!device::present(&guid).unwrap());
        capture::check_interface_absent(&guid, &adapter_name(&guid)).unwrap();
        check_guid_lookup_absent(&guid).unwrap();
    }
}
