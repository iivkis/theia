//! Durable machine-wide ownership intent. Independent of user profile,
//! session, configuration path or process ID. The lock is thread-affine:
//! a future service owner must keep it on its dedicated native owner thread.
//! No runtime activation or automatic release on Drop.
use super::identity::MACHINE_OWNER_MUTEX;
use super::{
    check, denied, exact_admin_acl, exact_machine_acl, fresh, guid, observe, GuardPlan, Key,
    Observation, Security,
};
use ring::rand::SystemRandom;
use serde::{Deserialize, Serialize};
use std::{io, marker::PhantomData, ptr, rc::Rc};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0},
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceGuidToLuid, ConvertInterfaceLuidToGuid, ConvertInterfaceLuidToIndex,
            },
            Ndis::NET_LUID_LH,
        },
        Security::{
            Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT, SE_OBJECT_TYPE, SE_REGISTRY_KEY},
            ACL, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
            PSID, SECURITY_ATTRIBUTES,
        },
        System::{
            Registry::{
                RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegFlushKey, RegOpenKeyExW,
                RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS,
                KEY_READ, KEY_WOW64_64KEY, REG_BINARY, REG_OPTION_NON_VOLATILE,
            },
            Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject},
        },
    },
};

pub(crate) use crate::windows_paths::{
    RECOVERY_RECORD_NAME as VALUE, RECOVERY_REGISTRY_KEY as REGISTRY_KEY,
};
const MAX_RECORD: usize = 32768;
const MUTEX_ALL_ACCESS: u32 = 0x001f_0001;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn attributes(sd: &Security) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    }
}
fn check_acl(handle: HANDLE, object: SE_OBJECT_TYPE, access: u32) -> io::Result<()> {
    let (mut owner, mut group): (PSID, PSID) = (ptr::null_mut(), ptr::null_mut());
    let mut acl: *mut ACL = ptr::null_mut();
    let mut descriptor = Security(ptr::null_mut());
    check(unsafe {
        GetSecurityInfo(
            handle,
            object,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut acl,
            ptr::null_mut(),
            &mut descriptor.0,
        )
    })?;
    let exact = if object == SE_REGISTRY_KEY {
        exact_machine_acl(descriptor.0, owner, group, acl, access, Some(KEY_READ))
    } else {
        exact_admin_acl(descriptor.0, owner, group, acl, access)
    };
    if !exact {
        return Err(denied());
    }
    Ok(())
}

thread_local! {
    static HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
struct Lock(HANDLE);
impl Lock {
    fn acquire() -> io::Result<Self> {
        if HELD.with(std::cell::Cell::get) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let sd = Security::new()?;
        let attrs = attributes(&sd);
        let handle = unsafe { CreateMutexW(&attrs, 0, wide(MACHINE_OWNER_MUTEX).as_ptr()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        if let Err(error) = check_acl(handle, SE_KERNEL_OBJECT, MUTEX_ALL_ACCESS) {
            unsafe {
                CloseHandle(handle);
            }
            return Err(error);
        }
        // Never block a management caller on a different owner. An
        // abandoned lock only allows reading/recovering the existing intent.
        let result = unsafe { WaitForSingleObject(handle, 0) };
        if result != WAIT_OBJECT_0 && result != WAIT_ABANDONED {
            unsafe {
                CloseHandle(handle);
            }
            return Err(io::ErrorKind::WouldBlock.into());
        }
        HELD.with(|held| held.set(true));
        Ok(Self(handle))
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
        HELD.with(|held| held.set(false));
    }
}

struct Registry(HKEY);
impl Registry {
    fn open() -> io::Result<Self> {
        // Record contains only random object IDs, phase and policy digest.
        // Authenticated users can observe whether a protected owner/recovery
        // is pending, but cannot create, replace or delete the record.
        let sd = Security::from_sddl("O:BAG:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;AU)")?;
        let attrs = attributes(&sd);
        let mut handle = ptr::null_mut();
        let mut disposition = 0;
        check(unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(REGISTRY_KEY).as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_ALL_ACCESS | KEY_WOW64_64KEY,
                &attrs,
                &mut handle,
                &mut disposition,
            )
        })?;
        let key = Self(handle);
        key.verify()?;
        Ok(key)
    }

    // Recovery preview never creates a durable key.
    fn open_existing() -> io::Result<Option<Self>> {
        let mut handle = ptr::null_mut();
        let result = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                wide(REGISTRY_KEY).as_ptr(),
                0,
                KEY_ALL_ACCESS | KEY_WOW64_64KEY,
                &mut handle,
            )
        };
        if result == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check(result)?;
        let key = Self(handle);
        key.verify()?;
        Ok(Some(key))
    }

    fn verify(&self) -> io::Result<()> {
        check_acl(self.0 as HANDLE, SE_REGISTRY_KEY, KEY_ALL_ACCESS)
    }
}
impl Drop for Registry {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.0);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Pending,
    ReleaseAuthorized,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureIdentity {
    pub(super) luid: u64,
    pub(super) index: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    version: u8,
    nonce: Key,
    adapter: Key,
    policy_digest: [u8; 32],
    guard: GuardPlan,
    phase: Phase,
    capture: Option<CaptureIdentity>,
}

fn valid_key(key: Key) -> bool {
    key[6] >> 4 == 4 && key[8] >> 6 == 2
}

impl Record {
    fn new(policy_digest: [u8; 32]) -> io::Result<Self> {
        let rng = SystemRandom::new();
        let record = Self {
            version: 1,
            nonce: fresh(&rng)?,
            adapter: fresh(&rng)?,
            policy_digest,
            guard: GuardPlan::fresh()?,
            phase: Phase::Pending,
            capture: None,
        };
        record.validate()?;
        Ok(record)
    }

    fn validate(&self) -> io::Result<()> {
        self.guard.validate()?;
        if self.version != 1
            || !valid_key(self.nonce)
            || !valid_key(self.adapter)
            || self.policy_digest == [0; 32]
            || self.nonce == self.adapter
            || [self.nonce, self.adapter].iter().any(|key| {
                *key == self.guard.sublayer
                    || *key == self.guard.marker
                    || self.guard.filters.contains(key)
            })
            || self.capture.is_some_and(|c| c.luid == 0 || c.index == 0)
        {
            return Err(denied());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn test_pending(capture: Option<CaptureIdentity>) -> Self {
        let mut record = Self::new([1; 32]).unwrap();
        record.capture = capture;
        record.validate().unwrap();
        record
    }

    #[cfg(test)]
    pub(super) fn test_with_phase(&self, phase: Phase) -> Self {
        let mut record = self.clone();
        record.phase = phase;
        record
    }

    pub fn guard(&self) -> &GuardPlan {
        &self.guard
    }
    pub fn adapter_guid(&self) -> GUID {
        guid(self.adapter)
    }
    pub fn phase(&self) -> Phase {
        self.phase
    }
    pub(super) fn recorded_capture_matches(&self, luid: u64, index: u32) -> bool {
        self.capture == Some(CaptureIdentity { luid, index })
    }
    pub(super) fn may_recover_stub(&self) -> bool {
        self.phase == Phase::Pending && self.capture.is_none()
    }
    pub fn policy_digest(&self) -> [u8; 32] {
        self.policy_digest
    }

    /// Resolve the journaled GUID without guessing by friendly name.
    /// A vanished interface is distinct from an access/query error.
    pub fn observed_capture(&self) -> io::Result<Option<CaptureIdentity>> {
        let identity = self.live_capture()?;
        if identity.is_some() && self.capture.is_some() && identity != self.capture {
            return Err(denied());
        }
        Ok(identity)
    }

    /// The GUID is immutable across boot. The observed LUID/index may
    /// change, so recovery uses the current pair only after independently
    /// verifying the exact PnP device's durable identity.
    pub(super) fn live_capture(&self) -> io::Result<Option<CaptureIdentity>> {
        let mut luid = NET_LUID_LH::default();
        let result = unsafe { ConvertInterfaceGuidToLuid(&self.adapter_guid(), &mut luid) };
        if result != 0 {
            crate::diag!(
                Info,
                "tun_owner",
                "journal_interface_lookup_result",
                "os_code" = crate::diagnostics::Value::Count(u64::from(result))
            );
            crate::routing::wintun::confirm_interface_lookup_absent(
                &self.adapter_guid(),
                result,
                unsafe { luid.Value },
            )?;
            return Ok(None);
        }
        let mut index = 0;
        check(unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) })?;
        let identity = CaptureIdentity {
            luid: unsafe { luid.Value },
            index,
        };
        let mut reverse = GUID::default();
        check(unsafe { ConvertInterfaceLuidToGuid(&luid, &mut reverse) })?;
        let expected = self.adapter_guid();
        if identity.luid == 0
            || identity.index == 0
            || reverse.data1 != expected.data1
            || reverse.data2 != expected.data2
            || reverse.data3 != expected.data3
            || reverse.data4 != expected.data4
        {
            return Err(denied());
        }
        Ok(Some(identity))
    }

    /// Both views must establish absence. PnP can outlive IP Helper's
    /// interface mapping across failed creation, shutdown and reboot.
    pub(super) fn capture_absent(&self) -> io::Result<bool> {
        Ok(self.live_capture()?.is_none()
            && !crate::routing::wintun::device::present(&self.adapter_guid())?)
    }
}

pub(super) fn encode(record: &Record) -> io::Result<Vec<u8>> {
    record.validate()?;
    let encoded = toml::to_string(record).map_err(|_| denied())?.into_bytes();
    if encoded.is_empty() || encoded.len() > MAX_RECORD {
        return Err(denied());
    }
    Ok(encoded)
}
fn decode(bytes: &[u8]) -> io::Result<Record> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD {
        return Err(denied());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| denied())?;
    let record: Record = toml::from_str(text).map_err(|_| denied())?;
    record.validate()?;
    Ok(record)
}

/// Must remain on one native owner thread; the named mutex is not an
/// async task lock. The machine registry key and its DACL are rechecked
/// at every read or mutation. Local administrators are outside the threat model.
pub struct MachineJournal {
    key: Registry,
    _lock: Lock,
    _thread: PhantomData<Rc<()>>,
}

impl MachineJournal {
    pub fn acquire() -> io::Result<Self> {
        let lock = Lock::acquire()?;
        let key = Registry::open()?;
        Ok(Self {
            key,
            _lock: lock,
            _thread: PhantomData,
        })
    }

    pub(super) fn acquire_existing() -> io::Result<Option<Self>> {
        let lock = Lock::acquire()?;
        let Some(key) = Registry::open_existing()? else {
            return Ok(None);
        };
        Ok(Some(Self {
            key,
            _lock: lock,
            _thread: PhantomData,
        }))
    }

    pub fn read(&self) -> io::Result<Option<Record>> {
        self.key.verify()?;
        let name = wide(VALUE);
        let (mut kind, mut length) = (0, 0);
        let result = unsafe {
            RegQueryValueExW(
                self.key.0,
                name.as_ptr(),
                ptr::null(),
                &mut kind,
                ptr::null_mut(),
                &mut length,
            )
        };
        if result == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check(result)?;
        if kind != REG_BINARY || length == 0 || length as usize > MAX_RECORD {
            return Err(denied());
        }
        let mut bytes = vec![0; length as usize];
        check(unsafe {
            RegQueryValueExW(
                self.key.0,
                name.as_ptr(),
                ptr::null(),
                &mut kind,
                bytes.as_mut_ptr(),
                &mut length,
            )
        })?;
        if kind != REG_BINARY || bytes.len() != length as usize {
            return Err(denied());
        }
        decode(&bytes).map(Some)
    }

    fn compare_write(&self, expected: Option<&Record>, next: &Record) -> io::Result<()> {
        let bytes = encode(next)?;
        if self.read()?.as_ref() != expected {
            return Err(denied());
        }
        check(unsafe {
            RegSetValueExW(
                self.key.0,
                wide(VALUE).as_ptr(),
                0,
                REG_BINARY,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        })?;
        check(unsafe { RegFlushKey(self.key.0) })?;
        if self.read()?.as_ref() != Some(next) {
            return Err(denied());
        }
        Ok(())
    }

    /// Called only after explicit Connect and preflight, before any WFP,
    /// adapter or route mutation. Existing intent is never overwritten.
    pub fn begin(&self, policy_digest: [u8; 32]) -> io::Result<Record> {
        let record = Record::new(policy_digest)?;
        self.compare_write(None, &record)?;
        Ok(record)
    }

    /// Persist the exact LUID/index only after matching the fresh journal
    /// GUID. An interrupted create remains recoverable via that GUID.
    pub fn record_capture(&self, expected: &Record) -> io::Result<Record> {
        if expected.phase != Phase::Pending
            || expected.capture.is_some()
            || observe(expected.guard())? != Observation::Exact
        {
            return Err(denied());
        }
        crate::routing::wintun::device::verify_owned(&expected.adapter_guid())?;
        let mut next = expected.clone();
        next.capture = Some(expected.observed_capture()?.ok_or_else(denied)?);
        self.compare_write(Some(expected), &next)?;
        Ok(next)
    }

    /// Explicit confirmed release only, after the caller has stopped
    /// admission, revoked permits and cleaned all exact owned capture.
    /// Positive adapter absence is independently checked here.
    pub fn authorize_release(&self, expected: &Record) -> io::Result<Record> {
        if expected.phase != Phase::Pending
            || !expected.capture_absent()?
            || observe(expected.guard())? == Observation::Conflict
        {
            return Err(denied());
        }
        let mut next = expected.clone();
        next.phase = Phase::ReleaseAuthorized;
        self.compare_write(Some(expected), &next)?;
        Ok(next)
    }

    /// Complete only after explicit release and positive absence.
    /// A crash before this step preserves the durable release marker.
    pub fn finish(&self, expected: &Record) -> io::Result<()> {
        if expected.phase != Phase::ReleaseAuthorized
            || self.read()?.as_ref() != Some(expected)
            || !expected.capture_absent()?
            || observe(expected.guard())? != Observation::Absent
        {
            return Err(denied());
        }
        check(unsafe { RegDeleteValueW(self.key.0, wide(VALUE).as_ptr()) })?;
        check(unsafe { RegFlushKey(self.key.0) })?;
        if self.read()?.is_some() {
            return Err(denied());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_fresh_record_has_no_interface_or_pnp_device() {
        let record = Record::new([1; 32]).unwrap();
        assert_eq!(record.live_capture().unwrap(), None);
        assert!(record.capture_absent().unwrap());
    }

    #[test]
    fn bounded_intent_roundtrip_and_invalid_lineage_refusal() {
        let record = Record::new([1; 32]).unwrap();
        assert_eq!(decode(&encode(&record).unwrap()).unwrap(), record);
        assert!(decode(&[]).is_err());
        assert!(decode(&vec![0; MAX_RECORD + 1]).is_err());
        let mut bad = record.clone();
        bad.adapter = bad.nonce;
        assert!(encode(&bad).is_err());
        bad = record.clone();
        bad.version = 2;
        assert!(encode(&bad).is_err());
        bad = record;
        bad.capture = Some(CaptureIdentity { luid: 0, index: 1 });
        assert!(encode(&bad).is_err());
        assert!(Record::new([0; 32]).is_err());
    }
}
