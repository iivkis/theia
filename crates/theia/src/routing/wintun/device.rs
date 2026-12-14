//! Exact Windows 10/11 PnP identity for Wintun 0.14.1.
//! The pinned Wintun implementation uses the requested GUID as the SWD
//! instance identifier. Never enumerate/remove by a display name, remove a
//! driver package, or ask Wintun to clean up unrelated orphaned devices.
use super::{adapter_name, denied, same_guid};
use std::{io, ptr};
use windows_sys::{
    core::GUID,
    Win32::{
        Devices::DeviceAndDriverInstallation::*,
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_INVALID_DATA},
        System::Registry::{
            RegCloseKey, RegQueryValueExW, HKEY, KEY_QUERY_VALUE, REG_BINARY, REG_MULTI_SZ, REG_SZ,
        },
    },
};

const NET_CLASS: GUID = GUID {
    data1: 0x4d36e972,
    data2: 0xe325,
    data3: 0x11ce,
    data4: [0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18],
};

fn guid_text(guid: &GUID) -> String {
    format!("{{{}}}", &adapter_name(guid)[6..])
}

fn instance_id(guid: &GUID) -> Vec<u16> {
    format!(r"SWD\Wintun\{}", guid_text(guid))
        .encode_utf16()
        .chain([0])
        .collect()
}

fn locate(guid: &GUID) -> io::Result<Option<u32>> {
    if same_guid(guid, &GUID::default()) {
        return Err(denied());
    }
    let mut node = 0;
    match unsafe {
        CM_Locate_DevNodeW(
            &mut node,
            instance_id(guid).as_ptr(),
            CM_LOCATE_DEVNODE_PHANTOM,
        )
    } {
        CR_SUCCESS if node != 0 => Ok(Some(node)),
        CR_NO_SUCH_DEVNODE => Ok(None),
        code => {
            crate::diag!(
                Warn,
                "tun_owner",
                "wintun_pnp_lookup_failed",
                "os_code" = crate::diagnostics::Value::Count(u64::from(code))
            );
            Err(denied())
        }
    }
}

/// A missing IP interface is not proof that its PnP device is absent.
pub(in crate::routing) fn present(guid: &GUID) -> io::Result<bool> {
    Ok(locate(guid)?.is_some())
}

struct InfoSet(HDEVINFO);
impl Drop for InfoSet {
    fn drop(&mut self) {
        unsafe { SetupDiDestroyDeviceInfoList(self.0) };
    }
}

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

fn exact_text(data: &[u16], bytes: u32, kind: u32, expected_kind: u32, expected: &str) -> bool {
    let count = bytes as usize / 2;
    let terminators = if expected_kind == REG_MULTI_SZ { 2 } else { 1 };
    if kind != expected_kind
        || !bytes.is_multiple_of(2)
        || count > data.len()
        || count <= terminators
    {
        return false;
    }
    let (value, end) = data[..count].split_at(count - terminators);
    end.iter().all(|v| *v == 0)
        && !value.contains(&0)
        && String::from_utf16(value).is_ok_and(|s| s.eq_ignore_ascii_case(expected))
}

struct Device {
    set: InfoSet,
    data: SP_DEVINFO_DATA,
}
impl Device {
    fn open(guid: &GUID) -> io::Result<Self> {
        let node = locate(guid)?.ok_or_else(denied)?;
        let set = unsafe { SetupDiCreateDeviceInfoList(&NET_CLASS, ptr::null_mut()) };
        if set == -1 {
            return Err(io::Error::last_os_error());
        }
        let set = InfoSet(set);
        let mut data = SP_DEVINFO_DATA {
            cbSize: std::mem::size_of::<SP_DEVINFO_DATA>() as u32,
            ..Default::default()
        };
        if unsafe {
            SetupDiOpenDeviceInfoW(
                set.0,
                instance_id(guid).as_ptr(),
                ptr::null_mut(),
                0,
                &mut data,
            )
        } == 0
            || !same_guid(&data.ClassGuid, &NET_CLASS)
            || data.DevInst != node
        {
            return Err(denied());
        }
        Ok(Self { set, data })
    }

    fn property(
        &self,
        property: SETUP_DI_REGISTRY_PROPERTY,
        kind: u32,
        expected: &str,
    ) -> io::Result<()> {
        let mut data = [0u16; 256];
        let (mut actual_kind, mut length) = (0, 0);
        if unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                self.set.0,
                &self.data,
                property,
                &mut actual_kind,
                data.as_mut_ptr().cast(),
                std::mem::size_of_val(&data) as u32,
                &mut length,
            )
        } == 0
            || !exact_text(&data, length, actual_kind, kind, expected)
        {
            return Err(denied());
        }
        Ok(())
    }

    fn verify_installed(&self, guid: &GUID) -> io::Result<()> {
        if locate(guid)? != Some(self.data.DevInst) {
            return Err(denied());
        }
        self.property(SPDRP_HARDWAREID, REG_MULTI_SZ, "Wintun")?;
        self.property(SPDRP_SERVICE, REG_SZ, "Wintun")?;
        let key = unsafe {
            SetupDiOpenDevRegKey(
                self.set.0,
                &self.data,
                DICS_FLAG_GLOBAL,
                0,
                DIREG_DRV,
                KEY_QUERY_VALUE,
            )
        };
        if key.is_null() || key as isize == -1 {
            return Err(denied());
        }
        let key = Key(key);
        let name: Vec<u16> = "NetCfgInstanceId".encode_utf16().chain([0]).collect();
        let mut data = [0u16; 64];
        let mut length = std::mem::size_of_val(&data) as u32;
        let mut kind = 0;
        if unsafe {
            RegQueryValueExW(
                key.0,
                name.as_ptr(),
                ptr::null(),
                &mut kind,
                data.as_mut_ptr().cast(),
                &mut length,
            )
        } != 0
            || !exact_text(&data, length, kind, REG_SZ, &guid_text(guid))
        {
            return Err(denied());
        }
        // DiUninstallDevice can remove children as well. A Wintun L3
        // device has no owned child devices; refuse an unexpected subtree.
        let mut child = 0;
        if unsafe { CM_Get_Child(&mut child, self.data.DevInst, 0) } != CR_NO_SUCH_DEVNODE {
            return Err(denied());
        }
        Ok(())
    }

    fn empty_property(
        &self,
        property: SETUP_DI_REGISTRY_PROPERTY,
        expected_kind: u32,
    ) -> io::Result<()> {
        let mut data = [0u16; 4];
        let (mut kind, mut length) = (0, 0);
        if unsafe {
            SetupDiGetDeviceRegistryPropertyW(
                self.set.0,
                &self.data,
                property,
                &mut kind,
                data.as_mut_ptr().cast(),
                std::mem::size_of_val(&data) as u32,
                &mut length,
            )
        } == 0
        {
            return if io::Error::last_os_error().raw_os_error() == Some(ERROR_INVALID_DATA as i32) {
                Ok(())
            } else {
                Err(denied())
            };
        }
        if kind != expected_kind
            || !matches!(length, 2 | 4)
            || (kind == REG_SZ && length != 2)
            || data[..length as usize / 2].iter().any(|v| *v != 0)
        {
            return Err(denied());
        }
        Ok(())
    }

    // Wintun 0.14.1 creates a temporary Win10 SWD NET stub and
    // writes SuggestedInstanceId before creating the actual adapter.
    // Recover only a positively identified post-marker stub.
    fn verify_stub(&self, guid: &GUID) -> io::Result<()> {
        if locate(guid)? != Some(self.data.DevInst) {
            return Err(denied());
        }
        self.property(SPDRP_DEVICEDESC, REG_SZ, "Theia")?;
        self.empty_property(SPDRP_HARDWAREID, REG_MULTI_SZ)?;
        self.empty_property(SPDRP_SERVICE, REG_SZ)?;
        let mut key = ptr::null_mut();
        if unsafe {
            CM_Open_DevNode_Key(
                self.data.DevInst,
                KEY_QUERY_VALUE,
                0,
                RegDisposition_OpenExisting,
                &mut key,
                CM_REGISTRY_SOFTWARE,
            )
        } != CR_SUCCESS
            || key.is_null()
            || key as isize == -1
        {
            return Err(denied());
        }
        let key = Key(key);
        let suggested: Vec<u16> = "SuggestedInstanceId".encode_utf16().chain([0]).collect();
        let netcfg: Vec<u16> = "NetCfgInstanceId".encode_utf16().chain([0]).collect();
        let mut data = [0u8; 16];
        let (mut kind, mut length) = (0, data.len() as u32);
        if unsafe {
            RegQueryValueExW(
                key.0,
                suggested.as_ptr(),
                ptr::null(),
                &mut kind,
                data.as_mut_ptr(),
                &mut length,
            )
        } != 0
            || kind != REG_BINARY
            || length != 16
            || data != guid_bytes(guid)
        {
            return Err(denied());
        }
        if unsafe {
            RegQueryValueExW(
                key.0,
                netcfg.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut length,
            )
        } != ERROR_FILE_NOT_FOUND
        {
            return Err(denied());
        }
        let mut child = 0;
        if locate(guid)? != Some(self.data.DevInst)
            || unsafe { CM_Get_Child(&mut child, self.data.DevInst, 0) } != CR_NO_SUCH_DEVNODE
        {
            return Err(denied());
        }
        Ok(())
    }

    fn verify_kind(&self, guid: &GUID, kind: DeviceKind) -> io::Result<()> {
        match kind {
            DeviceKind::Installed => self.verify_installed(guid),
            DeviceKind::Stub => self.verify_stub(guid),
        }
    }
}

fn guid_bytes(guid: &GUID) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..4].copy_from_slice(&guid.data1.to_le_bytes());
    bytes[4..6].copy_from_slice(&guid.data2.to_le_bytes());
    bytes[6..8].copy_from_slice(&guid.data3.to_le_bytes());
    bytes[8..].copy_from_slice(&guid.data4);
    bytes
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::routing) enum DeviceKind {
    Installed,
    Stub,
}

pub(in crate::routing) fn verify_owned(guid: &GUID) -> io::Result<()> {
    Device::open(guid)?.verify_installed(guid)
}

/// Caller permits a stub only for an exact pending journal with no
/// recorded or currently visible IP capture.
pub(in crate::routing) fn verify_recovery(guid: &GUID, allow_stub: bool) -> io::Result<DeviceKind> {
    let device = Device::open(guid)?;
    if device.verify_installed(guid).is_ok() {
        Ok(DeviceKind::Installed)
    } else if allow_stub {
        device.verify_stub(guid)?;
        Ok(DeviceKind::Stub)
    } else {
        Err(denied())
    }
}

/// Caller holds the machine journal and has checked explicit recovery
/// consent. Reverify PnP identity and the independent Guard before mutation.
/// A required reboot is not success; the journal/Guard remain intact.
pub(in crate::routing) fn remove_owned(
    guid: &GUID,
    kind: DeviceKind,
    guard: impl Fn() -> bool,
) -> io::Result<()> {
    if !guard() {
        return Err(denied());
    }
    let device = Device::open(guid)?;
    if !guard() || device.verify_kind(guid, kind).is_err() || !guard() {
        return Err(denied());
    }
    let mut reboot = 0;
    if unsafe { DiUninstallDevice(ptr::null_mut(), device.set.0, &device.data, 0, &mut reboot) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    if reboot != 0 {
        crate::diag!(
            Warn,
            "tun_recovery",
            "device_removal_reboot_required"
        );
        return Err(denied());
    }
    if !guard() {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_pnp_identity_and_registry_encoding() {
        let guid = GUID {
            data1: 0x12345678,
            data2: 0x9abc,
            data3: 0x4def,
            data4: [0x80, 1, 2, 3, 4, 5, 6, 7],
        };
        assert_eq!(
            String::from_utf16(&instance_id(&guid)).unwrap(),
            "SWD\\Wintun\\{12345678-9abc-4def-8001-020304050607}\0"
        );
        assert_eq!(
            guid_bytes(&guid),
            [0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xef, 0x4d, 0x80, 1, 2, 3, 4, 5, 6, 7]
        );
        let value: Vec<u16> = "Wintun\0\0".encode_utf16().collect();
        let len = (value.len() * 2) as u32;
        assert!(exact_text(
            &value,
            len,
            REG_MULTI_SZ,
            REG_MULTI_SZ,
            "wintun"
        ));
        assert!(!exact_text(
            &value,
            len - 2,
            REG_MULTI_SZ,
            REG_MULTI_SZ,
            "wintun"
        ));
        assert!(!exact_text(
            &value,
            len - 1,
            REG_MULTI_SZ,
            REG_MULTI_SZ,
            "wintun"
        ));
        assert!(!exact_text(
            &value,
            len + 2,
            REG_MULTI_SZ,
            REG_MULTI_SZ,
            "wintun"
        ));
        assert!(!exact_text(&value, len, REG_SZ, REG_MULTI_SZ, "wintun"));
        assert!(!exact_text(
            &value,
            len,
            REG_MULTI_SZ,
            REG_MULTI_SZ,
            "Foreign"
        ));
    }
}
