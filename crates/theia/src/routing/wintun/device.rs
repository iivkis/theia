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
        System::Registry::{
            RegCloseKey, RegQueryValueExW, HKEY, KEY_QUERY_VALUE, REG_MULTI_SZ, REG_SZ,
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
        _ => Err(denied()),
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
        let device = Self { set, data };
        device.verify(guid)?;
        Ok(device)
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

    fn verify(&self, guid: &GUID) -> io::Result<()> {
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
}

pub(in crate::routing) fn verify_owned(guid: &GUID) -> io::Result<()> {
    Device::open(guid).map(|_| ())
}

/// Caller holds the machine journal and has checked explicit recovery
/// consent. Reverify PnP identity and the independent Guard before mutation.
/// A required reboot is not success; the journal/Guard remain intact.
pub(in crate::routing) fn remove_owned(guid: &GUID, guard: impl Fn() -> bool) -> io::Result<()> {
    if !guard() {
        return Err(denied());
    }
    let device = Device::open(guid)?;
    if !guard() || device.verify(guid).is_err() {
        return Err(denied());
    }
    let mut reboot = 0;
    if unsafe { DiUninstallDevice(ptr::null_mut(), device.set.0, &device.data, 0, &mut reboot) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    if reboot != 0 || !guard() {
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
