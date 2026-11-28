//! Narrow DHCP renewal/discovery permits for the already pinned physical
//! interface. No arbitrary UDP, physical DNS or generic process permit.
//! IPv6 ND/RA are ICMPv6 and not part of the TCP/UDP baseline.
use super::permit::{blob, cond, ip_condition, verify, Identity, PERMIT_WEIGHT};
use super::{check, denied, fresh, guid, marker, name, Engine, GuardPlan, Key, Security};
use crate::routing::windows_carrier::PhysicalInterface;
use ring::rand::SystemRandom;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    ptr,
};
use windows_sys::Win32::{
    Foundation::ERROR_BUFFER_OVERFLOW,
    NetworkManagement::{
        IpHelper::{
            GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
            GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
        },
        WindowsFilteringPlatform::*,
    },
    Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKET_ADDRESS},
    System::SystemInformation::GetSystemDirectoryW,
};

const DHCP_SID: &str = "S-1-5-80-2940520708-3855866260-481812779-327648279-1710889582";
const DISCOVER4: IpAddr = IpAddr::V4(Ipv4Addr::BROADCAST);
const DISCOVER6: IpAddr = IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2));
const MAX_BUFFER: u32 = 4 * 1024 * 1024;

fn system_image() -> io::Result<PathBuf> {
    let mut buffer = vec![0u16; 32768];
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err(denied());
    }
    use std::os::windows::ffi::OsStringExt;
    let path = PathBuf::from(std::ffi::OsString::from_wide(&buffer[..length])).join("svchost.exe");
    if !path.is_absolute() || !path.is_file() {
        return Err(denied());
    }
    Ok(path)
}

fn in_buffer(buffer: &[usize], ptr: *const u8, size: usize) -> bool {
    let start = buffer.as_ptr() as usize;
    let end = start + std::mem::size_of_val(buffer);
    !ptr.is_null()
        && (ptr as usize) >= start
        && (ptr as usize)
            .checked_add(size)
            .is_some_and(|last| last <= end)
}

fn server_address(
    buffer: &[usize],
    address: SOCKET_ADDRESS,
    v4: bool,
) -> io::Result<Option<IpAddr>> {
    if address.lpSockaddr.is_null() && address.iSockaddrLength == 0 {
        return Ok(None);
    }
    let size = usize::try_from(address.iSockaddrLength).map_err(|_| denied())?;
    let raw = address.lpSockaddr.cast::<u8>();
    if size != if v4 { 16 } else { 28 } || !in_buffer(buffer, raw, size) {
        return Err(denied());
    }
    let bytes = unsafe { std::slice::from_raw_parts(raw, size) };
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    let ip = if v4 && family == AF_INET {
        IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(&bytes[4..8]).map_err(|_| denied())?,
        ))
    } else if !v4 && family == AF_INET6 {
        let v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).map_err(|_| denied())?);
        if v6.to_ipv4_mapped().is_some() {
            return Err(denied());
        }
        IpAddr::V6(v6)
    } else {
        return Err(denied());
    };
    if ip.is_unspecified() {
        return Ok(None);
    }
    if ip.is_loopback() || ip.is_multicast() || ip == DISCOVER4 {
        return Err(denied());
    }
    Ok(Some(ip))
}

fn servers(physical: PhysicalInterface) -> io::Result<[Option<IpAddr>; 2]> {
    physical.verify()?;
    let mut length = 16384u32;
    for _ in 0..3 {
        if length == 0 || length > MAX_BUFFER {
            return Err(denied());
        }
        let mut data = vec![0usize; (length as usize).div_ceil(std::mem::size_of::<usize>())];
        let first = data.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let status = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
                ptr::null(),
                first,
                &mut length,
            )
        };
        if status == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        check(status)?;
        let mut row = first;
        for _ in 0..1024 {
            if row.is_null() {
                return Err(denied());
            }
            if !in_buffer(
                &data,
                row.cast(),
                std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>(),
            ) || !(row as usize).is_multiple_of(std::mem::align_of::<IP_ADAPTER_ADDRESSES_LH>())
            {
                return Err(denied());
            }
            let item = unsafe { &*row };
            if (unsafe { item.Anonymous1.Anonymous.Length } as usize)
                < std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>()
            {
                return Err(denied());
            }
            if unsafe { item.Luid.Value } == physical.luid() {
                let v4 = server_address(&data, item.Dhcpv4Server, true)?;
                let v6 = server_address(&data, item.Dhcpv6Server, false)?;
                physical.verify()?;
                return Ok([v4, v6]);
            }
            row = item.Next;
        }
        return Err(denied());
    }
    Err(denied())
}

#[derive(Clone, Copy)]
struct Rule {
    remote: IpAddr,
    inbound: bool,
    key: Key,
}

impl Rule {
    fn filter<T>(
        self,
        plan: &GuardPlan,
        luid: u64,
        identity: &Identity,
        f: impl FnOnce(&FWPM_FILTER0) -> io::Result<T>,
    ) -> io::Result<T> {
        if luid == 0 || self.inbound && matches!(self.remote, DISCOVER4 | DISCOVER6) {
            return Err(denied());
        }
        let (client, server) = if self.remote.is_ipv4() {
            (68, 67)
        } else {
            (546, 547)
        };
        let mut v6 = FWP_BYTE_ARRAY16::default();
        let mut luid = luid;
        let (mut app, mut user) = (blob(&identity.app), blob(&identity.user));
        let mut conditions = [
            ip_condition(FWPM_CONDITION_IP_REMOTE_ADDRESS, self.remote, &mut v6),
            cond(
                FWPM_CONDITION_IP_LOCAL_PORT,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: client },
            ),
            cond(
                FWPM_CONDITION_IP_REMOTE_PORT,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: server },
            ),
            cond(
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: 17 },
            ),
            cond(
                FWPM_CONDITION_IP_LOCAL_INTERFACE,
                FWP_UINT64,
                FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
            ),
            cond(
                FWPM_CONDITION_ALE_APP_ID,
                FWP_BYTE_BLOB_TYPE,
                FWP_CONDITION_VALUE0_0 { byteBlob: &mut app },
            ),
            cond(
                FWPM_CONDITION_ALE_USER_ID,
                FWP_SECURITY_DESCRIPTOR_TYPE,
                FWP_CONDITION_VALUE0_0 { sd: &mut user },
            ),
        ];
        let layer = match (self.remote.is_ipv4(), self.inbound) {
            (true, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            (true, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            (false, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            (false, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        };
        let mut display = name();
        let mut weight = PERMIT_WEIGHT;
        let rule = FWPM_FILTER0 {
            filterKey: guid(self.key),
            displayData: FWPM_DISPLAY_DATA0 {
                name: display.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            providerData: marker(plan),
            layerKey: layer,
            subLayerKey: plan.sublayer_key(),
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight,
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_PERMIT,
                ..Default::default()
            },
            ..Default::default()
        };
        f(&rule)
    }
}

pub(super) struct LinkControl {
    physical: PhysicalInterface,
    servers: [Option<IpAddr>; 2],
    identity: Identity,
    rules: Vec<Rule>,
}
impl LinkControl {
    pub(super) fn new(physical: PhysicalInterface) -> io::Result<Self> {
        let servers = servers(physical)?;
        let identity = Identity::for_app_sid(&system_image()?, DHCP_SID)?;
        let rng = SystemRandom::new();
        let mut rules = Vec::with_capacity(6);
        for (i, server) in servers.iter().copied().enumerate() {
            if let Some(remote) = server {
                for inbound in [false, true] {
                    rules.push(Rule {
                        remote,
                        inbound,
                        key: fresh(&rng)?,
                    });
                }
                // Discovery is outbound only; inbound peers remain pinned.
                rules.push(Rule {
                    remote: if i == 0 { DISCOVER4 } else { DISCOVER6 },
                    inbound: false,
                    key: fresh(&rng)?,
                });
            }
        }
        Ok(Self {
            physical,
            servers,
            identity,
            rules,
        })
    }
    pub(super) fn install(&self, engine: &Engine, plan: &GuardPlan) -> io::Result<()> {
        let security = Security::new()?;
        for rule in &self.rules {
            rule.filter(plan, self.physical.luid(), &self.identity, |f| {
                check(unsafe { FwpmFilterAdd0(engine.0, f, security.0, ptr::null_mut()) })?;
                verify(engine, plan, f)
            })?;
        }
        Ok(())
    }
    pub(super) fn verify(&self, engine: &Engine, plan: &GuardPlan) -> io::Result<()> {
        if servers(self.physical)? != self.servers {
            return Err(denied());
        }
        for rule in &self.rules {
            rule.filter(plan, self.physical.luid(), &self.identity, |f| {
                verify(engine, plan, f)
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn discovery_is_never_an_inbound_or_unscoped_exception() {
        let plan = GuardPlan::fresh().unwrap();
        let identity = Identity {
            app: vec![1],
            user: vec![2],
        };
        let key = fresh(&SystemRandom::new()).unwrap();
        for remote in [DISCOVER4, DISCOVER6] {
            let rule = Rule {
                remote,
                inbound: false,
                key,
            };
            assert!(rule.filter(&plan, 0, &identity, |_| Ok(())).is_err());
            assert!(Rule {
                inbound: true,
                ..rule
            }
            .filter(&plan, 1, &identity, |_| Ok(()))
            .is_err());
            rule.filter(&plan, 1, &identity, |f| {
                assert_eq!(f.flags, 0);
                assert_eq!(f.numFilterConditions, 7);
                let c = unsafe { std::slice::from_raw_parts(f.filterCondition, 7) };
                assert_eq!(
                    unsafe { c[1].conditionValue.Anonymous.uint16 },
                    if remote.is_ipv4() { 68 } else { 546 }
                );
                assert_eq!(
                    unsafe { c[2].conditionValue.Anonymous.uint16 },
                    if remote.is_ipv4() { 67 } else { 547 }
                );
                Ok(())
            })
            .unwrap();
        }
    }
}
