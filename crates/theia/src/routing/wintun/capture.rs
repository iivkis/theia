//! Native dual-stack capture settings for a newly owned Wintun adapter.
//! Requires a durable owner plan and a live, independent WFP Guard.
//! No changes to another adapter, DNS, firewall or global IPv6 settings.
use super::{denied, same_guid, Adapter, Ring};
use crate::diagnostics::io_stage;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
    time::{Duration, Instant},
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{FreeLibrary, ERROR_BUFFER_OVERFLOW, ERROR_NOT_FOUND, HMODULE},
        NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
        Networking::WinSock::{
            IpDadStatePreferred, IpDadStateTentative, IpPrefixOriginManual, IpSuffixOriginManual,
            NlroManual, RouterDiscoveryDisabled, AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_LOCAL,
            MIB_IPPROTO_NETMGMT, SOCKADDR_INET,
        },
        System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
    },
};

pub const SOURCE4: Ipv4Addr = Ipv4Addr::new(198, 18, 127, 1);
pub const DNS4: Ipv4Addr = Ipv4Addr::new(198, 18, 127, 2);
pub const SOURCE6: Ipv6Addr = Ipv6Addr::new(0xfd54, 0x6865, 0x6961, 0, 0xffff, 0, 0, 1);
pub const DNS6: Ipv6Addr = Ipv6Addr::new(0xfd54, 0x6865, 0x6961, 0, 0xffff, 0, 0, 2);
const POOL4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 0);
const POOL4_BROADCAST: Ipv4Addr = Ipv4Addr::new(198, 18, 127, 255);
const POOL6: Ipv6Addr = Ipv6Addr::new(0xfd54, 0x6865, 0x6961, 0, 0, 0, 0, 0);
const MAX_ROWS: usize = 65536;
const MTU: u32 = super::MTU as u32;

fn status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
fn family(ip: IpAddr) -> u16 {
    if ip.is_ipv4() {
        AF_INET
    } else {
        AF_INET6
    }
}
fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut address = SOCKADDR_INET::default();
    let raw = unsafe {
        std::slice::from_raw_parts_mut((&mut address as *mut SOCKADDR_INET).cast::<u8>(), 28)
    };
    raw[..2].copy_from_slice(&family(ip).to_ne_bytes());
    match ip {
        IpAddr::V4(ip) => raw[4..8].copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => raw[8..24].copy_from_slice(&ip.octets()),
    }
    address
}
fn decode(address: &SOCKADDR_INET) -> Option<IpAddr> {
    let raw =
        unsafe { std::slice::from_raw_parts((address as *const SOCKADDR_INET).cast::<u8>(), 28) };
    if raw[2..4] != [0; 2] {
        return None;
    }
    match u16::from_ne_bytes(raw[..2].try_into().ok()?) {
        AF_INET => Some(Ipv4Addr::from(<[u8; 4]>::try_from(&raw[4..8]).ok()?).into()),
        AF_INET6 if raw[4..8] == [0; 4] && raw[24..28] == [0; 4] => {
            Some(Ipv6Addr::from(<[u8; 16]>::try_from(&raw[8..24]).ok()?).into())
        }
        _ => None,
    }
}
fn overlap(a: IpAddr, alen: u8, b: IpAddr, blen: u8) -> bool {
    let n = alen.min(blen);
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) if alen <= 32 && blen <= 32 => {
            n == 0 || (u32::from(a) >> (32 - n)) == (u32::from(b) >> (32 - n))
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if alen <= 128 && blen <= 128 => {
            n == 0 || (u128::from(a) >> (128 - n)) == (u128::from(b) >> (128 - n))
        }
        _ => false,
    }
}
fn pool_conflict(ip: IpAddr, prefix: u8) -> bool {
    overlap(ip, prefix, POOL4.into(), 17) || overlap(ip, prefix, POOL6.into(), 64)
}
struct Table<T>(*mut T);
impl<T> Drop for Table<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeMibTable(self.0.cast());
            }
        }
    }
}

/// Require a successful complete interface inventory. A GUID collision
/// cannot be ignored even when the displayed alias differs.
pub(super) fn check_interface_absent(guid: &GUID, expected: &str) -> io::Result<()> {
    if same_guid(guid, &GUID::default()) || expected.is_empty() {
        return Err(denied());
    }
    let mut interfaces = Table::<MIB_IF_TABLE2>(ptr::null_mut());
    status(unsafe { GetIfTable2(&mut interfaces.0) })?;
    if interfaces.0.is_null() {
        return Err(denied());
    }
    let count = unsafe { (*interfaces.0).NumEntries } as usize;
    if count == 0 || count > MAX_ROWS {
        return Err(denied());
    }
    let base = unsafe { ptr::addr_of!((*interfaces.0).Table).cast::<MIB_IF_ROW2>() };
    for i in 0..count {
        let row = unsafe { &*base.add(i) };
        check_interface_row_absent(row, guid, expected)?;
    }
    Ok(())
}

fn check_interface_row_absent(row: &MIB_IF_ROW2, guid: &GUID, expected: &str) -> io::Result<()> {
    let len = row.Alias.iter().position(|v| *v == 0).ok_or_else(denied)?;
    let alias = String::from_utf16(&row.Alias[..len]).map_err(|_| denied())?;
    if same_guid(&row.InterfaceGuid, guid) || alias.eq_ignore_ascii_case(expected) {
        return Err(denied());
    }
    Ok(())
}

/// Read-only collision check before creating an adapter or installing a
/// route. Ignore only the explicitly owned adapter and default routes.
/// Reject malformed/non-decodable prefixes rather than guessing scope.
pub fn check_pool_conflicts(owned_luid: Option<u64>) -> io::Result<()> {
    let mut routes = Table::<MIB_IPFORWARD_TABLE2>(ptr::null_mut());
    status(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut routes.0) })?;
    if routes.0.is_null() {
        return Err(denied());
    }
    let count = unsafe { (*routes.0).NumEntries } as usize;
    if count > MAX_ROWS {
        return Err(denied());
    }
    let base = unsafe { ptr::addr_of!((*routes.0).Table).cast::<MIB_IPFORWARD_ROW2>() };
    for i in 0..count {
        let row = unsafe { &*base.add(i) };
        let prefix = row.DestinationPrefix.PrefixLength;
        if prefix == 0 || Some(unsafe { row.InterfaceLuid.Value }) == owned_luid {
            continue;
        }
        // Scoped link-local routes cannot overlap the ULA or IPv4 pool.
        let address = match decode(&row.DestinationPrefix.Prefix) {
            Some(ip) => ip,
            None if unsafe { row.DestinationPrefix.Prefix.si_family } == AF_INET6 => {
                let v6 = unsafe { row.DestinationPrefix.Prefix.Ipv6 };
                let bytes = unsafe { v6.sin6_addr.u.Byte };
                let ip = Ipv6Addr::from(bytes);
                if ip.is_unicast_link_local() || ip.is_multicast() {
                    continue;
                }
                return Err(denied());
            }
            None => return Err(denied()),
        };
        if pool_conflict(address, prefix) {
            return Err(denied());
        }
    }
    let mut addresses = Table::<MIB_UNICASTIPADDRESS_TABLE>(ptr::null_mut());
    status(unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut addresses.0) })?;
    if addresses.0.is_null() {
        return Err(denied());
    }
    let count = unsafe { (*addresses.0).NumEntries } as usize;
    if count > MAX_ROWS {
        return Err(denied());
    }
    let base = unsafe { ptr::addr_of!((*addresses.0).Table).cast::<MIB_UNICASTIPADDRESS_ROW>() };
    for i in 0..count {
        let row = unsafe { &*base.add(i) };
        if Some(unsafe { row.InterfaceLuid.Value }) == owned_luid {
            continue;
        }
        if let Some(ip) = decode(&row.Address) {
            if pool_conflict(ip, if ip.is_ipv4() { 32 } else { 128 }) {
                return Err(denied());
            }
        } else if unsafe { row.Address.si_family } == AF_INET6 {
            let v6 = unsafe { row.Address.Ipv6 };
            let ip = Ipv6Addr::from(unsafe { v6.sin6_addr.u.Byte });
            if !ip.is_unicast_link_local() && !ip.is_multicast() {
                return Err(denied());
            }
        } else {
            return Err(denied());
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Identity {
    guid: GUID,
    luid: NET_LUID_LH,
    index: u32,
}
impl Identity {
    fn verify(self) -> io::Result<()> {
        let mut guid = GUID::default();
        let mut luid = NET_LUID_LH::default();
        let mut index = 0;
        status(unsafe { ConvertInterfaceLuidToGuid(&self.luid, &mut guid) })?;
        status(unsafe { ConvertInterfaceGuidToLuid(&self.guid, &mut luid) })?;
        status(unsafe { ConvertInterfaceLuidToIndex(&self.luid, &mut index) })?;
        if !same_guid(&guid, &self.guid)
            || unsafe { luid.Value != self.luid.Value }
            || index != self.index
            || index == 0
        {
            return Err(denied());
        }
        Ok(())
    }
    fn ip_interface(self, family: u16) -> io::Result<MIB_IPINTERFACE_ROW> {
        self.verify()?;
        let mut row = MIB_IPINTERFACE_ROW {
            Family: family,
            InterfaceLuid: self.luid,
            ..Default::default()
        };
        status(unsafe { GetIpInterfaceEntry(&mut row) })?;
        if row.InterfaceIndex != self.index || unsafe { row.InterfaceLuid.Value != self.luid.Value }
        {
            return Err(denied());
        }
        Ok(row)
    }
    fn configure_interface(self, family: u16) -> io::Result<()> {
        let mut row = self.ip_interface(family)?;
        row.UseAutomaticMetric = false;
        row.Metric = 1;
        row.NlMtu = MTU;
        row.ForwardingEnabled = false;
        row.WeakHostSend = false;
        row.WeakHostReceive = false;
        row.AdvertisingEnabled = false;
        row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
        row.DisableDefaultRoutes = false;
        normalize_interface_set_row(&mut row);
        let (set_stage, read_stage) = if family == AF_INET {
            (
                "capture_set_ipv4_interface",
                "capture_verify_ipv4_interface",
            )
        } else {
            (
                "capture_set_ipv6_interface",
                "capture_verify_ipv6_interface",
            )
        };
        io_stage("tun_owner", set_stage, || {
            status(unsafe { SetIpInterfaceEntry(&mut row) })
        })?;
        io_stage("tun_owner", read_stage, || self.verify_interface(family))
    }
    fn verify_interface(self, family: u16) -> io::Result<()> {
        let row = self.ip_interface(family)?;
        if row.UseAutomaticMetric
            || row.Metric != 1
            || row.NlMtu != MTU
            || row.ForwardingEnabled
            || row.WeakHostSend
            || row.WeakHostReceive
            || row.AdvertisingEnabled
            || row.RouterDiscoveryBehavior != RouterDiscoveryDisabled
            || row.DisableDefaultRoutes
        {
            return Err(denied());
        }
        Ok(())
    }
}

// SetIpInterfaceEntry requires SitePrefixLength == 0 for IPv4, even if
// GetIpInterfaceEntry returned a nonzero value. Preserve the IPv6 value.
fn normalize_interface_set_row(row: &mut MIB_IPINTERFACE_ROW) {
    if row.Family == AF_INET {
        row.SitePrefixLength = 0;
    }
}

fn address_row(owner: Identity, ip: IpAddr) -> MIB_UNICASTIPADDRESS_ROW {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe {
        InitializeUnicastIpAddressEntry(&mut row);
    }
    row.InterfaceLuid = owner.luid;
    row.InterfaceIndex = owner.index;
    row.Address = sockaddr(ip);
    row.PrefixOrigin = IpPrefixOriginManual;
    row.SuffixOrigin = IpSuffixOriginManual;
    row.OnLinkPrefixLength = if ip.is_ipv4() { 32 } else { 128 };
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row.SkipAsSource = false;
    row
}
fn same_address(a: &MIB_UNICASTIPADDRESS_ROW, b: &MIB_UNICASTIPADDRESS_ROW) -> bool {
    (unsafe { a.InterfaceLuid.Value == b.InterfaceLuid.Value })
        && a.InterfaceIndex == b.InterfaceIndex
        && decode(&a.Address) == decode(&b.Address)
        && a.PrefixOrigin == b.PrefixOrigin
        && a.SuffixOrigin == b.SuffixOrigin
        && a.ValidLifetime == b.ValidLifetime
        && a.PreferredLifetime == b.PreferredLifetime
        && a.OnLinkPrefixLength == b.OnLinkPrefixLength
        && a.SkipAsSource == b.SkipAsSource
}
fn route_row(owner: Identity, ip: IpAddr, prefix: u8) -> MIB_IPFORWARD_ROW2 {
    let mut row = MIB_IPFORWARD_ROW2::default();
    unsafe {
        InitializeIpForwardEntry(&mut row);
    }
    row.InterfaceLuid = owner.luid;
    row.InterfaceIndex = owner.index;
    row.DestinationPrefix.Prefix = sockaddr(ip);
    row.DestinationPrefix.PrefixLength = prefix;
    row.NextHop = if ip.is_ipv4() {
        sockaddr(Ipv4Addr::UNSPECIFIED.into())
    } else {
        sockaddr(Ipv6Addr::UNSPECIFIED.into())
    };
    row.SitePrefixLength = prefix;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    // Never advertise capture routes. Do not inherit the sentinel/default
    // values returned by InitializeIpForwardEntry for these booleans.
    row.Publish = false;
    row.AutoconfigureAddress = false;
    row.Loopback = false;
    row.Origin = NlroManual;
    row.Immortal = true;
    row
}
fn same_route(a: &MIB_IPFORWARD_ROW2, b: &MIB_IPFORWARD_ROW2) -> bool {
    (unsafe { a.InterfaceLuid.Value == b.InterfaceLuid.Value })
        && a.InterfaceIndex == b.InterfaceIndex
        && a.DestinationPrefix.PrefixLength == b.DestinationPrefix.PrefixLength
        && decode(&a.DestinationPrefix.Prefix) == decode(&b.DestinationPrefix.Prefix)
        && decode(&a.NextHop) == decode(&b.NextHop)
        && a.SitePrefixLength == b.SitePrefixLength
        && a.ValidLifetime == b.ValidLifetime
        && a.PreferredLifetime == b.PreferredLifetime
        && a.Metric == b.Metric
        && a.Protocol == b.Protocol
        && a.Loopback == b.Loopback
        && a.AutoconfigureAddress == b.AutoconfigureAddress
        && a.Publish == b.Publish
        && a.Immortal == b.Immortal
        && a.Origin == b.Origin
}

// Scoped IPv6 values are allowed only for classifying OS-generated rows
// on this exact interface, never as application targets or route keys.
fn local_ip(address: &SOCKADDR_INET, index: u32) -> Option<IpAddr> {
    if let Some(ip) = decode(address) {
        return Some(ip);
    }
    let raw =
        unsafe { std::slice::from_raw_parts((address as *const SOCKADDR_INET).cast::<u8>(), 28) };
    if u16::from_ne_bytes(raw[..2].try_into().ok()?) != AF_INET6
        || raw[2..8] != [0; 6]
        || u32::from_ne_bytes(raw[24..28].try_into().ok()?) != index
    {
        return None;
    }
    let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&raw[8..24]).ok()?);
    (ip.is_unicast_link_local() || ip.is_multicast() || ip.is_unspecified()).then_some(ip.into())
}

fn automatic_address(row: &MIB_UNICASTIPADDRESS_ROW) -> bool {
    if row.PrefixOrigin == IpPrefixOriginManual || row.SuffixOrigin == IpSuffixOriginManual {
        return false;
    }
    match local_ip(&row.Address, row.InterfaceIndex) {
        Some(IpAddr::V4(ip)) => ip.is_link_local() && row.OnLinkPrefixLength == 16,
        Some(IpAddr::V6(ip)) => ip.is_unicast_link_local() && row.OnLinkPrefixLength == 64,
        None => false,
    }
}

// IP Helper describes an on-link next hop as all zeros. Some table
// entries may represent it with an entirely zeroed SOCKADDR_INET rather
// than a typed unspecified IP. Accept only that exact representation,
// only for the already restricted local-route inventory classifier.
fn local_next_hop(row: &MIB_IPFORWARD_ROW2) -> bool {
    let raw = unsafe {
        std::slice::from_raw_parts((&row.NextHop as *const SOCKADDR_INET).cast::<u8>(), 28)
    };
    raw.iter().all(|byte| *byte == 0)
        || local_ip(&row.NextHop, row.InterfaceIndex).is_some_and(|ip| {
            ip.is_unspecified() && family(ip) == unsafe { row.DestinationPrefix.Prefix.si_family }
        })
}

fn automatic_route(row: &MIB_IPFORWARD_ROW2) -> bool {
    // Windows adds local host, multicast, broadcast and link-local
    // routes itself. Never treat a managed route as one of those.
    if row.Protocol != MIB_IPPROTO_LOCAL || row.Publish || !local_next_hop(row) {
        return false;
    }
    let prefix = row.DestinationPrefix.PrefixLength;
    match local_ip(&row.DestinationPrefix.Prefix, row.InterfaceIndex) {
        Some(IpAddr::V4(ip)) => match prefix {
            4 => ip == Ipv4Addr::new(224, 0, 0, 0),
            16 => ip == Ipv4Addr::new(169, 254, 0, 0),
            32 => {
                ip == SOURCE4
                    || ip == Ipv4Addr::BROADCAST
                    || ip.is_link_local()
                    // Only the directed broadcast of the owned /17,
                    // generated as an on-link local loopback route.
                    || (ip == POOL4_BROADCAST && row.Loopback && row.Origin == NlroManual)
            }
            _ => false,
        },
        Some(IpAddr::V6(ip)) => match prefix {
            8 => ip == Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
            64 => ip == Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
            128 => ip == SOURCE6 || ip.is_unicast_link_local(),
            _ => false,
        },
        None => false,
    }
}

fn check_inventory(
    owner: Identity,
    expected_addresses: &[MIB_UNICASTIPADDRESS_ROW],
    expected_routes: &[MIB_IPFORWARD_ROW2],
) -> io::Result<()> {
    owner.verify()?;
    let mut addresses = Table::<MIB_UNICASTIPADDRESS_TABLE>(ptr::null_mut());
    status(unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut addresses.0) })?;
    if addresses.0.is_null() {
        return Err(denied());
    }
    let count = unsafe { (*addresses.0).NumEntries } as usize;
    if count > MAX_ROWS {
        return Err(denied());
    }
    let base = unsafe { ptr::addr_of!((*addresses.0).Table).cast::<MIB_UNICASTIPADDRESS_ROW>() };
    for i in 0..count {
        let row = unsafe { &*base.add(i) };
        if unsafe { row.InterfaceLuid.Value != owner.luid.Value } {
            continue;
        }
        if row.InterfaceIndex != owner.index
            || (!expected_addresses
                .iter()
                .any(|known| same_address(known, row))
                && !automatic_address(row))
        {
            crate::diag!(
                Warn,
                "tun_owner",
                "capture_inventory_address_rejected",
                "address_family" =
                    crate::diagnostics::Value::Count(u64::from(unsafe { row.Address.si_family })),
                "prefix_length" =
                    crate::diagnostics::Value::Count(u64::from(row.OnLinkPrefixLength)),
                "prefix_origin" = crate::diagnostics::Value::Count(row.PrefixOrigin as u64),
                "suffix_origin" = crate::diagnostics::Value::Count(row.SuffixOrigin as u64),
                "dad_state" = crate::diagnostics::Value::Count(row.DadState as u64)
            );
            return Err(denied());
        }
    }
    let mut routes = Table::<MIB_IPFORWARD_TABLE2>(ptr::null_mut());
    status(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut routes.0) })?;
    if routes.0.is_null() {
        return Err(denied());
    }
    let count = unsafe { (*routes.0).NumEntries } as usize;
    if count > MAX_ROWS {
        return Err(denied());
    }
    let base = unsafe { ptr::addr_of!((*routes.0).Table).cast::<MIB_IPFORWARD_ROW2>() };
    for i in 0..count {
        let row = unsafe { &*base.add(i) };
        if unsafe { row.InterfaceLuid.Value != owner.luid.Value } {
            continue;
        }
        if row.InterfaceIndex != owner.index
            || (!expected_routes.iter().any(|known| same_route(known, row))
                && !automatic_route(row))
        {
            crate::diag!(
                Warn,
                "tun_owner",
                "capture_inventory_route_rejected",
                "address_family" = crate::diagnostics::Value::Count(u64::from(unsafe {
                    row.DestinationPrefix.Prefix.si_family
                })),
                "prefix_length" =
                    crate::diagnostics::Value::Count(u64::from(row.DestinationPrefix.PrefixLength)),
                "route_protocol" = crate::diagnostics::Value::Count(row.Protocol as u64),
                "route_origin" = crate::diagnostics::Value::Count(row.Origin as u64),
                "next_hop_family" =
                    crate::diagnostics::Value::Count(u64::from(unsafe { row.NextHop.si_family })),
                "on_link" = crate::diagnostics::Value::Count(u64::from(local_next_hop(row))),
                "published" = crate::diagnostics::Value::Count(u64::from(row.Publish)),
                "loopback" = crate::diagnostics::Value::Count(u64::from(row.Loopback)),
                "index_match" =
                    crate::diagnostics::Value::Count(u64::from(row.InterfaceIndex == owner.index)),
                "destination_class" = crate::diagnostics::Value::Count(
                    match local_ip(&row.DestinationPrefix.Prefix, row.InterfaceIndex) {
                        Some(IpAddr::V4(ip)) if ip == SOURCE4 => 1,
                        Some(IpAddr::V4(ip)) if ip == Ipv4Addr::BROADCAST => 2,
                        Some(IpAddr::V4(ip)) if ip.is_link_local() => 3,
                        Some(IpAddr::V4(ip)) if ip.is_multicast() => 4,
                        Some(IpAddr::V4(ip)) if ip.is_unspecified() => 5,
                        Some(IpAddr::V6(ip)) if ip == SOURCE6 => 6,
                        Some(IpAddr::V6(ip)) if ip.is_unicast_link_local() => 7,
                        Some(IpAddr::V6(ip)) if ip.is_multicast() => 8,
                        Some(IpAddr::V4(ip)) if ip == POOL4_BROADCAST => 10,
                        Some(IpAddr::V4(ip)) if ip == POOL4 => 11,
                        Some(IpAddr::V4(ip)) if ip == DNS4 => 12,
                        Some(_) => 9,
                        None => 0,
                    }
                )
            );
            return Err(denied());
        }
    }
    owner.verify()
}

type SetDns = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;
struct DnsApi {
    module: HMODULE,
    set: SetDns,
}
impl DnsApi {
    fn load() -> io::Result<Self> {
        let name: Vec<u16> = "iphlpapi.dll\0".encode_utf16().collect();
        let module =
            unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let Some(symbol) =
            (unsafe { GetProcAddress(module, c"SetInterfaceDnsSettings".as_ptr().cast()) })
        else {
            unsafe {
                FreeLibrary(module);
            }
            return Err(io::ErrorKind::Unsupported.into());
        };
        let set =
            unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, SetDns>(symbol) };
        Ok(Self { module, set })
    }
    fn set(&self, owner: Identity, v6: bool, value: &str) -> io::Result<()> {
        owner.verify()?;
        let mut value: Vec<u16> = value.encode_utf16().chain([0]).collect();
        let flags = DNS_SETTING_NAMESERVER
            | DNS_SETTING_REGISTRATION_ENABLED
            | if v6 { DNS_SETTING_IPV6 } else { 0 };
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: u64::from(flags),
            NameServer: value.as_mut_ptr(),
            RegistrationEnabled: 0,
            ..Default::default()
        };
        status(unsafe { (self.set)(owner.guid, &settings) })
    }
}
impl Drop for DnsApi {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.module);
        }
    }
}
fn in_buffer<T>(buffer: &[usize], value: *const T) -> bool {
    let start = buffer.as_ptr() as usize;
    let end = start + std::mem::size_of_val(buffer);
    let at = value as usize;
    !value.is_null()
        && at >= start
        && at.is_multiple_of(std::mem::align_of::<T>())
        && at
            .checked_add(std::mem::size_of::<T>())
            .is_some_and(|last| last <= end)
}
// DNS server SOCKET_ADDRESS records may carry the standard DNS port.
// Route and unicast-address decoding still requires port zero. Reject a
// mismatched sockaddr length, a non-DNS port, and unsupported IPv6 scopes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ObservedDns {
    Address(IpAddr),
    WindowsSiteDefault(u8),
}

const OWN_DNS4: ObservedDns = ObservedDns::Address(IpAddr::V4(DNS4));
const OWN_DNS6: ObservedDns = ObservedDns::Address(IpAddr::V6(DNS6));
const SITE_DEFAULTS: [ObservedDns; 3] = [
    ObservedDns::WindowsSiteDefault(1),
    ObservedDns::WindowsSiteDefault(2),
    ObservedDns::WindowsSiteDefault(3),
];

// The legacy site-local DNS defaults can appear on a fresh Windows
// interface, and reappear after resetting static DNS. They are NOT
// considered empty or acceptable by the live capture verification.
fn default_dns_only(servers: &[ObservedDns]) -> bool {
    servers.is_empty() || servers == SITE_DEFAULTS
}

fn cleanup_dns_inventory(servers: &[ObservedDns]) -> bool {
    default_dns_only(servers)
        || servers == [OWN_DNS4]
        || servers == [OWN_DNS6]
        || servers == [OWN_DNS4, OWN_DNS6]
        || servers
            == [
                OWN_DNS4,
                SITE_DEFAULTS[0],
                SITE_DEFAULTS[1],
                SITE_DEFAULTS[2],
            ]
}

fn decode_dns_address(address: &SOCKADDR_INET, length: usize) -> Option<ObservedDns> {
    let mut address = *address;
    let raw = unsafe {
        std::slice::from_raw_parts_mut((&mut address as *mut SOCKADDR_INET).cast::<u8>(), 28)
    };
    let family = u16::from_ne_bytes(raw[..2].try_into().ok()?);
    if !matches!((family, length), (AF_INET, 16) | (AF_INET6, 28))
        || !matches!(u16::from_be_bytes(raw[2..4].try_into().ok()?), 0 | 53)
    {
        return None;
    }
    raw[2..4].fill(0);
    // Windows reports fec0:0:0:ffff::1..3%1 as its well-known
    // site-local DNS servers. Preserve this distinction in readback
    // rather than stripping the scope from arbitrary IPv6 servers.
    if family == AF_INET6
        && raw[4..8] == [0; 4]
        && u32::from_ne_bytes(raw[24..28].try_into().ok()?) == 1
        && raw[8..23] == [0xfe, 0xc0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0]
        && matches!(raw[23], 1..=3)
    {
        return Some(ObservedDns::WindowsSiteDefault(raw[23]));
    }
    decode(&address).map(ObservedDns::Address)
}

#[derive(Clone, Copy)]
enum DnsRead {
    Live,
    Cleanup,
}

impl DnsRead {
    fn flags(self) -> u32 {
        let base = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        match self {
            Self::Live => base,
            // A killed Wintun session may leave a journal-owned interface
            // without an active IP binding. Enumerate all NDIS interfaces
            // during cleanup; never infer empty DNS from a missing row.
            Self::Cleanup => base | GAA_FLAG_INCLUDE_ALL_INTERFACES,
        }
    }
}

fn effective_dns(owner: Identity, read: DnsRead) -> io::Result<Vec<ObservedDns>> {
    owner.verify()?;
    let mut size = 16384u32;
    for _ in 0..3 {
        if size == 0 || size > 4 * 1024 * 1024 {
            return Err(denied());
        }
        let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let result = unsafe {
            GetAdaptersAddresses(
                u32::from(AF_UNSPEC),
                read.flags(),
                ptr::null(),
                first,
                &mut size,
            )
        };
        if result == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        status(result)?;
        let values = dns_from_buffer(&buffer, unsafe { owner.luid.Value })?;
        if matches!(read, DnsRead::Cleanup) {
            owner.verify()?;
        }
        return Ok(values);
    }
    Err(denied())
}

// Positive row identity is required even if its DNS list is empty.
// Parse the same bounded native buffer in both runtime and recovery.
fn dns_from_buffer(buffer: &[usize], expected_luid: u64) -> io::Result<Vec<ObservedDns>> {
    let mut item = buffer.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    for _ in 0..1024 {
        if item.is_null() {
            break;
        }
        if !in_buffer(buffer, item) {
            return verify_stage("dns_adapter_buffer", || Err(denied()));
        }
        let row = unsafe { &*item };
        if unsafe { row.Luid.Value == expected_luid } {
            let mut dns = row.FirstDnsServerAddress;
            let mut values = Vec::new();
            while !dns.is_null() {
                if values.len() >= 32 || !in_buffer(buffer, dns) {
                    return Err(denied());
                }
                let node = unsafe { &*dns };
                let address = node.Address.lpSockaddr.cast::<u8>();
                let length =
                    usize::try_from(node.Address.iSockaddrLength).map_err(|_| denied())?;
                if !matches!(length, 16 | 28) || address.is_null() {
                    return Err(denied());
                }
                let start = buffer.as_ptr() as usize;
                let end = start + std::mem::size_of_val(buffer);
                if (address as usize) < start
                    || (address as usize)
                        .checked_add(length)
                        .is_none_or(|last| last > end)
                {
                    return Err(denied());
                }
                let mut addr = SOCKADDR_INET::default();
                unsafe {
                    ptr::copy_nonoverlapping(
                        address,
                        (&mut addr as *mut SOCKADDR_INET).cast::<u8>(),
                        length,
                    );
                }
                values.push(decode_dns_address(&addr, length).ok_or_else(|| {
                    let raw = unsafe {
                        std::slice::from_raw_parts(
                            (&addr as *const SOCKADDR_INET).cast::<u8>(),
                            28,
                        )
                    };
                    crate::diag!(
                        Warn,
                        "tun_owner",
                        "capture_dns_address_invalid",
                        "address_family" =
                            crate::diagnostics::Value::Count(u64::from(u16::from_ne_bytes([
                                raw[0], raw[1]
                            ]))),
                        "dns_port" =
                            crate::diagnostics::Value::Count(u64::from(u16::from_be_bytes([
                                raw[2], raw[3]
                            ]))),
                        "scope_id" = crate::diagnostics::Value::Count(u64::from(
                            u32::from_ne_bytes(raw[24..28].try_into().unwrap())
                        ))
                    );
                    denied()
                })?);
                dns = node.Next;
            }
            values.sort_unstable();
            return Ok(values);
        }
        item = row.Next;
    }
    verify_stage("dns_adapter_missing_or_unbounded", || Err(denied()))
}

// Verification also runs after setup. Emit only failure evidence, with
// bounded labels and numeric OS errors, rather than tracing every live check.
fn verify_stage<T>(stage: &'static str, action: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    action().inspect_err(|error| {
        crate::diag!(
            Warn,
            "tun_owner",
            "capture_verify_failed",
            "stage" = crate::diagnostics::Value::Label(stage),
            "os_code" = crate::diagnostics::Value::Count(u64::from(
                error.raw_os_error().unwrap_or(0) as u32
            ))
        );
    })
}

/// Deterministic capture plan; record the adapter GUID and plan version in
/// the protected machine journal before any address, route or DNS mutation.
/// The owner retains this object even on a partial installation failure.
pub struct OwnedCapture {
    owner: Identity,
    addresses: [MIB_UNICASTIPADDRESS_ROW; 2],
    routes: [MIB_IPFORWARD_ROW2; 4],
    dns: DnsApi,
}
impl OwnedCapture {
    pub fn new(adapter: &Adapter) -> io::Result<Self> {
        let owner = Identity {
            guid: *adapter.guid(),
            luid: *adapter.luid(),
            index: adapter.interface_index()?,
        };
        owner.verify()?;
        check_pool_conflicts(Some(unsafe { owner.luid.Value }))?;
        Self::from_identity(owner)
    }

    /// Reconstruct only the deterministic plan of an already journal-owned
    /// adapter. Recovery must not depend on unrelated pool conflicts.
    pub(in crate::routing) fn for_recovery(guid: GUID, luid: u64, index: u32) -> io::Result<Self> {
        Self::from_identity(Identity {
            guid,
            luid: NET_LUID_LH { Value: luid },
            index,
        })
    }

    fn from_identity(owner: Identity) -> io::Result<Self> {
        owner.verify()?;
        Ok(Self {
            owner,
            addresses: [
                address_row(owner, SOURCE4.into()),
                address_row(owner, SOURCE6.into()),
            ],
            routes: [
                route_row(owner, Ipv4Addr::UNSPECIFIED.into(), 0),
                route_row(owner, Ipv6Addr::UNSPECIFIED.into(), 0),
                route_row(owner, POOL4.into(), 17),
                route_row(owner, POOL6.into(), 64),
            ],
            dns: DnsApi::load()?,
        })
    }

    pub fn install_addresses(&self, guard: impl Fn() -> bool) -> io::Result<()> {
        if !guard() {
            return Err(denied());
        }
        io_stage("tun_owner", "capture_configure_ipv4", || {
            self.owner.configure_interface(AF_INET)
        })?;
        if !guard() {
            return Err(denied());
        }
        io_stage("tun_owner", "capture_configure_ipv6", || {
            self.owner.configure_interface(AF_INET6)
        })?;
        for row in &self.addresses {
            self.owner.verify()?;
            if !guard() {
                return Err(denied());
            }
            let mut observed = *row;
            if unsafe { GetUnicastIpAddressEntry(&mut observed) } != ERROR_NOT_FOUND {
                return Err(denied());
            }
            let stage = if unsafe { row.Address.si_family } == AF_INET {
                "capture_create_ipv4_address"
            } else {
                "capture_create_ipv6_address"
            };
            io_stage("tun_owner", stage, || {
                status(unsafe { CreateUnicastIpAddressEntry(row) })
            })?;
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                self.owner.verify()?;
                if !guard() {
                    return Err(denied());
                }
                let mut observed = *row;
                status(unsafe { GetUnicastIpAddressEntry(&mut observed) })?;
                if !same_address(row, &observed) {
                    return Err(denied());
                }
                if observed.DadState == IpDadStatePreferred {
                    break;
                }
                if observed.DadState != IpDadStateTentative || Instant::now() >= deadline {
                    crate::diag!(
                        Warn,
                        "tun_owner",
                        "capture_address_not_ready",
                        "address_family" = crate::diagnostics::Value::Count(u64::from(unsafe {
                            row.Address.si_family
                        })),
                        "dad_state" = crate::diagnostics::Value::Count(observed.DadState as u64)
                    );
                    return Err(denied());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        Ok(())
    }

    pub fn install_routes(&self, guard: impl Fn() -> bool) -> io::Result<()> {
        self.owner.verify()?;
        check_pool_conflicts(Some(unsafe { self.owner.luid.Value }))?;
        for row in &self.routes {
            self.owner.verify()?;
            if !guard() {
                return Err(denied());
            }
            let mut observed = *row;
            if unsafe { GetIpForwardEntry2(&mut observed) } != ERROR_NOT_FOUND {
                return Err(denied());
            }
            status(unsafe { CreateIpForwardEntry2(row) })?;
            status(unsafe { GetIpForwardEntry2(&mut observed) })?;
            if !same_route(row, &observed) {
                return Err(denied());
            }
        }
        Ok(())
    }

    pub fn install_dns(&self, guard: impl Fn() -> bool) -> io::Result<()> {
        io_stage("tun_owner", "capture_dns_guard_before", || {
            if guard() {
                Ok(())
            } else {
                Err(denied())
            }
        })?;
        let initial = io_stage("tun_owner", "capture_dns_initial_readback", || {
            effective_dns(self.owner, DnsRead::Live)
        })?;
        if !default_dns_only(&initial) {
            crate::diag!(
                Warn,
                "tun_owner",
                "capture_dns_initial_not_empty",
                "dns_count" = crate::diagnostics::Value::Count(initial.len() as u64)
            );
            return Err(denied());
        }
        io_stage("tun_owner", "capture_dns_set_ipv4", || {
            self.dns.set(self.owner, false, &DNS4.to_string())
        })?;
        io_stage("tun_owner", "capture_dns_guard_between", || {
            if guard() {
                Ok(())
            } else {
                Err(denied())
            }
        })?;
        io_stage("tun_owner", "capture_dns_set_ipv6", || {
            self.dns.set(self.owner, true, &DNS6.to_string())
        })?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if !guard() {
                return Err(denied());
            }
            if effective_dns(self.owner, DnsRead::Live)? == [OWN_DNS4, OWN_DNS6] {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(denied());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Verify that the ring belongs to this exact captured interface.
    pub fn verify_ring(&self, ring: &Ring) -> io::Result<()> {
        verify_stage("ring_identity", || {
            if !same_guid(&self.owner.guid, ring.guid())
                || unsafe { self.owner.luid.Value != ring.luid().Value }
                || ring.interface_index()? != self.owner.index
            {
                return Err(denied());
            }
            Ok(())
        })?;
        self.verify()
    }

    pub fn verify(&self) -> io::Result<()> {
        verify_stage("verify_ipv4_interface", || {
            self.owner.verify_interface(AF_INET)
        })?;
        verify_stage("verify_ipv6_interface", || {
            self.owner.verify_interface(AF_INET6)
        })?;
        verify_stage("verify_pool_conflicts", || {
            check_pool_conflicts(Some(unsafe { self.owner.luid.Value }))
        })?;
        verify_stage("verify_inventory", || {
            check_inventory(self.owner, &self.addresses, &self.routes)
        })?;
        for row in &self.addresses {
            let stage = if unsafe { row.Address.si_family } == AF_INET {
                "verify_ipv4_address"
            } else {
                "verify_ipv6_address"
            };
            verify_stage(stage, || {
                let mut observed = *row;
                status(unsafe { GetUnicastIpAddressEntry(&mut observed) })?;
                if !same_address(row, &observed) || observed.DadState != IpDadStatePreferred {
                    return Err(denied());
                }
                Ok(())
            })?;
        }
        for row in &self.routes {
            let stage = match (
                unsafe { row.DestinationPrefix.Prefix.si_family },
                row.DestinationPrefix.PrefixLength,
            ) {
                (AF_INET, 0) => "verify_ipv4_default",
                (AF_INET6, 0) => "verify_ipv6_default",
                (AF_INET, _) => "verify_ipv4_pool_route",
                _ => "verify_ipv6_pool_route",
            };
            verify_stage(stage, || {
                let mut observed = *row;
                status(unsafe { GetIpForwardEntry2(&mut observed) })?;
                if !same_route(row, &observed) {
                    return Err(denied());
                }
                Ok(())
            })?;
        }
        verify_stage("verify_dns", || {
            if effective_dns(self.owner, DnsRead::Live)? != [OWN_DNS4, OWN_DNS6] {
                return Err(denied());
            }
            Ok(())
        })?;
        // Read-only route selection. More-specific foreign routes may
        // still be blocked by Guard, never declare that a metric is isolation.
        for ip in [
            DNS4.into(),
            DNS6.into(),
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        ] {
            let stage = match ip {
                IpAddr::V4(ip) if ip == DNS4 => "verify_route_dns4",
                IpAddr::V6(ip) if ip == DNS6 => "verify_route_dns6",
                IpAddr::V4(_) => "verify_route_default4",
                IpAddr::V6(_) => "verify_route_default6",
            };
            verify_stage(stage, || {
                let mut row = MIB_IPFORWARD_ROW2::default();
                let mut source = SOCKADDR_INET::default();
                status(unsafe {
                    GetBestRoute2(
                        ptr::null(),
                        0,
                        ptr::null(),
                        &sockaddr(ip),
                        0,
                        &mut row,
                        &mut source,
                    )
                })?;
                if unsafe { row.InterfaceLuid.Value != self.owner.luid.Value } {
                    return verify_stage("verify_route_interface", || Err(denied()));
                }
                if decode(&source)
                    != Some(if ip.is_ipv4() {
                        SOURCE4.into()
                    } else {
                        SOURCE6.into()
                    })
                {
                    return verify_stage("verify_route_source", || Err(denied()));
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Exact cleanup of only this adapter's known configuration. An OS
    /// read+delete is not atomic against a competing privileged writer.
    /// On any conflict the caller retains Guard and the durable intent.
    /// The owner closes/deletes the adapter only after this succeeds.
    pub fn cleanup(&self, guard: impl Fn() -> bool) -> io::Result<()> {
        verify_stage("cleanup_identity", || self.owner.verify())?;
        if !guard() {
            return Err(denied());
        }
        verify_stage("cleanup_inventory", || {
            check_inventory(self.owner, &self.addresses, &self.routes)
        })?;
        let servers = verify_stage("cleanup_dns_read", || effective_dns(self.owner, DnsRead::Cleanup))?;
        verify_stage("cleanup_dns_inventory", || {
            if !cleanup_dns_inventory(&servers) {
                return Err(denied());
            }
            Ok(())
        })?;
        // Check all known objects before changing any of them. Missing
        // objects are expected after interrupted prepare/stop.
        verify_stage("cleanup_route_preflight", || {
            for row in &self.routes {
                self.owner.verify()?;
                let mut observed = *row;
                let result = unsafe { GetIpForwardEntry2(&mut observed) };
                if result != ERROR_NOT_FOUND {
                    status(result)?;
                    if !same_route(row, &observed) {
                        return Err(denied());
                    }
                }
            }
            Ok(())
        })?;
        verify_stage("cleanup_address_preflight", || {
            for row in &self.addresses {
                self.owner.verify()?;
                let mut observed = *row;
                let result = unsafe { GetUnicastIpAddressEntry(&mut observed) };
                if result != ERROR_NOT_FOUND {
                    status(result)?;
                    if !same_address(row, &observed) {
                        return Err(denied());
                    }
                }
            }
            Ok(())
        })?;
        verify_stage("cleanup_inventory_recheck", || {
            check_inventory(self.owner, &self.addresses, &self.routes)
        })?;
        verify_stage("cleanup_dns_guard_recheck", || {
            if !guard() || effective_dns(self.owner, DnsRead::Cleanup)? != servers {
                return Err(denied());
            }
            Ok(())
        })?;
        if servers.contains(&OWN_DNS6) {
            verify_stage("cleanup_dns6_reset", || self.dns.set(self.owner, true, ""))?;
        }
        if !guard() {
            return Err(denied());
        }
        if servers.contains(&OWN_DNS4) {
            verify_stage("cleanup_dns4_reset", || self.dns.set(self.owner, false, ""))?;
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        verify_stage("cleanup_dns_convergence", || loop {
            self.owner.verify()?;
            if !guard() {
                return Err(denied());
            }
            let remaining = effective_dns(self.owner, DnsRead::Cleanup)?;
            if default_dns_only(&remaining) {
                return Ok(());
            }
            if !cleanup_dns_inventory(&remaining)
                || remaining.iter().any(|server| {
                    (*server == OWN_DNS4 || *server == OWN_DNS6) && !servers.contains(server)
                })
                || Instant::now() >= deadline
            {
                return Err(denied());
            }
            std::thread::sleep(Duration::from_millis(100));
        })?;
        for row in self.routes.iter().rev() {
            self.owner.verify()?;
            if !guard() {
                return Err(denied());
            }
            let mut observed = *row;
            let result = unsafe { GetIpForwardEntry2(&mut observed) };
            if result == ERROR_NOT_FOUND {
                continue;
            }
            status(result)?;
            if !same_route(row, &observed) {
                return Err(denied());
            }
            verify_stage("cleanup_route_delete", || {
                status(unsafe { DeleteIpForwardEntry2(row) })
            })?;
            verify_stage("cleanup_route_absent", || {
                if unsafe { GetIpForwardEntry2(&mut observed) } != ERROR_NOT_FOUND {
                    return Err(denied());
                }
                Ok(())
            })?;
        }
        for row in self.addresses.iter().rev() {
            self.owner.verify()?;
            if !guard() {
                return Err(denied());
            }
            let mut observed = *row;
            let result = unsafe { GetUnicastIpAddressEntry(&mut observed) };
            if result == ERROR_NOT_FOUND {
                continue;
            }
            status(result)?;
            if !same_address(row, &observed) {
                return Err(denied());
            }
            verify_stage("cleanup_address_delete", || {
                status(unsafe { DeleteUnicastIpAddressEntry(row) })
            })?;
            verify_stage("cleanup_address_absent", || {
                if unsafe { GetUnicastIpAddressEntry(&mut observed) } != ERROR_NOT_FOUND {
                    return Err(denied());
                }
                Ok(())
            })?;
        }
        if !guard() {
            return Err(denied());
        }
        verify_stage("cleanup_final_inventory", || self.verify_cleaned())?;
        if !guard() {
            return Err(denied());
        }
        Ok(())
    }

    pub(in crate::routing) fn verify_cleaned(&self) -> io::Result<()> {
        check_inventory(self.owner, &[], &[])?;
        if !default_dns_only(&effective_dns(self.owner, DnsRead::Cleanup)?) {
            return Err(denied());
        }
        self.owner.verify()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_absence_rejects_either_identity_and_malformed_alias() {
        let guid = GUID {
            data1: 1,
            ..Default::default()
        };
        let mut row = MIB_IF_ROW2::default();
        row.InterfaceGuid.data1 = 2;
        for (out, value) in row.Alias.iter_mut().zip("Foreign".encode_utf16()) {
            *out = value;
        }
        assert!(check_interface_row_absent(&row, &guid, "Theia-new").is_ok());
        assert!(check_interface_row_absent(&row, &guid, "foreign").is_err());
        row.InterfaceGuid = guid;
        assert!(check_interface_row_absent(&row, &guid, "Theia-new").is_err());
        row.InterfaceGuid.data1 = 2;
        row.Alias.fill(1);
        assert!(check_interface_row_absent(&row, &guid, "Theia-new").is_err());
        row.Alias.fill(0);
        row.Alias[0] = 0xd800;
        assert!(check_interface_row_absent(&row, &guid, "Theia-new").is_err());
    }

    #[test]
    fn only_narrow_os_local_rows_are_eligible_for_implicit_adapter_cleanup() {
        let owner = Identity {
            guid: GUID::default(),
            luid: NET_LUID_LH { Value: 7 },
            index: 8,
        };
        let mut route = route_row(owner, "224.0.0.0".parse().unwrap(), 4);
        assert!(!automatic_route(&route));
        route.Protocol = MIB_IPPROTO_LOCAL;
        assert!(automatic_route(&route));
        route.Publish = true;
        assert!(!automatic_route(&route));
        route.Publish = false;
        route.DestinationPrefix.Prefix = sockaddr("192.0.2.0".parse().unwrap());
        assert!(!automatic_route(&route));
        route.DestinationPrefix.Prefix = sockaddr("224.0.0.0".parse().unwrap());
        route.NextHop = sockaddr("192.0.2.1".parse().unwrap());
        assert!(!automatic_route(&route));
        // Exact local host route with an untyped zero next hop.
        let mut host = route_row(owner, SOURCE4.into(), 32);
        host.Protocol = MIB_IPPROTO_LOCAL;
        host.NextHop = SOCKADDR_INET::default();
        assert!(automatic_route(&host));
        host.NextHop = sockaddr(Ipv6Addr::UNSPECIFIED.into());
        assert!(!automatic_route(&host));
        host.NextHop = SOCKADDR_INET::default();
        host.DestinationPrefix.Prefix = sockaddr("192.0.2.1".parse().unwrap());
        assert!(!automatic_route(&host));
        host.DestinationPrefix.Prefix = sockaddr(SOURCE4.into());
        host.Protocol = MIB_IPPROTO_NETMGMT;
        assert!(!automatic_route(&host));

        let mut broadcast = route_row(owner, POOL4_BROADCAST.into(), 32);
        broadcast.Protocol = MIB_IPPROTO_LOCAL;
        broadcast.Loopback = true;
        assert!(automatic_route(&broadcast));
        broadcast.Loopback = false;
        assert!(!automatic_route(&broadcast));
        broadcast.Loopback = true;
        broadcast.DestinationPrefix.Prefix = sockaddr(Ipv4Addr::new(198, 18, 127, 254).into());
        assert!(!automatic_route(&broadcast));
        broadcast.DestinationPrefix.Prefix = sockaddr(POOL4_BROADCAST.into());
        broadcast.Publish = true;
        assert!(!automatic_route(&broadcast));
        let mut addr = address_row(owner, "fe80::1234".parse().unwrap());
        addr.OnLinkPrefixLength = 64;
        assert!(!automatic_address(&addr));
        addr.PrefixOrigin = windows_sys::Win32::Networking::WinSock::IpPrefixOriginWellKnown;
        addr.SuffixOrigin = windows_sys::Win32::Networking::WinSock::IpSuffixOriginLinkLayerAddress;
        assert!(automatic_address(&addr));
        addr.Address = sockaddr("2001:db8::1".parse().unwrap());
        assert!(!automatic_address(&addr));
    }

    #[test]
    fn dns_socket_address_accepts_only_standard_port_and_exact_family_length() {
        for (ip, length) in [(IpAddr::V4(DNS4), 16), (IpAddr::V6(DNS6), 28)] {
            let mut addr = sockaddr(ip);
            assert_eq!(
                decode_dns_address(&addr, length),
                Some(ObservedDns::Address(ip))
            );
            let raw = unsafe {
                std::slice::from_raw_parts_mut((&mut addr as *mut SOCKADDR_INET).cast::<u8>(), 28)
            };
            raw[2..4].copy_from_slice(&53u16.to_be_bytes());
            assert_eq!(
                decode_dns_address(&addr, length),
                Some(ObservedDns::Address(ip))
            );
            assert_eq!(decode(&addr), None);
            assert_eq!(
                decode_dns_address(&addr, if length == 16 { 28 } else { 16 }),
                None
            );
            let raw = unsafe {
                std::slice::from_raw_parts_mut((&mut addr as *mut SOCKADDR_INET).cast::<u8>(), 28)
            };
            raw[2..4].copy_from_slice(&5353u16.to_be_bytes());
            assert_eq!(decode_dns_address(&addr, length), None);
        }
    }

    #[test]
    fn dns_cleanup_requests_all_interfaces_without_skipping_dns() {
        let live = DnsRead::Live.flags();
        let cleanup = DnsRead::Cleanup.flags();
        assert_eq!(cleanup, live | GAA_FLAG_INCLUDE_ALL_INTERFACES);
        assert_eq!(live & GAA_FLAG_INCLUDE_ALL_INTERFACES, 0);
        for flags in [live, cleanup] {
            assert_eq!(flags & GAA_FLAG_SKIP_DNS_SERVER, 0);
        }
    }

    #[test]
    fn disconnected_dns_row_is_not_confused_with_missing_adapter() {
        use std::mem::{align_of, size_of};
        // Construct a native-layout buffer, including an unrelated first
        // row. No session or system DNS mutation is needed to exercise the
        // production parser's positive identity and bounds checks.
        assert!(align_of::<IP_ADAPTER_ADDRESSES_LH>() <= align_of::<usize>());
        assert!(align_of::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>() <= align_of::<usize>());
        assert!(align_of::<SOCKADDR_INET>() <= align_of::<usize>());
        let words = size_of::<IP_ADAPTER_ADDRESSES_LH>().div_ceil(size_of::<usize>());
        let dns_words = size_of::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>().div_ceil(size_of::<usize>());
        let address_words = size_of::<SOCKADDR_INET>().div_ceil(size_of::<usize>());
        let mut buffer = vec![0usize; words * 2 + dns_words + address_words];
        let base = buffer.as_mut_ptr();
        let first = base.cast::<IP_ADAPTER_ADDRESSES_LH>();
        let owned = unsafe { base.add(words).cast::<IP_ADAPTER_ADDRESSES_LH>() };
        let node = unsafe { base.add(words * 2).cast::<IP_ADAPTER_DNS_SERVER_ADDRESS_XP>() };
        let address = unsafe { base.add(words * 2 + dns_words).cast::<SOCKADDR_INET>() };
        unsafe {
            (*first).Luid.Value = 7;
            (*first).Next = owned;
            (*owned).Luid.Value = 8;
            (*owned).FirstDnsServerAddress = node;
            (*node).Address.lpSockaddr = address.cast();
            (*node).Address.iSockaddrLength = 16;
            address.write(sockaddr(DNS4.into()));
        }
        assert_eq!(dns_from_buffer(&buffer, 8).unwrap(), [OWN_DNS4]);
        assert!(dns_from_buffer(&buffer, 9).is_err());
        unsafe {
            (*owned).FirstDnsServerAddress = ptr::null_mut();
        }
        assert!(dns_from_buffer(&buffer, 8).unwrap().is_empty());
        unsafe {
            (*owned).FirstDnsServerAddress = node;
            (*node).Address.iSockaddrLength = 17;
        }
        assert!(dns_from_buffer(&buffer, 8).is_err());
        unsafe {
            (*first).Next = std::ptr::without_provenance_mut(1);
        }
        assert!(dns_from_buffer(&buffer, 8).is_err());
        unsafe {
            (*first).Next = first;
        }
        assert!(dns_from_buffer(&buffer, 8).is_err());
    }

    #[test]
    fn site_local_dns_defaults_are_distinct_from_live_servers() {
        let mut defaults = Vec::new();
        for n in 1..=3 {
            let ip = IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0xffff, 0, 0, 0, n));
            let mut addr = sockaddr(ip);
            assert_eq!(
                decode_dns_address(&addr, 28),
                Some(ObservedDns::Address(ip))
            );
            let raw = unsafe {
                std::slice::from_raw_parts_mut((&mut addr as *mut SOCKADDR_INET).cast::<u8>(), 28)
            };
            raw[24..28].copy_from_slice(&1u32.to_ne_bytes());
            assert_eq!(decode(&addr), None);
            defaults.push(decode_dns_address(&addr, 28).unwrap());
            let raw = unsafe {
                std::slice::from_raw_parts_mut((&mut addr as *mut SOCKADDR_INET).cast::<u8>(), 28)
            };
            raw[24..28].copy_from_slice(&2u32.to_ne_bytes());
            assert_eq!(decode_dns_address(&addr, 28), None);
        }
        assert_eq!(defaults, SITE_DEFAULTS);
        assert!(default_dns_only(&defaults));
        assert!(default_dns_only(&[]));
        assert!(!default_dns_only(&defaults[..2]));
        assert!(!default_dns_only(&[OWN_DNS4, OWN_DNS6]));
        assert!(cleanup_dns_inventory(&[OWN_DNS4, OWN_DNS6]));
        assert!(cleanup_dns_inventory(&defaults));
        let mut partial = vec![OWN_DNS4];
        partial.extend(defaults);
        assert!(cleanup_dns_inventory(&partial));
        partial.insert(1, OWN_DNS6);
        assert!(!cleanup_dns_inventory(&partial));
        assert!(!cleanup_dns_inventory(&[OWN_DNS4, OWN_DNS4]));
        assert!(!cleanup_dns_inventory(&[ObservedDns::Address(
            "fec0:0:0:ffff::1".parse().unwrap()
        )]));
    }

    #[test]
    fn ipv4_interface_set_normalizes_site_prefix_without_changing_ipv6() {
        let mut row = MIB_IPINTERFACE_ROW {
            Family: AF_INET,
            SitePrefixLength: 64,
            Metric: 17,
            ..Default::default()
        };
        normalize_interface_set_row(&mut row);
        assert_eq!(row.SitePrefixLength, 0);
        assert_eq!(row.Metric, 17);
        row.Family = AF_INET6;
        row.SitePrefixLength = 64;
        normalize_interface_set_row(&mut row);
        assert_eq!(row.SitePrefixLength, 64);
        assert_eq!(row.Metric, 17);
    }

    #[test]
    fn address_encoding_and_reserved_prefix_collisions() {
        for ip in [SOURCE4.into(), DNS4.into(), SOURCE6.into(), DNS6.into()] {
            assert_eq!(decode(&sockaddr(ip)), Some(ip));
            assert!(pool_conflict(ip, if ip.is_ipv4() { 32 } else { 128 }));
        }
        assert!(pool_conflict("198.18.0.0".parse().unwrap(), 15));
        assert!(pool_conflict("fd54:6865::".parse().unwrap(), 32));
        assert!(!pool_conflict("192.168.0.0".parse().unwrap(), 16));
        assert!(!pool_conflict("2001:db8::".parse().unwrap(), 32));
    }
}
