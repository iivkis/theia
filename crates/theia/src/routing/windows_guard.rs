//! Native persistent WFP baseline for local Anti-DPI, independent of any Wintun
//! handle or process lifetime. The owner must durably persist the plan
//! before installing it and retain it until confirmed release.
//! No product activation here: the machine owner must establish the
//! control-plane, live permits and capture before opening admission.

mod continuity;
pub mod journal;
mod link_control;
pub mod owner;
mod permit;
pub mod recovery;
pub mod registrar;
pub mod service;

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::{ffi::c_void, io, ptr};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{
            LocalFree, FWP_E_FILTER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, GENERIC_ALL, HANDLE,
        },
        NetworkManagement::WindowsFilteringPlatform::*,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            GetAce, GetSecurityDescriptorControl, IsValidAcl, IsWellKnownSid,
            WinAuthenticatedUserSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
            ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION,
            OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
        },
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
};

// The registered WFP name is checked on readback and recovery; it is
// deliberately not the public product name.
const PERSISTENT_GUARD_IDENTITY: &str = "Theia F-20 persistent machine guard v1";
const BLOCK_WEIGHT: u64 = 0x1000_0000_0000_0000;
const SUB_WEIGHT: u16 = 0x8a00;
const COUNT: usize = 24;
const LOOPBACK_WEIGHT: u64 = 0x9000_0000_0000_0000;
// STANDARD_RIGHTS_REQUIRED plus all eleven FWPM_ACTRL_* rights.
const FWPM_ALL: u32 = 0x000f_07ff;
type Key = [u8; 16];

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn guid(key: Key) -> GUID {
    GUID::from_u128(u128::from_be_bytes(key))
}

fn same(a: GUID, b: GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn fresh(rng: &SystemRandom) -> io::Result<Key> {
    let mut key = [0; 16];
    rng.fill(&mut key).map_err(|_| denied())?;
    key[6] = (key[6] & 15) | 64;
    key[8] = (key[8] & 63) | 128;
    Ok(key)
}

/// Serializable exact object identity, not a grant or user-supplied policy.
/// The protected machine journal is responsible for authenticating this plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardPlan {
    sublayer: Key,
    marker: Key,
    filters: [Key; COUNT],
}

impl GuardPlan {
    pub fn fresh() -> io::Result<Self> {
        let rng = SystemRandom::new();
        let mut filters = [[0; 16]; COUNT];
        for key in &mut filters {
            *key = fresh(&rng)?;
        }
        let plan = Self {
            sublayer: fresh(&rng)?,
            marker: fresh(&rng)?,
            filters,
        };
        plan.validate()?;
        Ok(plan)
    }

    fn validate(&self) -> io::Result<()> {
        let keys = std::iter::once(self.sublayer)
            .chain(std::iter::once(self.marker))
            .chain(self.filters);
        let mut seen = std::collections::HashSet::with_capacity(COUNT + 2);
        for key in keys {
            if key[6] >> 4 != 4 || key[8] >> 6 != 2 || !seen.insert(key) {
                return Err(denied());
            }
        }
        Ok(())
    }

    pub fn sublayer_key(&self) -> GUID {
        guid(self.sublayer)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation {
    Absent,
    Exact,
    Conflict,
}

#[derive(Clone, Copy)]
struct Rule {
    layer: GUID,
    sublayer: GUID,
    key: GUID,
    flags: u32,
    protocol: u8,
    loopback: bool,
}

fn rule(plan: &GuardPlan, index: usize) -> Rule {
    // Separate persistent ALE and boot transport filters. The latter must
    // not remain persistent at transport and shadow live ALE permits.
    let slot = index % 16;
    let loopback = index >= 16;
    let layer = [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
        FWPM_LAYER_INBOUND_TRANSPORT_V4,
        FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
        FWPM_LAYER_INBOUND_TRANSPORT_V6,
    ][slot / 2];
    let boot = (8..16).contains(&index);
    Rule {
        layer,
        sublayer: if boot {
            FWPM_SUBLAYER_UNIVERSAL
        } else {
            plan.sublayer_key()
        },
        key: guid(plan.filters[index]),
        flags: if boot {
            FWPM_FILTER_FLAG_BOOTTIME
        } else {
            FWPM_FILTER_FLAG_PERSISTENT
        },
        protocol: if slot.is_multiple_of(2) { 6 } else { 17 },
        loopback,
    }
}

impl Rule {
    fn weight(self) -> u64 {
        if self.loopback {
            LOOPBACK_WEIGHT
        } else {
            BLOCK_WEIGHT
        }
    }
    fn action(self) -> FWP_ACTION_TYPE {
        if self.loopback {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        }
    }
    fn count(self) -> usize {
        if self.loopback {
            2
        } else {
            1
        }
    }
    fn conditions(self) -> [FWPM_FILTER_CONDITION0; 2] {
        [
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint8: self.protocol,
                    },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_ALL_SET,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                },
            },
        ]
    }
}

struct Engine(HANDLE);
impl Engine {
    fn open() -> io::Result<Self> {
        Self::open_with_flags(0)
    }
    fn open_with_flags(flags: u32) -> io::Result<Self> {
        let session = FWPM_SESSION0 {
            flags,
            txnWaitTimeoutInMSec: 3000,
            ..Default::default()
        };
        let mut handle = ptr::null_mut();
        check(unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut handle,
            )
        })?;
        if handle.is_null() {
            return Err(denied());
        }
        Ok(Self(handle))
    }

    fn close(&mut self) -> io::Result<()> {
        if !self.0.is_null() {
            check(unsafe { FwpmEngineClose0(self.0) })?;
            self.0 = ptr::null_mut();
        }
        Ok(())
    }

    fn transaction(&self, readonly: bool) -> io::Result<Transaction<'_>> {
        check(unsafe {
            FwpmTransactionBegin0(self.0, if readonly { FWPM_TXN_READ_ONLY } else { 0 })
        })?;
        Ok(Transaction {
            engine: self,
            active: true,
        })
    }
}
impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

struct Transaction<'a> {
    engine: &'a Engine,
    active: bool,
}
impl Transaction<'_> {
    fn commit(mut self) -> io::Result<()> {
        check(unsafe { FwpmTransactionCommit0(self.engine.0) })?;
        self.active = false;
        Ok(())
    }
}
impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                FwpmTransactionAbort0(self.engine.0);
            }
        }
    }
}

struct Allocated<T>(*mut T);
impl<T> Allocated<T> {
    fn empty() -> Self {
        Self(ptr::null_mut())
    }
    fn as_ref(&self) -> io::Result<&T> {
        unsafe { self.0.as_ref() }.ok_or_else(denied)
    }
}
impl<T> Drop for Allocated<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut raw = self.0.cast::<c_void>();
            unsafe {
                FwpmFreeMemory0(&mut raw);
            }
        }
    }
}

struct Security(PSECURITY_DESCRIPTOR);
impl Security {
    fn new() -> io::Result<Self> {
        Self::from_sddl("O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)")
    }
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut sd = ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if sd.is_null() {
            return Err(denied());
        }
        Ok(Self(sd))
    }
}
impl Drop for Security {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

fn exact_security(engine: &Engine, key: &GUID, sublayer: bool) -> io::Result<bool> {
    let mut owner: PSID = ptr::null_mut();
    let mut group: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor = Allocated::<c_void>::empty();
    let info = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    check(unsafe {
        if sublayer {
            FwpmSubLayerGetSecurityInfoByKey0(
                engine.0,
                key,
                info,
                &mut owner,
                &mut group,
                &mut dacl,
                ptr::null_mut(),
                &mut descriptor.0,
            )
        } else {
            FwpmFilterGetSecurityInfoByKey0(
                engine.0,
                key,
                info,
                &mut owner,
                &mut group,
                &mut dacl,
                ptr::null_mut(),
                &mut descriptor.0,
            )
        }
    })?;
    Ok(exact_admin_acl(descriptor.0, owner, group, dacl, FWPM_ALL))
}

// Also used by the protected registry/mutex owner; the allocator remains
// the responsibility of the caller of the native security query.
fn exact_admin_acl(
    descriptor: PSECURITY_DESCRIPTOR,
    owner: PSID,
    group: PSID,
    dacl: *mut ACL,
    expected_access: u32,
) -> bool {
    exact_machine_acl(descriptor, owner, group, dacl, expected_access, None)
}

fn exact_machine_acl(
    descriptor: PSECURITY_DESCRIPTOR,
    owner: PSID,
    group: PSID,
    dacl: *mut ACL,
    expected_access: u32,
    public_read: Option<u32>,
) -> bool {
    if descriptor.is_null() || owner.is_null() || group.is_null() || dacl.is_null() {
        return false;
    }
    // SAFETY: BFE owns this entire returned descriptor and its ACL/SIDs
    // until Allocated drops; validate before traversing the two ACEs.
    unsafe {
        if IsWellKnownSid(owner, WinBuiltinAdministratorsSid) == 0
            || IsWellKnownSid(group, WinBuiltinAdministratorsSid) == 0
            || IsValidAcl(dacl) == 0
            || (*dacl).AceCount != 2 + u16::from(public_read.is_some())
        {
            return false;
        }
        let mut control = 0;
        let mut revision = 0;
        if GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0
            || control & SE_DACL_PROTECTED == 0
        {
            return false;
        }
        let (mut system, mut admins, mut readers) = (false, false, false);
        for i in 0..u32::from((*dacl).AceCount) {
            let mut raw = ptr::null_mut();
            if GetAce(dacl, i, &mut raw) == 0 || raw.is_null() {
                return false;
            }
            let ace = &*raw.cast::<ACCESS_ALLOWED_ACE>();
            if ace.Header.AceType != 0 || ace.Header.AceFlags != 0 {
                return false;
            }
            let sid = ptr::addr_of!(ace.SidStart).cast_mut().cast();
            if IsWellKnownSid(sid, WinAuthenticatedUserSid) != 0
                && public_read == Some(ace.Mask)
                && !readers
            {
                readers = true;
                continue;
            }
            if ace.Mask != GENERIC_ALL && ace.Mask != expected_access {
                return false;
            }
            if IsWellKnownSid(sid, WinLocalSystemSid) != 0 && !system {
                system = true;
            } else if IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 && !admins {
                admins = true;
            } else {
                return false;
            }
        }
        system && admins && readers == public_read.is_some()
    }
}

fn name() -> Vec<u16> {
    PERSISTENT_GUARD_IDENTITY
        .encode_utf16()
        .chain([0])
        .collect()
}
fn marker(plan: &GuardPlan) -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: 16,
        data: plan.marker.as_ptr().cast_mut(),
    }
}

fn exact_marker(blob: FWP_BYTE_BLOB, plan: &GuardPlan) -> bool {
    blob.size == 16
        && !blob.data.is_null()
        && unsafe { std::slice::from_raw_parts(blob.data, 16) } == plan.marker
}
fn exact_name(data: FWPM_DISPLAY_DATA0) -> bool {
    if data.name.is_null() || !data.description.is_null() {
        return false;
    }
    for (i, expected) in PERSISTENT_GUARD_IDENTITY
        .encode_utf16()
        .chain([0])
        .enumerate()
    {
        if unsafe { *data.name.add(i) } != expected {
            return false;
        }
    }
    true
}

fn exact_sub(s: &FWPM_SUBLAYER0, plan: &GuardPlan) -> bool {
    same(s.subLayerKey, plan.sublayer_key())
        && exact_name(s.displayData)
        && s.flags == FWPM_SUBLAYER_FLAG_PERSISTENT
        && s.providerKey.is_null()
        && exact_marker(s.providerData, plan)
        && s.weight == SUB_WEIGHT
}
fn exact_filter(f: &FWPM_FILTER0, r: Rule, plan: &GuardPlan) -> bool {
    let flags_ok = f.flags == r.flags
        || (r.flags == FWPM_FILTER_FLAG_BOOTTIME
            && f.flags == (r.flags | FWPM_FILTER_FLAG_DISABLED));
    if !same(f.filterKey, r.key)
        || !same(f.layerKey, r.layer)
        || !same(f.subLayerKey, r.sublayer)
        || !flags_ok
        || !f.providerKey.is_null()
        || !exact_marker(f.providerData, plan)
        || !exact_name(f.displayData)
        || f.action.r#type != r.action()
        || unsafe { f.Anonymous.rawContext } != 0
        || !f.reserved.is_null()
        || f.weight.r#type != FWP_UINT64
        || f.numFilterConditions != r.count() as u32
        || f.filterCondition.is_null()
    {
        return false;
    }
    unsafe {
        let weight = f.weight.Anonymous.uint64;
        if weight.is_null() || *weight != r.weight() {
            return false;
        }
        let conditions = std::slice::from_raw_parts(f.filterCondition, r.count());
        let mut protocol = false;
        let mut loopback = false;
        for c in conditions {
            if !protocol
                && same(c.fieldKey, FWPM_CONDITION_IP_PROTOCOL)
                && c.matchType == FWP_MATCH_EQUAL
                && c.conditionValue.r#type == FWP_UINT8
                && c.conditionValue.Anonymous.uint8 == r.protocol
            {
                protocol = true;
            } else if r.loopback
                && !loopback
                && same(c.fieldKey, FWPM_CONDITION_FLAGS)
                && c.matchType == FWP_MATCH_FLAGS_ALL_SET
                && c.conditionValue.r#type == FWP_UINT32
                && c.conditionValue.Anonymous.uint32 == FWP_CONDITION_FLAG_IS_LOOPBACK
            {
                loopback = true;
            } else {
                return false;
            }
        }
        protocol && loopback == r.loopback
    }
}

fn inspect(engine: &Engine, plan: &GuardPlan) -> io::Result<Observation> {
    let mut sub = Allocated::<FWPM_SUBLAYER0>::empty();
    let status = unsafe { FwpmSubLayerGetByKey0(engine.0, &plan.sublayer_key(), &mut sub.0) };
    let present = status != FWP_E_SUBLAYER_NOT_FOUND as u32;
    let mut any = present;
    let mut exact = false;
    if present {
        check(status)?;
        exact =
            exact_sub(sub.as_ref()?, plan) && exact_security(engine, &plan.sublayer_key(), true)?;
    }
    for i in 0..COUNT {
        let r = rule(plan, i);
        let mut filter = Allocated::<FWPM_FILTER0>::empty();
        let status = unsafe { FwpmFilterGetByKey0(engine.0, &r.key, &mut filter.0) };
        if status == FWP_E_FILTER_NOT_FOUND as u32 {
            exact = false;
            continue;
        }
        check(status)?;
        any = true;
        let matches =
            exact_filter(filter.as_ref()?, r, plan) && exact_security(engine, &r.key, false)?;
        exact &= matches;
    }
    Ok(if !any {
        Observation::Absent
    } else if exact {
        Observation::Exact
    } else {
        Observation::Conflict
    })
}

fn add(engine: &Engine, plan: &GuardPlan) -> io::Result<()> {
    let security = Security::new()?;
    let mut name = name();
    let display = FWPM_DISPLAY_DATA0 {
        name: name.as_mut_ptr(),
        description: ptr::null_mut(),
    };
    let sub = FWPM_SUBLAYER0 {
        subLayerKey: plan.sublayer_key(),
        displayData: display,
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        providerData: marker(plan),
        weight: SUB_WEIGHT,
        ..Default::default()
    };
    check(unsafe { FwpmSubLayerAdd0(engine.0, &sub, security.0) })?;
    for i in 0..COUNT {
        let r = rule(plan, i);
        let mut conditions = r.conditions();
        let mut weight = r.weight();
        let f = FWPM_FILTER0 {
            filterKey: r.key,
            displayData: display,
            flags: r.flags,
            providerData: marker(plan),
            layerKey: r.layer,
            subLayerKey: r.sublayer,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight,
                },
            },
            numFilterConditions: r.count() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: r.action(),
                ..Default::default()
            },
            ..Default::default()
        };
        check(unsafe { FwpmFilterAdd0(engine.0, &f, security.0, ptr::null_mut()) })?;
    }
    Ok(())
}

fn remove(engine: &Engine, plan: &GuardPlan) -> io::Result<()> {
    for i in 0..COUNT {
        check(unsafe { FwpmFilterDeleteByKey0(engine.0, &rule(plan, i).key) })?;
    }
    check(unsafe { FwpmSubLayerDeleteByKey0(engine.0, &plan.sublayer_key()) })
}

/// Readback only: an exact plan does not prove packet-path coverage.
pub fn observe(plan: &GuardPlan) -> io::Result<Observation> {
    plan.validate()?;
    let engine = Engine::open()?;
    let tx = engine.transaction(true)?;
    let result = inspect(&engine, plan)?;
    tx.commit()?;
    Ok(result)
}

/// Install only after durable protected intent. This is intentionally a
/// deny-only primitive; the owner must coordinate permits and recovery.
pub fn install(plan: &GuardPlan) -> io::Result<()> {
    plan.validate()?;
    let engine = Engine::open()?;
    let tx = engine.transaction(false)?;
    if inspect(&engine, plan)? != Observation::Absent {
        return Err(denied());
    }
    add(&engine, plan)?;
    if inspect(&engine, plan)? != Observation::Exact {
        return Err(denied());
    }
    tx.commit()?;
    if observe(plan)? != Observation::Exact {
        return Err(denied());
    }
    Ok(())
}

/// Must be called only after the owner has durably authorized release,
/// revoked live permits and verified capture cleanup. Never resets WFP.
pub fn release(plan: &GuardPlan) -> io::Result<()> {
    plan.validate()?;
    let engine = Engine::open()?;
    let tx = engine.transaction(false)?;
    match inspect(&engine, plan)? {
        Observation::Absent => {}
        Observation::Exact => remove(&engine, plan)?,
        Observation::Conflict => return Err(denied()),
    }
    if inspect(&engine, plan)? != Observation::Absent {
        return Err(denied());
    }
    tx.commit()?;
    if observe(plan)? != Observation::Absent {
        return Err(denied());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_plan_rejects_duplicate_and_invalid_keys() {
        let plan = GuardPlan::fresh().unwrap();
        let mut bad = plan.clone();
        bad.filters[0] = bad.marker;
        assert!(bad.validate().is_err());
        bad = plan.clone();
        bad.filters[0] = [0; 16];
        assert!(bad.validate().is_err());
        let serialized = toml::to_string(&plan).unwrap();
        assert_eq!(toml::from_str::<GuardPlan>(&serialized).unwrap(), plan);
    }

    #[test]
    fn persistent_and_boot_layers_have_separate_flags_and_keys() {
        let plan = GuardPlan::fresh().unwrap();
        for i in 0..COUNT {
            let r = rule(&plan, i);
            assert_eq!(r.protocol, if i % 2 == 0 { 6 } else { 17 });
            assert_eq!(
                r.flags,
                if (8..16).contains(&i) {
                    FWPM_FILTER_FLAG_BOOTTIME
                } else {
                    FWPM_FILTER_FLAG_PERSISTENT
                }
            );
            assert!(same(
                r.sublayer,
                if (8..16).contains(&i) {
                    FWPM_SUBLAYER_UNIVERSAL
                } else {
                    plan.sublayer_key()
                }
            ));
            assert_eq!(r.loopback, i >= 16);
            assert_eq!(
                r.action(),
                if i >= 16 {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                }
            );
            assert_eq!(r.count(), if i >= 16 { 2 } else { 1 });
            for j in 0..i {
                assert!(!same(r.key, rule(&plan, j).key));
            }
        }
    }

    #[test]
    fn loopback_is_soft_and_never_uses_boot_universal_sublayer() {
        let plan = GuardPlan::fresh().unwrap();
        for i in 16..COUNT {
            let rule = rule(&plan, i);
            assert!(same(rule.sublayer, plan.sublayer_key()));
            assert!(rule.weight() > BLOCK_WEIGHT);
            let conditions = rule.conditions();
            assert!(same(conditions[1].fieldKey, FWPM_CONDITION_FLAGS));
            assert_eq!(conditions[1].matchType, FWP_MATCH_FLAGS_ALL_SET);
            assert_eq!(
                unsafe { conditions[1].conditionValue.Anonymous.uint32 },
                FWP_CONDITION_FLAG_IS_LOOPBACK
            );
        }
    }

    // Independent kernel readback: do not derive expected filter semantics
    // from rule(), exact_filter(), or the production condition builder.
    fn assert_native_filter_matrix(engine: &Engine, plan: &GuardPlan) {
        let ale = [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ];
        let boot = [
            FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
            FWPM_LAYER_INBOUND_TRANSPORT_V4,
            FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
            FWPM_LAYER_INBOUND_TRANSPORT_V6,
        ];
        for (index, key) in plan.filters.iter().enumerate() {
            let mut raw = Allocated::<FWPM_FILTER0>::empty();
            check(unsafe { FwpmFilterGetByKey0(engine.0, &guid(*key), &mut raw.0) }).unwrap();
            let filter = raw.as_ref().unwrap();
            let (layer, flags, sublayer, action, weight, count) = match index {
                0..=7 => (
                    ale[index / 2],
                    FWPM_FILTER_FLAG_PERSISTENT,
                    plan.sublayer_key(),
                    FWP_ACTION_BLOCK,
                    0x1000_0000_0000_0000,
                    1,
                ),
                8..=15 => (
                    boot[(index - 8) / 2],
                    FWPM_FILTER_FLAG_BOOTTIME,
                    FWPM_SUBLAYER_UNIVERSAL,
                    FWP_ACTION_BLOCK,
                    0x1000_0000_0000_0000,
                    1,
                ),
                16..=23 => (
                    ale[(index - 16) / 2],
                    FWPM_FILTER_FLAG_PERSISTENT,
                    plan.sublayer_key(),
                    FWP_ACTION_PERMIT,
                    0x9000_0000_0000_0000,
                    2,
                ),
                _ => panic!("unexpected filter count"),
            };
            assert!(same(filter.layerKey, layer));
            assert!(same(filter.subLayerKey, sublayer));
            assert_eq!(filter.flags & !FWPM_FILTER_FLAG_DISABLED, flags);
            if flags == FWPM_FILTER_FLAG_PERSISTENT {
                assert_eq!(filter.flags, flags);
            }
            assert_eq!(filter.action.r#type, action);
            assert_eq!(filter.weight.r#type, FWP_UINT64);
            assert!(!filter.filterCondition.is_null());
            assert_eq!(filter.numFilterConditions, count);
            unsafe {
                let actual = filter.weight.Anonymous.uint64;
                assert!(!actual.is_null());
                assert_eq!(*actual, weight);
                let conditions = std::slice::from_raw_parts(filter.filterCondition, count as usize);
                let protocol = conditions
                    .iter()
                    .find(|c| same(c.fieldKey, FWPM_CONDITION_IP_PROTOCOL))
                    .unwrap();
                assert_eq!(protocol.matchType, FWP_MATCH_EQUAL);
                assert_eq!(protocol.conditionValue.r#type, FWP_UINT8);
                assert_eq!(
                    protocol.conditionValue.Anonymous.uint8,
                    if index.is_multiple_of(2) { 6 } else { 17 }
                );
                if count == 2 {
                    let loopback = conditions
                        .iter()
                        .find(|c| same(c.fieldKey, FWPM_CONDITION_FLAGS))
                        .unwrap();
                    assert_eq!(loopback.matchType, FWP_MATCH_FLAGS_ALL_SET);
                    assert_eq!(loopback.conditionValue.r#type, FWP_UINT32);
                    assert_eq!(
                        loopback.conditionValue.Anonymous.uint32,
                        FWP_CONDITION_FLAG_IS_LOOPBACK
                    );
                }
            }
        }
    }

    #[test]
    fn native_machine_plan_readback_and_conflict_abort_without_installing() {
        let plan = GuardPlan::fresh().unwrap();
        let engine = Engine::open().unwrap();
        {
            let _abort = engine.transaction(false).unwrap();
            assert_eq!(inspect(&engine, &plan).unwrap(), Observation::Absent);
            add(&engine, &plan).unwrap();
            assert_eq!(inspect(&engine, &plan).unwrap(), Observation::Exact);
            assert_native_filter_matrix(&engine, &plan);
            // An unrelated sublayer must survive removal of this exact
            // plan. All mutations stay inside the abort-only transaction.
            let foreign = GuardPlan::fresh().unwrap();
            let security = Security::new().unwrap();
            let mut title = name();
            let sub = FWPM_SUBLAYER0 {
                subLayerKey: foreign.sublayer_key(),
                displayData: FWPM_DISPLAY_DATA0 {
                    name: title.as_mut_ptr(),
                    description: ptr::null_mut(),
                },
                weight: 0x1234,
                ..Default::default()
            };
            check(unsafe { FwpmSubLayerAdd0(engine.0, &sub, security.0) }).unwrap();
            remove(&engine, &plan).unwrap();
            assert_eq!(inspect(&engine, &plan).unwrap(), Observation::Absent);
            let mut untouched = Allocated::<FWPM_SUBLAYER0>::empty();
            check(unsafe {
                FwpmSubLayerGetByKey0(engine.0, &foreign.sublayer_key(), &mut untouched.0)
            })
            .unwrap();
            assert_eq!(untouched.as_ref().unwrap().weight, 0x1234);
            check(unsafe { FwpmSubLayerDeleteByKey0(engine.0, &foreign.sublayer_key()) }).unwrap();
            add(&engine, &plan).unwrap();
            let mut other = plan.clone();
            other.marker = fresh(&SystemRandom::new()).unwrap();
            assert_eq!(inspect(&engine, &other).unwrap(), Observation::Conflict);
            check(unsafe { FwpmFilterDeleteByKey0(engine.0, &rule(&plan, 0).key) }).unwrap();
            assert_eq!(inspect(&engine, &plan).unwrap(), Observation::Conflict);
            // Never commit machine-wide blocks during this test.
        }
        assert_eq!(observe(&plan).unwrap(), Observation::Absent);
    }
}
