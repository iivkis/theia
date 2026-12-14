//! Exact WFP tuple condition construction and native readback.
use super::{
    check, denied, exact_marker, exact_name, exact_security, guid, marker, name, same, Allocated,
    Engine, GuardPlan, Key,
};
use crate::net::address::allowed_destination;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    ptr,
};
use windows_sys::{core::GUID, Win32::NetworkManagement::WindowsFilteringPlatform::*};
pub(super) const PERMIT_WEIGHT: u64 = 0x9000_0000_0000_0000;
pub(super) const MAX_BLOB: usize = 65536;
pub(super) struct Identity {
    pub app: Vec<u8>,
    pub user: Vec<u8>,
}
pub(super) fn blob(data: &[u8]) -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: data.len() as u32,
        data: data.as_ptr().cast_mut(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Tuple {
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub protocol: u8,
    pub luid: u64,
}
pub(super) fn valid_local(address: SocketAddr) -> bool {
    address.port() != 0
        && !address.ip().is_unspecified()
        && !address.ip().is_multicast()
        && !address.ip().is_loopback()
        && !matches!(address, SocketAddr::V6(v6) if v6.scope_id() != 0 || v6.flowinfo() != 0
            || v6.ip().to_ipv4_mapped().is_some() || v6.ip().is_unicast_link_local())
}
impl Tuple {
    pub(super) fn validate(self) -> io::Result<()> {
        if !valid_local(self.local)
            || !valid_local(self.peer)
            || !allowed_destination(self.peer.ip(), false)
            || self.local == self.peer
            || self.local.is_ipv4() != self.peer.is_ipv4()
            || !matches!(self.protocol, 6 | 17)
            || self.luid == 0
        {
            return Err(denied());
        }
        Ok(())
    }
}
pub(super) fn cond(
    key: GUID,
    ty: FWP_DATA_TYPE,
    value: FWP_CONDITION_VALUE0_0,
) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: key,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: ty,
            Anonymous: value,
        },
    }
}
pub(super) fn ip_condition(
    key: GUID,
    ip: IpAddr,
    v6: &mut FWP_BYTE_ARRAY16,
) -> FWPM_FILTER_CONDITION0 {
    match ip {
        IpAddr::V4(ip) => cond(
            key,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: u32::from(ip),
            },
        ),
        IpAddr::V6(ip) => {
            v6.byteArray16 = ip.octets();
            cond(
                key,
                FWP_BYTE_ARRAY16_TYPE,
                FWP_CONDITION_VALUE0_0 { byteArray16: v6 },
            )
        }
    }
}
pub(super) fn with_filter<T>(
    plan: &GuardPlan,
    identity: &Identity,
    tuple: Tuple,
    key: Key,
    inbound: bool,
    f: impl FnOnce(&FWPM_FILTER0) -> io::Result<T>,
) -> io::Result<T> {
    tuple.validate()?;
    let (mut local6, mut peer6) = (FWP_BYTE_ARRAY16::default(), FWP_BYTE_ARRAY16::default());
    let mut luid = tuple.luid;
    let (mut app, mut user) = (blob(&identity.app), blob(&identity.user));
    let mut conditions = [
        ip_condition(
            FWPM_CONDITION_IP_LOCAL_ADDRESS,
            tuple.local.ip(),
            &mut local6,
        ),
        ip_condition(
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            tuple.peer.ip(),
            &mut peer6,
        ),
        cond(
            FWPM_CONDITION_IP_LOCAL_PORT,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 {
                uint16: tuple.local.port(),
            },
        ),
        cond(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 {
                uint16: tuple.peer.port(),
            },
        ),
        cond(
            FWPM_CONDITION_IP_PROTOCOL,
            FWP_UINT8,
            FWP_CONDITION_VALUE0_0 {
                uint8: tuple.protocol,
            },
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
    let layer = match (tuple.peer.is_ipv4(), inbound) {
        (true, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        (true, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        (false, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        (false, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    };
    let mut display = name();
    let mut weight = PERMIT_WEIGHT;
    let rule = FWPM_FILTER0 {
        filterKey: guid(key),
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
        // Soft permit only. Never set CLEAR_ACTION_RIGHT.
        ..Default::default()
    };
    f(&rule)
}

/// An application can traverse only the exact captured Wintun path.
/// A physical NIC is never granted this exception. No raw target bypass.
pub(super) fn with_capture_filter<T>(
    plan: &GuardPlan,
    luid: u64,
    key: Key,
    index: usize,
    f: impl FnOnce(&FWPM_FILTER0) -> io::Result<T>,
) -> io::Result<T> {
    use crate::routing::wintun::capture::{SOURCE4, SOURCE6};
    if luid == 0 || index >= 8 {
        return Err(denied());
    }
    let layer = [
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    ][index / 2];
    let local: IpAddr = if index < 4 {
        SOURCE4.into()
    } else {
        SOURCE6.into()
    };
    let mut local6 = FWP_BYTE_ARRAY16::default();
    let mut luid = luid;
    let mut conditions = [
        ip_condition(FWPM_CONDITION_IP_LOCAL_ADDRESS, local, &mut local6),
        cond(
            FWPM_CONDITION_IP_LOCAL_INTERFACE,
            FWP_UINT64,
            FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
        ),
        cond(
            FWPM_CONDITION_IP_PROTOCOL,
            FWP_UINT8,
            FWP_CONDITION_VALUE0_0 {
                uint8: if index.is_multiple_of(2) { 6 } else { 17 },
            },
        ),
    ];
    let mut display = name();
    let mut weight = PERMIT_WEIGHT;
    let rule = FWPM_FILTER0 {
        filterKey: guid(key),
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

fn equal_blob(a: *const FWP_BYTE_BLOB, b: *const FWP_BYTE_BLOB) -> bool {
    unsafe {
        let (Some(a), Some(b)) = (a.as_ref(), b.as_ref()) else {
            return false;
        };
        a.size == b.size
            && (1..=MAX_BLOB).contains(&(a.size as usize))
            && !a.data.is_null()
            && !b.data.is_null()
            && std::slice::from_raw_parts(a.data, a.size as usize)
                == std::slice::from_raw_parts(b.data, b.size as usize)
    }
}
fn equal_condition(a: &FWPM_FILTER_CONDITION0, b: &FWPM_FILTER_CONDITION0) -> bool {
    if !same(a.fieldKey, b.fieldKey)
        || a.matchType != FWP_MATCH_EQUAL
        || b.matchType != FWP_MATCH_EQUAL
        || a.conditionValue.r#type != b.conditionValue.r#type
    {
        return false;
    }
    let (x, y) = (a.conditionValue.Anonymous, b.conditionValue.Anonymous);
    unsafe {
        match a.conditionValue.r#type {
            FWP_UINT8 => x.uint8 == y.uint8,
            FWP_UINT16 => x.uint16 == y.uint16,
            FWP_UINT32 => x.uint32 == y.uint32,
            FWP_UINT64 => !x.uint64.is_null() && !y.uint64.is_null() && *x.uint64 == *y.uint64,
            FWP_BYTE_ARRAY16_TYPE => {
                !x.byteArray16.is_null()
                    && !y.byteArray16.is_null()
                    && (*x.byteArray16).byteArray16 == (*y.byteArray16).byteArray16
            }
            FWP_BYTE_BLOB_TYPE => equal_blob(x.byteBlob, y.byteBlob),
            FWP_SECURITY_DESCRIPTOR_TYPE => equal_blob(x.sd, y.sd),
            _ => false,
        }
    }
}

// BFE may index ALE filters during serialization. Native capture readback
// observes inbound indexing; native carrier readback also observes indexed
// outbound TCP with all eight conditions intact. This is a lookup property,
// not an action or scope change. Accept it only on our four ALE permit
// layers; never mask disabled, clear-action-right, persistent or other bits.
fn exact_permit_flags(layer: GUID, flags: u32) -> bool {
    flags == 0
        || (flags == FWPM_FILTER_FLAG_INDEXED
            && (same(layer, FWPM_LAYER_ALE_AUTH_CONNECT_V4)
                || same(layer, FWPM_LAYER_ALE_AUTH_CONNECT_V6)
                || same(layer, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4)
                || same(layer, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6)))
}

pub(super) fn verify(engine: &Engine, plan: &GuardPlan, expected: &FWPM_FILTER0) -> io::Result<()> {
    let mut actual = Allocated::<FWPM_FILTER0>::empty();
    check(unsafe { FwpmFilterGetByKey0(engine.0, &expected.filterKey, &mut actual.0) })?;
    let actual = actual.as_ref()?;
    if !same(actual.filterKey, expected.filterKey)
        || !same(actual.layerKey, expected.layerKey)
        || !same(actual.subLayerKey, expected.subLayerKey)
        || expected.flags != 0
        || !exact_permit_flags(expected.layerKey, actual.flags)
        || !actual.providerKey.is_null()
        || !exact_marker(actual.providerData, plan)
        || !exact_name(actual.displayData)
        || actual.action.r#type != FWP_ACTION_PERMIT
        || unsafe { actual.Anonymous.rawContext } != 0
        || !actual.reserved.is_null()
        || actual.weight.r#type != FWP_UINT64
        || actual.numFilterConditions != expected.numFilterConditions
        || actual.filterCondition.is_null()
    {
        return Err(denied());
    }
    let weight = unsafe { actual.weight.Anonymous.uint64 };
    if weight.is_null() || unsafe { *weight } != PERMIT_WEIGHT {
        return Err(denied());
    }
    let count = expected.numFilterConditions as usize;
    let a = unsafe { std::slice::from_raw_parts(actual.filterCondition, count) };
    let b = unsafe { std::slice::from_raw_parts(expected.filterCondition, count) };
    if b.iter().any(|wanted| {
        a.iter()
            .filter(|found| equal_condition(found, wanted))
            .count()
            != 1
    }) || !exact_security(engine, &expected.filterKey, false)?
    {
        return Err(denied());
    }
    Ok(())
}

// Run inside the existing native machine-plan test's abort-only WFP
// transaction. Never publish filters or alter the runner's live policy.
// Use a synthetic LUID: this is a kernel serialization/readback test,
// not an assertion that packets traverse a real capture interface.
#[cfg(test)]
pub(super) fn assert_native_capture_readback(engine: &Engine, plan: &GuardPlan) {
    use super::{fresh, Security};
    use ring::rand::SystemRandom;

    let security = Security::new().unwrap();
    let mut failures = 0;
    for index in 0..8 {
        let key = fresh(&SystemRandom::new()).unwrap();
        with_capture_filter(plan, 42, key, index, |expected| {
            check(unsafe {
                FwpmFilterAdd0(engine.0, expected, security.0, ptr::null_mut())
            })?;
            let mut raw = Allocated::<FWPM_FILTER0>::empty();
            check(unsafe {
                FwpmFilterGetByKey0(engine.0, &expected.filterKey, &mut raw.0)
            })?;
            let actual = raw.as_ref()?;
            // Print only fixed test metadata and equivalence predicates.
            // These are not runtime identities, addresses or security bytes.
            eprintln!(
                "native capture readback: index={index} flags={} count={} layer={} sublayer={} marker={} name={} action={} weight_type={} context_zero={} provider_absent={} reserved_absent={} security={}",
                actual.flags,
                actual.numFilterConditions,
                same(actual.layerKey, expected.layerKey),
                same(actual.subLayerKey, expected.subLayerKey),
                exact_marker(actual.providerData, plan),
                exact_name(actual.displayData),
                actual.action.r#type,
                actual.weight.r#type,
                unsafe { actual.Anonymous.rawContext == 0 },
                actual.providerKey.is_null(),
                actual.reserved.is_null(),
                exact_security(engine, &expected.filterKey, false)?
            );
            if !actual.filterCondition.is_null() && actual.numFilterConditions <= 8 {
                let found = unsafe {
                    std::slice::from_raw_parts(
                        actual.filterCondition,
                        actual.numFilterConditions as usize,
                    )
                };
                let wanted = unsafe {
                    std::slice::from_raw_parts(
                        expected.filterCondition,
                        expected.numFilterConditions as usize,
                    )
                };
                for (field, condition) in wanted.iter().enumerate() {
                    let matched = found.iter().find(|c| same(c.fieldKey, condition.fieldKey));
                    eprintln!(
                        "native capture condition: index={index} field={field} expected_type={} actual_type={:?} match_type={:?} exact={}",
                        condition.conditionValue.r#type,
                        matched.map(|c| c.conditionValue.r#type),
                        matched.map(|c| c.matchType),
                        matched.is_some_and(|c| equal_condition(c, condition))
                    );
                }
            }
            if verify(engine, plan, expected).is_err() {
                failures += 1;
            } else {
                // A different expected interface must never authorize the
                // same kernel filter, even though its key remains equal.
                with_capture_filter(plan, 43, key, index, |wrong| {
                    assert!(verify(engine, plan, wrong).is_err());
                    Ok(())
                })?;
            }
            check(unsafe { FwpmFilterDeleteByKey0(engine.0, &expected.filterKey) })?;
            Ok(())
        })
        .unwrap();
    }
    assert_eq!(failures, 0, "native capture filter readback mismatch");
}

// Same carrier condition constructor and exact native verification used
// in the service. No live filter is committed and no endpoint is dialed.
#[cfg(test)]
pub(super) fn assert_native_carrier_readback(engine: &Engine, plan: &GuardPlan) {
    use super::{fresh, identity::SERVICE_SID, Security};
    use ring::rand::SystemRandom;

    let identity = Identity::for_app_sid(&std::env::current_exe().unwrap(), SERVICE_SID).unwrap();
    let security = Security::new().unwrap();
    let rng = SystemRandom::new();
    for (local, peer) in [
        ("192.0.2.1:49126", "11.77.1.2:49003"),
        ("[2001:db8::1]:49126", "[2001:4860:77:2::2]:49003"),
    ] {
        for protocol in [6, 17] {
            for inbound in [false, true] {
                let tuple = Tuple {
                    local: local.parse().unwrap(),
                    peer: peer.parse().unwrap(),
                    protocol,
                    luid: 42,
                };
                let key = fresh(&rng).unwrap();
                with_filter(plan, &identity, tuple, key, inbound, |expected| {
                    check(unsafe {
                        FwpmFilterAdd0(engine.0, expected, security.0, ptr::null_mut())
                    })?;
                    let mut raw = Allocated::<FWPM_FILTER0>::empty();
                    check(unsafe {
                        FwpmFilterGetByKey0(engine.0, &expected.filterKey, &mut raw.0)
                    })?;
                    let actual = raw.as_ref()?;
                    eprintln!(
                        "native carrier readback: ipv4={} protocol={} inbound={} flags={} conditions={}",
                        tuple.local.is_ipv4(), protocol, inbound, actual.flags, actual.numFilterConditions
                    );
                    if !actual.filterCondition.is_null() && actual.numFilterConditions == 8 {
                        let found = unsafe { std::slice::from_raw_parts(actual.filterCondition, 8) };
                        let wanted = unsafe { std::slice::from_raw_parts(expected.filterCondition, 8) };
                        for (field, condition) in wanted.iter().enumerate() {
                            let matched = found.iter().find(|c| same(c.fieldKey, condition.fieldKey));
                            eprintln!("native carrier condition: field={field} exact={}",
                                matched.is_some_and(|c| equal_condition(c, condition)));
                        }
                    }
                    verify(engine, plan, expected)?;
                    // Indexing must not hide a changed endpoint, protocol,
                    // identity, or interface; verify each against the same
                    // native filter, rather than a synthetic comparison.
                    let changed_peer = SocketAddr::new(tuple.peer.ip(), tuple.peer.port() + 1);
                    for wrong_tuple in [
                        Tuple { peer: changed_peer, ..tuple },
                        Tuple { protocol: if protocol == 6 { 17 } else { 6 }, ..tuple },
                    ] {
                        with_filter(plan, &identity, wrong_tuple, key, inbound, |wrong| {
                            assert!(verify(engine, plan, wrong).is_err());
                            Ok(())
                        })?;
                    }
                    with_filter(plan, &identity, Tuple { luid: 43, ..tuple }, key, inbound, |wrong| {
                        assert!(verify(engine, plan, wrong).is_err());
                        Ok(())
                    })?;
                    let mut wrong_identity = Identity {
                        app: identity.app.clone(),
                        user: identity.user.clone(),
                    };
                    assert!(!wrong_identity.app.is_empty());
                    wrong_identity.app[0] ^= 1;
                    with_filter(plan, &wrong_identity, tuple, key, inbound, |wrong| {
                        assert!(verify(engine, plan, wrong).is_err());
                        Ok(())
                    })?;
                    check(unsafe { FwpmFilterDeleteByKey0(engine.0, &expected.filterKey) })?;
                    Ok(())
                }).unwrap();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    #[test]
    fn only_exact_ale_indexing_is_an_equivalent_soft_permit_representation() {
        for layer in [
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ] {
            assert!(exact_permit_flags(layer, 0));
            assert!(exact_permit_flags(layer, FWPM_FILTER_FLAG_INDEXED));
            // Reject every other individual bit, including unknown bits,
            // even when combined with the otherwise allowed indexing bit.
            for bit in 0..32 {
                let flag = 1u32 << bit;
                if flag != FWPM_FILTER_FLAG_INDEXED {
                    assert!(!exact_permit_flags(layer, flag));
                    assert!(!exact_permit_flags(layer, flag | FWPM_FILTER_FLAG_INDEXED));
                }
            }
        }
        assert!(!exact_permit_flags(
            FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
            FWPM_FILTER_FLAG_INDEXED
        ));
    }

    #[test]
    fn tuple_must_be_exact_and_family_compatible() {
        let tuple = Tuple {
            local: "192.168.1.3:51234".parse().unwrap(),
            peer: "1.1.1.1:443".parse().unwrap(),
            protocol: 6,
            luid: 7,
        };
        tuple.validate().unwrap();
        for local in [
            "0.0.0.0:51234",
            "127.0.0.1:51234",
            "192.168.1.3:0",
            "[::1]:51234",
        ] {
            assert!(Tuple {
                local: local.parse().unwrap(),
                ..tuple
            }
            .validate()
            .is_err());
        }
        assert!(Tuple { luid: 0, ..tuple }.validate().is_err());
        assert!(Tuple {
            peer: "192.168.1.4:443".parse().unwrap(),
            ..tuple
        }
        .validate()
        .is_err());
    }
    #[test]
    fn capture_permits_require_exact_interface_and_virtual_source() {
        let plan = GuardPlan::fresh().unwrap();
        let key = super::super::fresh(&SystemRandom::new()).unwrap();
        assert!(with_capture_filter(&plan, 0, key, 0, |_| Ok(())).is_err());
        assert!(with_capture_filter(&plan, 1, key, 8, |_| Ok(())).is_err());
        for index in 0..8 {
            with_capture_filter(&plan, 42, key, index, |rule| {
                assert_eq!(rule.flags, 0);
                assert_eq!(rule.numFilterConditions, 3);
                let conditions = unsafe { std::slice::from_raw_parts(rule.filterCondition, 3) };
                assert!(same(
                    conditions[0].fieldKey,
                    FWPM_CONDITION_IP_LOCAL_ADDRESS
                ));
                assert!(same(
                    conditions[1].fieldKey,
                    FWPM_CONDITION_IP_LOCAL_INTERFACE
                ));
                assert_eq!(
                    unsafe { *conditions[1].conditionValue.Anonymous.uint64 },
                    42
                );
                assert_eq!(
                    unsafe { conditions[2].conditionValue.Anonymous.uint8 },
                    if index.is_multiple_of(2) { 6 } else { 17 }
                );
                Ok(())
            })
            .unwrap();
        }
    }

    #[test]
    fn soft_permits_have_all_eight_exact_conditions() {
        let plan = GuardPlan::fresh().unwrap();
        let identity = Identity {
            app: vec![1, 2],
            user: vec![3, 4],
        };
        let tuple = Tuple {
            local: "[2001:4860::1]:51234".parse().unwrap(),
            peer: "[2606:4700::1111]:443".parse().unwrap(),
            protocol: 17,
            luid: 9,
        };
        with_filter(
            &plan,
            &identity,
            tuple,
            super::super::fresh(&SystemRandom::new()).unwrap(),
            false,
            |rule| {
                assert_eq!(rule.flags, 0);
                assert_eq!(rule.action.r#type, FWP_ACTION_PERMIT);
                assert_eq!(rule.numFilterConditions, 8);
                let conditions = unsafe { std::slice::from_raw_parts(rule.filterCondition, 8) };
                for c in conditions {
                    assert!(equal_condition(c, c));
                    assert_eq!(
                        conditions
                            .iter()
                            .filter(|other| same(c.fieldKey, other.fieldKey))
                            .count(),
                        1
                    );
                }
                Ok(())
            },
        )
        .unwrap();
    }
}
