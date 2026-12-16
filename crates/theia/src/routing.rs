//! Shared route matching primitives for server and client.
//! No DNS, transport, file I/O or implicit bypass occurs in this module.
pub(crate) mod carrier_socket;
#[cfg(any(feature = "client-runtime", test))]
pub(crate) mod client_state;
#[cfg(all(any(feature = "native-ingress-lab", test), target_os = "linux"))]
pub mod dns_attribution;
#[cfg(any(feature = "client-runtime", test))]
pub(crate) mod dpi;
pub(crate) mod exchange;
#[cfg(any(feature = "client-runtime", test))]
pub(crate) mod flow;
pub mod geodata;
#[cfg(all(any(feature = "native-ingress-lab", test), target_os = "linux"))]
pub mod linux_attribution;
#[cfg(all(target_os = "linux", feature = "linux-ebpf-lab"))]
pub mod linux_bpf_loader;
#[cfg(all(any(feature = "native-ingress-lab", test), target_os = "linux"))]
pub mod linux_carrier;
#[cfg(all(any(feature = "native-ingress-lab", test), target_os = "linux"))]
pub mod linux_events;
#[cfg(all(any(feature = "native-ingress-lab", test), target_os = "linux"))]
pub mod linux_ingress;
#[cfg(all(any(feature = "native-ingress-lab", test), target_os = "linux"))]
pub mod linux_rules;
#[cfg(all(
    any(feature = "native-ingress-lab", test),
    any(
        target_os = "linux",
        all(target_os = "windows", target_arch = "x86_64")
    )
))]
pub(crate) mod native_dns;
#[cfg(all(any(feature = "native-ingress-lab", test), target_os = "linux"))]
pub mod nfqueue;
#[cfg(any(feature = "client-runtime", test))]
pub mod packet_modify;
#[cfg(any(feature = "client-runtime", test))]
pub(crate) mod policy_lease;
mod settings;
#[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
pub mod tcp_pump;
#[cfg(any(
    all(windows, feature = "client-runtime"),
    feature = "native-ingress-lab",
    test
))]
pub mod tun_ledger;
#[cfg(any(
    all(windows, feature = "client-runtime"),
    feature = "native-ingress-lab",
    test
))]
pub mod tun_lifecycle;
#[cfg(any(feature = "client-runtime", all(windows, test)))]
pub mod tun_stack;
#[cfg(any(all(feature = "native-ingress-lab", target_os = "windows"), test))]
pub mod windivert;
#[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
pub(crate) mod windows_carrier;
#[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
pub mod windows_guard;
#[cfg(all(windows, target_arch = "x86_64", any(feature = "client-runtime", test)))]
pub mod wintun;
pub use settings::Settings;
pub(crate) use theia_policy::{category_catalog, domain_name};
pub use theia_policy::{
    packet, snapshot, Action, ApplicationId, Classification, Evidence, PacketAction, Policy,
    RoutingError, Rule, GEOIP_URL, GEOSITE_URL,
};

// Shared bounded status wire contract, not the client flow runtime.
pub(crate) use theia_control::management::MAX_CLIENT_FLOWS;
pub(crate) const UDP_MODIFY_CAPABILITIES: &str = "QUIC v1, QUIC v2, STUN FINGERPRINT";

pub(crate) fn client_flow_summary(counts: Option<[u16; 4]>) -> String {
    match counts {
        Some([pending, pass, modify, redirect]) => format!(
            "Потоки: ожидают {pending} · Pass {pass} · Modify {modify} · Redirect {redirect}"
        ),
        None => "Состояние потоков не подтверждено".into(),
    }
}
