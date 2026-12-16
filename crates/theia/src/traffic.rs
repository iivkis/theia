//! Privacy-preserving, process-local application DATA accounting.
//! Counts complete relay writes/accepted frames, not IP/wire bytes or peer ACKs.
//! No per-destination state, payload, credentials, unbounded history or I/O.
use crate::Role;
use ratatui::{layout::Rect, Frame};
use std::sync::atomic::{AtomicU64, Ordering};
pub(crate) use theia_tui::traffic::routing_summary_from;

tokio::task_local! { pub(crate) static PROFILE_DIAGNOSTIC: (); }
#[cfg(any(windows, test))]
tokio::task_local! { pub(crate) static STANDALONE_METER: std::sync::Arc<Counters>; }

fn diagnostic() -> bool {
    let profile = PROFILE_DIAGNOSTIC.try_with(|_| ()).is_ok();
    #[cfg(any(windows, test))]
    {
        profile || STANDALONE_METER.try_with(|_| ()).is_ok()
    }
    #[cfg(not(any(windows, test)))]
    {
        profile
    }
}
static DIAGNOSTIC_COUNTERS: Counters = Counters::new();

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub active: u64,
    pub opened: u64,
    pub upload: u64,
    pub download: u64,
}

pub(crate) struct Counters {
    active: AtomicU64,
    opened: AtomicU64,
    upload: AtomicU64,
    download: AtomicU64,
}
impl Counters {
    pub(crate) const fn new() -> Self {
        Self {
            active: AtomicU64::new(0),
            opened: AtomicU64::new(0),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
        }
    }

    fn enter(&self) -> Relay<'_> {
        if PROFILE_DIAGNOSTIC.try_with(|_| ()).is_ok() {
            DIAGNOSTIC_COUNTERS.opened.fetch_add(1, Ordering::Relaxed);
            DIAGNOSTIC_COUNTERS.active.fetch_add(1, Ordering::Relaxed);
            return Relay::Shared(&DIAGNOSTIC_COUNTERS);
        }
        #[cfg(any(windows, test))]
        if let Ok(local) = STANDALONE_METER.try_with(Clone::clone) {
            local.opened.fetch_add(1, Ordering::Relaxed);
            local.active.fetch_add(1, Ordering::Relaxed);
            return Relay::Owned(local);
        }
        self.opened.fetch_add(1, Ordering::Relaxed);
        self.active.fetch_add(1, Ordering::Relaxed);
        Relay::Shared(self)
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        Snapshot {
            active: self.active.load(Ordering::Relaxed),
            opened: self.opened.load(Ordering::Relaxed),
            upload: self.upload.load(Ordering::Relaxed),
            download: self.download.load(Ordering::Relaxed),
        }
    }
}

pub(crate) enum Relay<'a> {
    Shared(&'a Counters),
    #[cfg(any(windows, test))]
    Owned(std::sync::Arc<Counters>),
}
impl Relay<'_> {
    fn counters(&self) -> &Counters {
        match self {
            Self::Shared(counters) => counters,
            #[cfg(any(windows, test))]
            Self::Owned(counters) => counters,
        }
    }
    pub(crate) fn upload(&self, bytes: usize) {
        self.counters()
            .upload
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }
    pub(crate) fn download(&self, bytes: usize) {
        self.counters()
            .download
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }
}
impl Drop for Relay<'_> {
    fn drop(&mut self) {
        self.counters().active.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[tokio::test]
async fn standalone_meter_is_per_session_and_diagnostics_do_not_enter_it() {
    use std::sync::Arc;
    let first = Arc::new(Counters::new());
    let second = Arc::new(Counters::new());
    STANDALONE_METER
        .scope(first.clone(), async {
            let relay = enter_direct();
            relay.upload(4);
            relay.download(8);
            PROFILE_DIAGNOSTIC
                .scope((), async {
                    let diagnostic = enter_direct();
                    diagnostic.upload(100);
                })
                .await;
        })
        .await;
    STANDALONE_METER
        .scope(second.clone(), async {
            let relay = enter_udp(Role::Client, false, true);
            relay.upload(2);
        })
        .await;
    assert_eq!(
        first.snapshot(),
        Snapshot {
            opened: 1,
            active: 0,
            upload: 4,
            download: 8
        }
    );
    assert_eq!(
        second.snapshot(),
        Snapshot {
            opened: 1,
            active: 0,
            upload: 2,
            download: 0
        }
    );
}

static SERVER_H2: Counters = Counters::new();
static SERVER_H3: Counters = Counters::new();
static CLIENT_H2: Counters = Counters::new();
static CLIENT_H3: Counters = Counters::new();
static CLIENT_DIRECT: Counters = Counters::new();
static CLIENT_BLOCKED: AtomicU64 = AtomicU64::new(0);
static DPI_FIRST_RESPONSE: AtomicU64 = AtomicU64::new(0);
static DPI_FALLBACK_OPEN: AtomicU64 = AtomicU64::new(0);
static DPI_FIRST_FAILURE: AtomicU64 = AtomicU64::new(0);
static UDP_DIRECT: Counters = Counters::new();
static UDP_CLIENT_H2: Counters = Counters::new();
static UDP_CLIENT_H3: Counters = Counters::new();
static UDP_SERVER_H2: Counters = Counters::new();
static UDP_SERVER_H3: Counters = Counters::new();
static UDP_QUIC: AtomicU64 = AtomicU64::new(0);
static UDP_STUN: AtomicU64 = AtomicU64::new(0);
static UDP_STUN_RESPONSE: AtomicU64 = AtomicU64::new(0);
static UDP_DPI_FALLBACK: AtomicU64 = AtomicU64::new(0);
static DPI_CACHE_HIT: AtomicU64 = AtomicU64::new(0);
static DPI_PROBE_OK: AtomicU64 = AtomicU64::new(0);
static DPI_PROBE_FAILED: AtomicU64 = AtomicU64::new(0);
static DPI_TLS_ALERT: AtomicU64 = AtomicU64::new(0);
static DPI_TIMEOUT: AtomicU64 = AtomicU64::new(0);
static UDP_VERIFIED_LOCAL: AtomicU64 = AtomicU64::new(0);
static UDP_QUEUE_DROP: AtomicU64 = AtomicU64::new(0);
static UDP_STUN_FALLBACK: AtomicU64 = AtomicU64::new(0);
static UDP_STUN_LOCAL: AtomicU64 = AtomicU64::new(0);
static UDP_STUN_FINGERPRINT: AtomicU64 = AtomicU64::new(0);
pub(crate) fn udp_stun_fingerprint() {
    if diagnostic() {
        return;
    }
    UDP_STUN_FINGERPRINT.fetch_add(1, Ordering::Relaxed);
}
static UDP_STUN_PROBE_OK: AtomicU64 = AtomicU64::new(0);
static UDP_STUN_PROBE_FAILED: AtomicU64 = AtomicU64::new(0);
static UDP_QUIC_V2_FALLBACK: AtomicU64 = AtomicU64::new(0);
pub(crate) fn udp_stun_local() {
    if diagnostic() {
        return;
    }
    UDP_STUN_LOCAL.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn udp_stun_probe(good: bool) {
    if diagnostic() {
        return;
    }
    (if good {
        &UDP_STUN_PROBE_OK
    } else {
        &UDP_STUN_PROBE_FAILED
    })
    .fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn udp_quic_v2_fallback() {
    if diagnostic() {
        return;
    }
    UDP_QUIC_V2_FALLBACK.fetch_add(1, Ordering::Relaxed);
}
static DPI_BIDIRECTIONAL: AtomicU64 = AtomicU64::new(0);
static UDP_PEER_REPLY: AtomicU64 = AtomicU64::new(0);
static UDP_PEER_FAILURE: AtomicU64 = AtomicU64::new(0);
static DPI_POLICY_STALE: AtomicU64 = AtomicU64::new(0);
static DPI_POST_HELLO_FAILURE: AtomicU64 = AtomicU64::new(0);
pub(crate) fn udp_peer_failure() {
    if diagnostic() {
        return;
    }
    UDP_PEER_FAILURE.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn dpi_policy_stale() {
    if diagnostic() {
        return;
    }
    DPI_POLICY_STALE.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn dpi_post_hello_failure() {
    if diagnostic() {
        return;
    }
    DPI_POST_HELLO_FAILURE.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn dpi_bidirectional() {
    if diagnostic() {
        return;
    }
    DPI_BIDIRECTIONAL.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn udp_peer_reply() {
    if diagnostic() {
        return;
    }
    UDP_PEER_REPLY.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn dpi_cache_hit() {
    if diagnostic() {
        return;
    }
    DPI_CACHE_HIT.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn dpi_probe(good: bool) {
    if diagnostic() {
        return;
    }
    (if good {
        &DPI_PROBE_OK
    } else {
        &DPI_PROBE_FAILED
    })
    .fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn dpi_tls_alert() {
    if diagnostic() {
        return;
    }
    DPI_TLS_ALERT.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn dpi_timeout() {
    if diagnostic() {
        return;
    }
    DPI_TIMEOUT.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn udp_verified_local() {
    if diagnostic() {
        return;
    }
    UDP_VERIFIED_LOCAL.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn udp_queue_drop() {
    if diagnostic() {
        return;
    }
    UDP_QUEUE_DROP.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn udp_stun_fallback() {
    if diagnostic() {
        return;
    }
    UDP_STUN_FALLBACK.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn enter_udp(role: Role, h3: bool, direct: bool) -> Relay<'static> {
    if direct {
        return UDP_DIRECT.enter();
    }
    (match (role, h3) {
        (Role::Client, false) => &UDP_CLIENT_H2,
        (Role::Client, true) => &UDP_CLIENT_H3,
        (Role::Server, false) => &UDP_SERVER_H2,
        (Role::Server, true) => &UDP_SERVER_H3,
    })
    .enter()
}
pub(crate) fn udp_quic_flow() {
    if diagnostic() {
        return;
    }
    UDP_QUIC.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn udp_stun_flow() {
    if diagnostic() {
        return;
    }
    UDP_STUN.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn udp_stun_response() {
    if diagnostic() {
        return;
    }
    UDP_STUN_RESPONSE.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn udp_dpi_fallback() {
    if diagnostic() {
        return;
    }
    UDP_DPI_FALLBACK.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn enter_direct() -> Relay<'static> {
    CLIENT_DIRECT.enter()
}
pub(crate) fn blocked() {
    if diagnostic() {
        return;
    }
    CLIENT_BLOCKED.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn dpi_first_response() {
    if diagnostic() {
        return;
    }
    DPI_FIRST_RESPONSE.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn dpi_fallback_open() {
    if diagnostic() {
        return;
    }
    DPI_FALLBACK_OPEN.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn dpi_first_failure() {
    if diagnostic() {
        return;
    }
    DPI_FIRST_FAILURE.fetch_add(1, Ordering::Relaxed);
}
pub(crate) fn routing_totals() -> [u64; 38] {
    let direct = CLIENT_DIRECT.snapshot();
    let proxied = snapshot(Role::Client);
    let udp = UDP_DIRECT.snapshot();
    let h2 = UDP_CLIENT_H2.snapshot();
    let h3 = UDP_CLIENT_H3.snapshot();
    [
        direct.upload,
        direct.download,
        proxied[0].upload.saturating_add(proxied[1].upload),
        proxied[0].download.saturating_add(proxied[1].download),
        CLIENT_BLOCKED.load(Ordering::Relaxed),
        direct.active,
        proxied[0].active.saturating_add(proxied[1].active),
        DPI_FIRST_RESPONSE.load(Ordering::Relaxed),
        DPI_FALLBACK_OPEN.load(Ordering::Relaxed),
        DPI_FIRST_FAILURE.load(Ordering::Relaxed),
        udp.upload,
        udp.download,
        h2.upload.saturating_add(h3.upload),
        h2.download.saturating_add(h3.download),
        udp.active,
        h2.active.saturating_add(h3.active),
        UDP_QUIC.load(Ordering::Relaxed),
        UDP_STUN.load(Ordering::Relaxed),
        UDP_STUN_RESPONSE.load(Ordering::Relaxed),
        UDP_DPI_FALLBACK.load(Ordering::Relaxed),
        DPI_CACHE_HIT.load(Ordering::Relaxed),
        DPI_PROBE_OK.load(Ordering::Relaxed),
        DPI_PROBE_FAILED.load(Ordering::Relaxed),
        DPI_TLS_ALERT.load(Ordering::Relaxed),
        DPI_TIMEOUT.load(Ordering::Relaxed),
        UDP_VERIFIED_LOCAL.load(Ordering::Relaxed),
        UDP_QUEUE_DROP.load(Ordering::Relaxed),
        UDP_STUN_FALLBACK.load(Ordering::Relaxed),
        DPI_BIDIRECTIONAL.load(Ordering::Relaxed),
        UDP_PEER_REPLY.load(Ordering::Relaxed),
        UDP_PEER_FAILURE.load(Ordering::Relaxed),
        DPI_POLICY_STALE.load(Ordering::Relaxed),
        DPI_POST_HELLO_FAILURE.load(Ordering::Relaxed),
        UDP_STUN_LOCAL.load(Ordering::Relaxed),
        UDP_STUN_PROBE_OK.load(Ordering::Relaxed),
        UDP_STUN_PROBE_FAILED.load(Ordering::Relaxed),
        UDP_QUIC_V2_FALLBACK.load(Ordering::Relaxed),
        UDP_STUN_FINGERPRINT.load(Ordering::Relaxed),
    ]
}

pub(crate) fn routing_summary() -> String {
    routing_summary_from(routing_totals())
}

fn counters(role: Role, h3: bool) -> &'static Counters {
    match (role, h3) {
        (Role::Server, false) => &SERVER_H2,
        (Role::Server, true) => &SERVER_H3,
        (Role::Client, false) => &CLIENT_H2,
        (Role::Client, true) => &CLIENT_H3,
    }
}
pub(crate) fn enter(role: Role, h3: bool) -> Relay<'static> {
    counters(role, h3).enter()
}
pub(crate) fn snapshot(role: Role) -> [Snapshot; 2] {
    [
        counters(role, false).snapshot(),
        counters(role, true).snapshot(),
    ]
}

// Composition boundary: the application chooses the process-local role
// and supplies aggregate snapshots; presentation owns only its sample history.
pub(crate) struct Monitor {
    role: Role,
    view: theia_tui::traffic::Monitor,
}

fn monitor_samples(role: Role) -> [theia_tui::traffic::Sample; 2] {
    snapshot(role).map(|sample| theia_tui::traffic::Sample {
        active: sample.active,
        opened: sample.opened,
        upload: sample.upload,
        download: sample.download,
    })
}

impl Monitor {
    pub(crate) fn new(role: Role) -> Self {
        Self {
            role,
            view: theia_tui::traffic::Monitor::new(monitor_samples(role)),
        }
    }

    pub(crate) fn poll(&mut self) {
        let role = self.role;
        self.view.poll(|| monitor_samples(role));
    }

    pub(crate) fn render(&self, frame: &mut Frame<'_>, area: Rect) {
        self.view.render(frame, area);
    }

    pub(crate) fn body(&self) -> String {
        self.view.body()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_two_directions_and_cancellation_without_leaking_active() {
        let c = Counters::new();
        {
            let a = c.enter();
            let b = c.enter();
            a.upload(12);
            b.download(23);
            assert_eq!(
                c.snapshot(),
                Snapshot {
                    active: 2,
                    opened: 2,
                    upload: 12,
                    download: 23
                }
            );
            drop(a);
            assert_eq!(c.snapshot().active, 1);
        }
        assert_eq!(
            c.snapshot(),
            Snapshot {
                active: 0,
                opened: 2,
                upload: 12,
                download: 23
            }
        );
    }
    #[tokio::test]
    async fn diagnostic_task_does_not_increment_ordinary_relay_counters() {
        let c = Counters::new();
        assert!(!diagnostic());
        PROFILE_DIAGNOSTIC
            .scope((), async {
                assert!(diagnostic());
                let relay = c.enter();
                assert!(std::ptr::eq(relay.counters(), &DIAGNOSTIC_COUNTERS));
                relay.upload(17);
                relay.download(23);
                assert_eq!(c.snapshot(), Snapshot::default());
                udp_stun_fingerprint();
                udp_stun_local();
                udp_stun_probe(true);
                udp_quic_v2_fallback();
                udp_peer_failure();
                dpi_policy_stale();
                dpi_post_hello_failure();
                dpi_bidirectional();
                udp_peer_reply();
                dpi_cache_hit();
                dpi_probe(false);
                dpi_tls_alert();
                dpi_timeout();
                udp_verified_local();
                udp_queue_drop();
                udp_stun_fallback();
                udp_quic_flow();
                udp_stun_flow();
                udp_stun_response();
                udp_dpi_fallback();
                blocked();
                dpi_first_response();
                dpi_fallback_open();
                dpi_first_failure();
            })
            .await;
        assert!(!diagnostic());
        assert_eq!(c.snapshot(), Snapshot::default());
        let relay = c.enter();
        assert!(std::ptr::eq(relay.counters(), &c));
        drop(relay);
        assert_eq!(c.snapshot().opened, 1);
    }
}
