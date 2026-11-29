//! Bounded virtual DNS wire implementation; OS interception and protected
//! resolution belong to the native actor and platform owner.
//! The caller owns an authenticated protected resolver, current policy lease,
//! and carrier isolation. A ledger entry by itself never authorizes an answer.
use super::{canonical, store::Store, Family};
use std::net::IpAddr;

const HEADER: usize = 12;
const MAX_MESSAGE: usize = 4096;
const MAX_UDP: usize = 1232;

/// One bounded DNS/TCP request at a time. The owner must acknowledge the
/// final delivery/drain before accepting the next query on this stream.
/// Pipelining is deliberately unsupported in this candidate; it is not
/// interpreted as another target or silently forwarded.
#[derive(Default)]
pub struct TcpFramer {
    bytes: Vec<u8>,
    awaiting_delivery: bool,
    closed: bool,
}

impl TcpFramer {
    pub fn push(&mut self, chunk: &[u8]) -> Result<Option<Vec<u8>>, super::Error> {
        if self.closed || self.awaiting_delivery {
            self.closed = true;
            return Err(super::Error::Stale);
        }
        if chunk.len() > MAX_MESSAGE + 2 - self.bytes.len() {
            self.closed = true;
            return Err(super::Error::Invalid);
        }
        self.bytes.extend_from_slice(chunk);
        if self.bytes.len() < 2 {
            return Ok(None);
        }
        let length = usize::from(u16::from_be_bytes([self.bytes[0], self.bytes[1]]));
        if !(HEADER..=MAX_MESSAGE).contains(&length) || self.bytes.len() > length + 2 {
            self.closed = true;
            return Err(super::Error::Invalid);
        }
        if self.bytes.len() != length + 2 {
            return Ok(None);
        }
        self.awaiting_delivery = true;
        Ok(Some(std::mem::take(&mut self.bytes)))
    }

    pub fn delivered(&mut self) -> Result<(), super::Error> {
        if self.closed || !self.awaiting_delivery {
            self.closed = true;
            return Err(super::Error::Stale);
        }
        self.awaiting_delivery = false;
        Ok(())
    }

    pub fn retire(&mut self) {
        self.closed = true;
        self.bytes.clear();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    // All real answers checked by the current policy, including requested family.
    Verified,
    // Protected resolution succeeded and policy allowed every real answer,
    // but no answer exists in the requested address family.
    NoAddress,
    Refused,
    Unavailable,
}

#[derive(Clone, Copy)]
enum Rcode {
    Ok = 0,
    Formerr = 1,
    Servfail = 2,
    Notimp = 4,
    Refused = 5,
}

struct Query<'a> {
    name: String,
    family: Option<Family>,
    question: &'a [u8],
    edns: bool,
    udp_limit: usize,
    dnssec: bool,
}

fn word(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn parse(bytes: &[u8]) -> Option<Query<'_>> {
    if !(HEADER..=MAX_MESSAGE).contains(&bytes.len())
        || word(bytes, 2)? & !0x0110 != 0
        || word(bytes, 4)? != 1
        || word(bytes, 6)? != 0
        || word(bytes, 8)? != 0
        || word(bytes, 10)? > 1
    {
        return None;
    }
    let mut at = HEADER;
    let mut name = String::new();
    loop {
        let n = usize::from(*bytes.get(at)?);
        at += 1;
        if n == 0 {
            break;
        }
        // Compression and extended label types are intentionally unsupported
        // in a single-question client request. Never chase pointers.
        if n > 63 || at + n - HEADER > 254 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        let label = std::str::from_utf8(bytes.get(at..at + n)?).ok()?;
        // A wire label must not smuggle a dot into the canonical host.
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return None;
        }
        name.push_str(&label.to_ascii_lowercase());
        at += n;
    }
    if !canonical(&name) {
        return None;
    }
    let family = match (word(bytes, at)?, word(bytes, at + 2)?) {
        (1, 1) => Some(Family::V4),
        (28, 1) => Some(Family::V6),
        _ => None,
    };
    at += 4;
    let question = bytes.get(HEADER..at)?;
    let edns = word(bytes, 10)? == 1;
    let mut udp_limit = 512;
    let mut dnssec = false;
    if edns {
        // Exactly one root-owned OPT. EDNS version zero, no options;
        // unsupported options/versions are rejected, not forwarded.
        if *bytes.get(at)? != 0
            || word(bytes, at + 1)? != 41
            || *bytes.get(at + 5)? != 0
            || *bytes.get(at + 6)? != 0
            || word(bytes, at + 7)? & !0x8000 != 0
            || word(bytes, at + 9)? != 0
        {
            return None;
        }
        udp_limit = usize::from(word(bytes, at + 3)?).clamp(512, MAX_UDP);
        dnssec = word(bytes, at + 7)? & 0x8000 != 0;
        at += 11;
    }
    if at != bytes.len() {
        return None;
    }
    Some(Query {
        name,
        family,
        question,
        edns,
        udp_limit,
        dnssec,
    })
}

/// Inspect the exact validated request before asynchronous protected
/// resolution. The owner must run answer() with these same request bytes.
pub fn resolution_question(bytes: &[u8]) -> Option<(String, Family)> {
    let query = parse(bytes)?;
    if query.dnssec {
        return None;
    }
    Some((query.name, query.family?))
}

fn header(bytes: &[u8], rcode: Rcode, question: bool, answer: bool, edns: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER);
    out.extend_from_slice(&word(bytes, 0).unwrap_or(0).to_be_bytes());
    // QR, RA, echoed RD. Never advertise AD or echo CD/DO.
    let flags = 0x8080u16 | (word(bytes, 2).unwrap_or(0) & 0x0100) | rcode as u16;
    out.extend_from_slice(&flags.to_be_bytes());
    for count in [u16::from(question), u16::from(answer), 0, u16::from(edns)] {
        out.extend_from_slice(&count.to_be_bytes());
    }
    out
}

fn reply(bytes: &[u8], q: &Query<'_>, rcode: Rcode, address: Option<IpAddr>) -> Vec<u8> {
    let mut out = header(bytes, rcode, true, address.is_some(), q.edns);
    out.extend_from_slice(q.question);
    if let Some(ip) = address {
        out.extend_from_slice(&[0xc0, 0x0c]);
        let (kind, data) = match ip {
            IpAddr::V4(ip) => (1u16, ip.octets().to_vec()),
            IpAddr::V6(ip) => (28u16, ip.octets().to_vec()),
        };
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes()); // conservative TTL; revalidate each flow
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(&data);
    }
    if q.edns {
        out.extend_from_slice(&[0, 0, 41]);
        out.extend_from_slice(&(q.udp_limit as u16).to_be_bytes());
        out.extend_from_slice(&[0; 6]);
    }
    debug_assert!(out.len() <= q.udp_limit);
    out
}

/// Build the same canonical single-question request accepted by the
/// virtual resolver. The owner supplies a fresh transaction identifier.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn diagnostic_query(name: &str, family: Family, id: [u8; 2]) -> Option<Vec<u8>> {
    let mut bytes = vec![id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    let kind = match family {
        Family::V4 => 1u16,
        Family::V6 => 28u16,
    };
    bytes.push(0);
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    (resolution_question(&bytes) == Some((name.to_owned(), family))).then_some(bytes)
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) enum DiagnosticAnswer {
    Address(IpAddr),
    NoAddress,
    Refused,
    Unavailable,
}

/// The native application accepts only the exact reply emitted by this
/// resolver for its request, including family, transaction, TTL and shape.
/// A valid mapping slot still requires a separate actual ring receipt.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) fn diagnostic_answer(query: &[u8], response: &[u8]) -> Option<DiagnosticAnswer> {
    let q = parse(query)?;
    let family = q.family?;
    if q.edns || q.dnssec {
        return None;
    }
    if response == reply(query, &q, Rcode::Ok, None).as_slice() {
        return Some(DiagnosticAnswer::NoAddress);
    }
    if response == reply(query, &q, Rcode::Refused, None).as_slice() {
        return Some(DiagnosticAnswer::Refused);
    }
    if response == reply(query, &q, Rcode::Servfail, None).as_slice() {
        return Some(DiagnosticAnswer::Unavailable);
    }
    let data = response.get(query.len().checked_add(12)?..)?;
    let ip = match family {
        Family::V4 => IpAddr::V4(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?)),
        Family::V6 => IpAddr::V6(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?)),
    };
    if super::alias_family(ip) != Some(family)
        || response != reply(query, &q, Rcode::Ok, Some(ip)).as_slice()
    {
        return None;
    }
    Some(DiagnosticAnswer::Address(ip))
}

/// One bounded UDP datagram. The verifier is trusted owner code, not an
/// application-supplied assertion. Recheck the lease around durable publication;
/// a failed publication or stale lease never emits a synthetic address.
pub fn answer(
    bytes: &[u8],
    store: &mut Store,
    verify: impl FnOnce(&str, Family) -> Verdict,
    live: impl Fn() -> bool,
) -> Option<Vec<u8>> {
    if bytes.len() < HEADER || bytes.len() > MAX_MESSAGE || word(bytes, 2)? & 0x8000 != 0 {
        return None;
    }
    let Some(q) = parse(bytes) else {
        return Some(header(bytes, Rcode::Formerr, false, false, false));
    };
    let Some(family) = q.family else {
        return Some(reply(bytes, &q, Rcode::Notimp, None));
    };
    if q.dnssec {
        return Some(reply(bytes, &q, Rcode::Notimp, None));
    }
    if !live() {
        return Some(reply(bytes, &q, Rcode::Servfail, None));
    }
    let (rcode, ip) = match verify(&q.name, family) {
        Verdict::NoAddress if live() => (Rcode::Ok, None),
        Verdict::NoAddress => (Rcode::Servfail, None),
        Verdict::Refused => (Rcode::Refused, None),
        Verdict::Unavailable => (Rcode::Servfail, None),
        Verdict::Verified if live() => match store.allocate(family, &q.name) {
            Ok(ip) if live() => (Rcode::Ok, Some(ip)),
            _ => (Rcode::Servfail, None),
        },
        Verdict::Verified => (Rcode::Servfail, None),
    };
    Some(reply(bytes, &q, rcode, ip))
}

/// One exact TCP DNS frame. Streaming accumulation, cancellation, timeout
/// and per-session queue limits belong to the eventual transport adapter.
pub fn answer_tcp(
    frame: &[u8],
    store: &mut Store,
    verify: impl FnOnce(&str, Family) -> Verdict,
    live: impl Fn() -> bool,
) -> Option<Vec<u8>> {
    let length = usize::from(word(frame, 0)?);
    if length > MAX_MESSAGE || length + 2 != frame.len() {
        return None;
    }
    let response = answer(&frame[2..], store, verify, live)?;
    let mut out = (response.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&response);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        fs,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "theia-tun-dns-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn query(kind: u16) -> Vec<u8> {
        let mut bytes = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x01A\x07example\x00");
        bytes.extend_from_slice(&kind.to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes
    }
    #[test]
    fn verified_only_and_stable_across_restart() {
        let dir = Fixture::new();
        let mut store = Store::enroll(&dir.0, [4; 32]).unwrap();
        let q = query(1);
        assert_eq!(
            resolution_question(&q),
            Some(("a.example".into(), Family::V4))
        );
        assert_eq!(
            resolution_question(&query(28)),
            Some(("a.example".into(), Family::V6))
        );
        assert!(resolution_question(&query(65)).is_none());
        let denied = answer(&q, &mut store, |_, _| Verdict::Refused, || true).unwrap();
        assert_eq!(denied[3] & 15, 5);
        assert_eq!(word(&denied, 6), Some(0));
        let out = answer(
            &q,
            &mut store,
            |name, family| {
                assert_eq!(name, "a.example");
                assert_eq!(family, Family::V4);
                Verdict::Verified
            },
            || true,
        )
        .unwrap();
        assert_eq!(word(&out, 6), Some(1));
        assert_eq!(&out[out.len() - 10..out.len() - 6], &[0; 4]);
        assert_eq!(&out[out.len() - 4..], &[198, 18, 0, 1]);
        drop(store);
        let mut store = Store::open(&dir.0, [4; 32]).unwrap();
        assert_eq!(
            answer(&q, &mut store, |_, _| Verdict::Verified, || true),
            Some(out)
        );
        let q6 = query(28);
        let mut frame = (q6.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&q6);
        let out = answer_tcp(&frame, &mut store, |_, _| Verdict::Verified, || true).unwrap();
        assert_eq!(usize::from(word(&out, 0).unwrap()), out.len() - 2);
        assert_eq!(word(&out[2..], 6), Some(1));
        assert_eq!(
            &out[out.len() - 16..out.len() - 10],
            &[0xfd, 0x54, 0x68, 0x65, 0x69, 0x61]
        );
        frame.pop();
        assert!(answer_tcp(&frame, &mut store, |_, _| panic!(), || true).is_none());
    }
    #[test]
    fn both_dns_transports_and_families_require_a_live_verified_lease() {
        for kind in [1u16, 28] {
            for tcp in [false, true] {
                let dir = Fixture::new();
                let mut store = Store::enroll(&dir.0, [6; 32]).unwrap();
                let q = query(kind);
                let mut frame = (q.len() as u16).to_be_bytes().to_vec();
                frame.extend_from_slice(&q);
                // Each cutoff retires the lease at a different boundary:
                // before resolver, before publication, or after publication.
                for (verdict, cutoff, rcode, count) in [
                    (Verdict::Verified, 1, 2, 0),
                    (Verdict::Verified, 2, 2, 1),
                    (Verdict::Verified, 3, 2, 1),
                    (Verdict::Refused, 4, 5, 1),
                    (Verdict::Unavailable, 4, 2, 1),
                    (Verdict::NoAddress, 2, 2, 1),
                    (Verdict::NoAddress, 4, 0, 1),
                ] {
                    let reads = Cell::new(0);
                    let resolves = Cell::new(0);
                    let live = || {
                        reads.set(reads.get() + 1);
                        reads.get() < cutoff
                    };
                    let verify = |_: &str, family: Family| {
                        assert_eq!(family, if kind == 1 { Family::V4 } else { Family::V6 });
                        resolves.set(resolves.get() + 1);
                        verdict
                    };
                    let out = if tcp {
                        answer_tcp(&frame, &mut store, verify, live).unwrap()
                    } else {
                        answer(&q, &mut store, verify, live).unwrap()
                    };
                    let payload = if tcp {
                        assert_eq!(
                            usize::from(u16::from_be_bytes([out[0], out[1]])),
                            out.len() - 2
                        );
                        &out[2..]
                    } else {
                        &out[..]
                    };
                    assert_eq!(&payload[..2], &[0x12, 0x34]);
                    assert_eq!(payload[3] & 15, rcode);
                    assert_eq!(&payload[6..8], &[0, 0]);
                    assert_eq!(&payload[12..], &q[12..]);
                    assert_eq!(resolves.get(), count);
                }
                // Even if a slot was durably reserved before cancellation,
                // a later refused query must not obtain that address.
                let out = answer(&q, &mut store, |_, _| Verdict::Refused, || true).unwrap();
                assert_eq!(out[3] & 15, 5);
                assert_eq!(&out[6..8], &[0, 0]);
            }
        }
    }

    #[test]
    fn malformed_unsupported_and_stale_fail_closed() {
        let dir = Fixture::new();
        let mut store = Store::enroll(&dir.0, [5; 32]).unwrap();
        let mut dotted = query(1);
        dotted[12] = 9;
        dotted[14] = b'.';
        assert_eq!(
            answer(&dotted, &mut store, |_, _| panic!(), || true).unwrap()[3] & 15,
            1
        );
        let mut q = query(1);
        q[12] = 0xc0;
        assert_eq!(
            answer(&q, &mut store, |_, _| panic!(), || true).unwrap()[3] & 15,
            1
        );
        assert_eq!(
            answer(&query(65), &mut store, |_, _| panic!(), || true).unwrap()[3] & 15,
            4
        );
        let mut q = query(1);
        q[11] = 1;
        q.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]);
        assert_eq!(
            answer(&q, &mut store, |_, _| panic!(), || true).unwrap()[3] & 15,
            4
        );
        let count = Cell::new(0);
        let out = answer(
            &query(1),
            &mut store,
            |_, _| Verdict::Verified,
            || {
                count.set(count.get() + 1);
                count.get() < 3
            },
        )
        .unwrap();
        assert_eq!(out[3] & 15, 2);
        assert_eq!(word(&out, 6), Some(0));
    }
}

#[cfg(test)]
mod tcp_frame_tests {
    use super::*;
    #[test]
    fn split_prefix_and_body_require_one_delivery_before_next_query() {
        let mut frame = vec![0, 12];
        frame.extend([0u8; 12]);
        let mut decoder = TcpFramer::default();
        for byte in &frame[..frame.len() - 1] {
            assert_eq!(decoder.push(&[*byte]).unwrap(), None);
        }
        assert_eq!(
            decoder.push(&frame[frame.len() - 1..]).unwrap(),
            Some(frame.clone())
        );
        decoder.delivered().unwrap();
        assert_eq!(decoder.push(&frame).unwrap(), Some(frame.clone()));
        assert!(decoder.push(&frame).is_err());
        assert!(decoder.delivered().is_err());
        assert!(decoder.push(&frame).is_err());

        let mut decoder = TcpFramer::default();
        let mut pipeline = frame.clone();
        pipeline.extend_from_slice(&frame);
        assert!(decoder.push(&pipeline).is_err());
        let mut decoder = TcpFramer::default();
        assert!(decoder.push(&[0x10, 0x01]).is_err());
        let mut decoder = TcpFramer::default();
        decoder.retire();
        assert!(decoder.push(&frame).is_err());
    }
}
