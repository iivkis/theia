//! Bounded L3 TCP/UDP termination shared by Wintun and CI peer fixtures.
//! No OS routing or physical socket privileges. The owner authorizes every output.
use smoltcp::{
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    time::Instant,
};
use std::collections::VecDeque;

pub const MTU: usize = 1500;

/// One L3 ring, owned exclusively by the adapter actor. A full transmit
/// ring returns Ok(false) without consuming the caller's output ticket.
/// Receive releases native buffers before returning; Some(0) is a dropped
/// oversized/invalid frame, None is an empty receive ring.
pub trait PacketRing: Send {
    fn receive(&mut self, out: &mut [u8]) -> std::io::Result<Option<usize>>;
    fn try_send(&mut self, frame: &[u8]) -> std::io::Result<bool>;
}

const QUEUE: usize = 32;
const TCP_BYTES: usize = 16 * 1024;
const UDP_BYTES: usize = 8 * MTU;

#[derive(Default)]
struct Link {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    fault: bool,
}
impl Link {
    fn push(&mut self, data: &[u8]) -> bool {
        if data.is_empty() || data.len() > MTU || self.rx.len() >= QUEUE {
            return false;
        }
        self.rx.push_back(data.to_vec());
        true
    }
}
struct Rx(Vec<u8>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
struct Tx<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    fault: &'a mut bool,
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        // smoltcp is required to honor the announced MTU. Treat a violation
        // as a fatal fixture error rather than emitting a superpacket.
        assert!(len <= MTU, "candidate exceeded L3 MTU");
        let mut frame = vec![0; len];
        let result = f(&mut frame);
        if self.queue.len() < QUEUE {
            self.queue.push_back(frame);
        } else {
            *self.fault = true;
        }
        result
    }
}
impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        if self.tx.len() >= QUEUE {
            return None;
        }
        let rx = self.rx.pop_front()?;
        Some((
            Rx(rx),
            Tx {
                queue: &mut self.tx,
                fault: &mut self.fault,
            },
        ))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.tx.len() < QUEUE).then_some(Tx {
            queue: &mut self.tx,
            fault: &mut self.fault,
        })
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps.max_burst_size = Some(QUEUE);
        caps
    }
}

pub mod flow_stack {
    #[cfg(test)]
    use super::QUEUE;
    use super::{Link, MTU, TCP_BYTES, UDP_BYTES};
    use smoltcp::{
        iface::{Config, Interface, SocketHandle, SocketSet},
        socket::{tcp, udp},
        time::{Duration, Instant},
        wire::{
            HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Packet, Ipv6Packet, TcpPacket,
            UdpPacket,
        },
    };
    use std::{
        collections::{BTreeMap, HashMap},
        net::{IpAddr, SocketAddr},
        ops::Bound::{Excluded, Unbounded},
    };

    /// Bounded per-adapter flow cap. Each slot contains at
    /// most 64 L3 frames, 32 KiB TCP buffers or 24 KiB UDP buffers.
    pub const MAX_FLOWS: usize = 128;

    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    pub enum Transport {
        Tcp,
        Udp,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    pub struct Tuple {
        pub source: SocketAddr,
        pub destination: SocketAddr,
        pub transport: Transport,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
    pub struct FlowId(u64);
    impl FlowId {
        pub fn incarnation(self) -> u64 {
            self.0
        }
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct OutputTicket(u64);
    /// The owner distinguishes local transport control from actual peer data.
    /// A zero-length UDP datagram is still a payload delivery.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum OutputKind {
        TcpControl,
        Payload,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct OutputMeta {
        pub flow: FlowId,
        pub tuple: Tuple,
        pub ticket: OutputTicket,
        pub kind: OutputKind,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Ingress {
        New(FlowId, Tuple),
        Existing(FlowId),
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Read {
        Data(usize),
        Pending,
        Eof,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum Error {
        Invalid,
        Unsupported,
        Capacity,
        Backpressure,
        Stale,
        Closed,
        Stack,
    }

    fn packet(frame: &[u8]) -> Result<(Tuple, bool, OutputKind), Error> {
        if frame.is_empty() || frame.len() > MTU {
            return Err(Error::Invalid);
        }
        let (src, dst, proto, payload) = match frame[0] >> 4 {
            4 => {
                let p = Ipv4Packet::new_checked(frame).map_err(|_| Error::Invalid)?;
                if p.header_len() != 20 || p.more_frags() || p.frag_offset() != 0 {
                    return Err(Error::Unsupported);
                }
                if usize::from(p.total_len()) != frame.len() || !p.verify_checksum() {
                    return Err(Error::Invalid);
                }
                (
                    IpAddress::from(p.src_addr()),
                    IpAddress::from(p.dst_addr()),
                    p.next_header(),
                    p.payload(),
                )
            }
            6 => {
                let p = Ipv6Packet::new_checked(frame).map_err(|_| Error::Invalid)?;
                if p.total_len() != frame.len() {
                    return Err(Error::Invalid);
                }
                (
                    IpAddress::from(p.src_addr()),
                    IpAddress::from(p.dst_addr()),
                    p.next_header(),
                    p.payload(),
                )
            }
            _ => return Err(Error::Unsupported),
        };
        if !src.is_unicast()
            || !dst.is_unicast()
            || src == dst
            || [IpAddr::from(src), IpAddr::from(dst)]
                .iter()
                .any(|ip| matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some()))
        {
            return Err(Error::Invalid);
        }
        let (source, destination, transport, initial, kind) = match proto {
            IpProtocol::Tcp => {
                let p = TcpPacket::new_checked(payload).map_err(|_| Error::Invalid)?;
                if !p.verify_checksum(&src, &dst) {
                    return Err(Error::Invalid);
                }
                // No TCP Fast Open/early data until the owner can prove the
                // pre-SYN reservation and first-payload contract for it.
                let initial = p.syn() && !p.ack() && !p.rst() && !p.fin() && p.payload().is_empty();
                (
                    p.src_port(),
                    p.dst_port(),
                    Transport::Tcp,
                    initial,
                    if p.payload().is_empty() {
                        OutputKind::TcpControl
                    } else {
                        OutputKind::Payload
                    },
                )
            }
            IpProtocol::Udp => {
                let p = UdpPacket::new_checked(payload).map_err(|_| Error::Invalid)?;
                if usize::from(p.len()) != payload.len() || !p.verify_checksum(&src, &dst) {
                    return Err(Error::Invalid);
                }
                (
                    p.src_port(),
                    p.dst_port(),
                    Transport::Udp,
                    true,
                    OutputKind::Payload,
                )
            }
            _ => return Err(Error::Unsupported),
        };
        if source == 0 || destination == 0 {
            return Err(Error::Invalid);
        }
        Ok((
            Tuple {
                source: SocketAddr::new(src.into(), source),
                destination: SocketAddr::new(dst.into(), destination),
                transport,
            },
            initial,
            kind,
        ))
    }

    struct Slot {
        tuple: Tuple,
        iface: Interface,
        sockets: SocketSet<'static>,
        handle: SocketHandle,
        link: Link,
        admitted: bool,
        revoked: bool,
        closing: bool,
        abort_pending: bool,
    }
    impl Slot {
        fn new(tuple: Tuple, seed: u64, now: Instant) -> Result<Self, Error> {
            // Per-flow interface isolation keeps concurrent connections to the
            // same destination independent and avoids a wildcard listener stealing
            // an existing tuple. These are userspace addresses, NOT OS addresses.
            let mut link = Link::default();
            let mut cfg = Config::new(HardwareAddress::Ip);
            cfg.random_seed = seed;
            let mut iface = Interface::new(cfg, &mut link, now);
            let prefix = if tuple.destination.is_ipv4() { 32 } else { 128 };
            iface.update_ip_addrs(|ips| {
                ips.push(IpCidr::new(tuple.destination.ip().into(), prefix))
                    .expect("one IP address");
            });
            match tuple.source.ip() {
                IpAddr::V4(ip) => {
                    iface
                        .routes_mut()
                        .add_default_ipv4_route(ip)
                        .map_err(|_| Error::Stack)?;
                }
                IpAddr::V6(ip) => {
                    iface
                        .routes_mut()
                        .add_default_ipv6_route(ip)
                        .map_err(|_| Error::Stack)?;
                }
            }
            let mut sockets = SocketSet::new(Vec::new());
            let handle = match tuple.transport {
                Transport::Tcp => {
                    let mut socket = tcp::Socket::new(
                        tcp::SocketBuffer::new(vec![0; TCP_BYTES]),
                        tcp::SocketBuffer::new(vec![0; TCP_BYTES]),
                    );
                    socket.set_timeout(Some(Duration::from_secs(60)));
                    socket.listen(tuple.destination).map_err(|_| Error::Stack)?;
                    sockets.add(socket)
                }
                Transport::Udp => {
                    let mut socket = udp::Socket::new(
                        udp::PacketBuffer::new(
                            vec![udp::PacketMetadata::EMPTY; 8],
                            vec![0; UDP_BYTES],
                        ),
                        udp::PacketBuffer::new(
                            vec![udp::PacketMetadata::EMPTY; 8],
                            vec![0; UDP_BYTES],
                        ),
                    );
                    socket.bind(tuple.destination).map_err(|_| Error::Stack)?;
                    sockets.add(socket)
                }
            };
            Ok(Self {
                tuple,
                iface,
                sockets,
                handle,
                link,
                admitted: false,
                revoked: false,
                closing: false,
                abort_pending: false,
            })
        }

        fn poll(&mut self, now: Instant) -> Result<(), Error> {
            if self.revoked || !self.admitted {
                return Ok(());
            }
            if self.link.fault {
                return Err(Error::Stack);
            }
            let _ = self.iface.poll(now, &mut self.link, &mut self.sockets);
            self.abort_pending = false;
            if self.link.fault {
                return Err(Error::Stack);
            }
            Ok(())
        }

        fn tcp(&mut self) -> &mut tcp::Socket<'static> {
            self.sockets.get_mut(self.handle)
        }
        fn udp(&mut self) -> &mut udp::Socket<'static> {
            self.sockets.get_mut(self.handle)
        }
    }

    pub struct FlowStack {
        slots: BTreeMap<FlowId, Slot>,
        by_tuple: HashMap<Tuple, FlowId>,
        sources: [Option<IpAddr>; 2],
        seed: u64,
        now: i64,
        next: u64,
        ticket: u64,
        cursor: FlowId,
        pending: Option<(FlowId, OutputTicket)>,
    }
    impl FlowStack {
        /// Adapter-local source addresses supplied by the owner; never accept
        /// packets from arbitrary source addresses or another adapter instance.
        pub fn new(v4: Option<IpAddr>, v6: Option<IpAddr>, seed: u64) -> Result<Self, Error> {
            if (v4.is_none() && v6.is_none())
                || v4.is_some_and(|ip| !ip.is_ipv4() || !IpAddress::from(ip).is_unicast())
                || v6.is_some_and(|ip| !ip.is_ipv6() || !IpAddress::from(ip).is_unicast())
            {
                return Err(Error::Invalid);
            }
            Ok(Self {
                slots: BTreeMap::new(),
                by_tuple: HashMap::new(),
                sources: [v4, v6],
                seed,
                now: 0,
                next: 0,
                ticket: 0,
                cursor: FlowId(0),
                pending: None,
            })
        }

        pub fn ids(&self) -> Vec<FlowId> {
            self.slots.keys().copied().collect()
        }
        pub fn tuple(&self, id: FlowId) -> Option<Tuple> {
            self.slots.get(&id).map(|s| s.tuple)
        }

        /// Read-only scheduling hint. It cannot admit or consume a packet.
        /// A queued SYN must not masquerade as runnable payload before
        /// the exact carrier permit is available.
        pub fn has_pending_input(&self, id: FlowId) -> bool {
            self.slots.get(&id).is_some_and(|slot| {
                slot.admitted
                    && !slot.closing
                    && !slot.revoked
                    && (!slot.link.rx.is_empty()
                        || match slot.tuple.transport {
                            Transport::Tcp => {
                                slot.sockets.get::<tcp::Socket>(slot.handle).can_recv()
                            }
                            Transport::Udp => {
                                slot.sockets.get::<udp::Socket>(slot.handle).can_recv()
                            }
                        })
            })
        }

        /// Read-only scheduling hint, not an admission or send grant.
        pub fn has_pending_output_capacity(&self, id: FlowId) -> bool {
            self.slots.get(&id).is_some_and(|slot| {
                if !slot.admitted
                    || slot.closing
                    || slot.revoked
                    || slot.tuple.transport != Transport::Tcp
                {
                    return false;
                }
                let socket = slot.sockets.get::<tcp::Socket>(slot.handle);
                socket.can_send() && socket.send_queue() < socket.send_capacity()
            })
        }

        /// The caller can stop admission before any new socket is allocated.
        /// No SYN/ACK is emitted here; poll() is a distinct step after bounded
        /// reservation and notification of the native owner.
        pub fn ingest(&mut self, frame: &[u8], allow_new: bool) -> Result<Ingress, Error> {
            let (tuple, initial, _) = packet(frame)?;
            if !self.sources.contains(&Some(tuple.source.ip())) {
                return Err(Error::Invalid);
            }
            if let Some(id) = self.by_tuple.get(&tuple).copied() {
                let slot = self.slots.get_mut(&id).ok_or(Error::Stack)?;
                if slot.closing {
                    return Err(Error::Closed);
                }
                if !slot.link.push(frame) {
                    return Err(Error::Backpressure);
                }
                return Ok(Ingress::Existing(id));
            }
            if !initial || !allow_new {
                return Err(Error::Closed);
            }
            if self.slots.len() >= MAX_FLOWS {
                return Err(Error::Capacity);
            }
            let id = FlowId(self.next.checked_add(1).ok_or(Error::Capacity)?);
            let mut slot = Slot::new(
                tuple,
                self.seed ^ id.0.wrapping_mul(0x9e3779b97f4a7c15),
                Instant::from_millis(self.now),
            )?;
            if !slot.link.push(frame) {
                return Err(Error::Backpressure);
            }
            self.next = id.0;
            self.slots.insert(id, slot);
            self.by_tuple.insert(tuple, id);
            Ok(Ingress::New(id, tuple))
        }

        /// Called only after the owner's current policy and scoped carrier
        /// preparation accept this exact incarnation. Until then no SYN/ACK,
        /// datagram, or application data leaves the stack.
        pub fn admit(&mut self, id: FlowId) -> Result<(), Error> {
            let slot = self.slots.get_mut(&id).ok_or(Error::Stale)?;
            if slot.revoked || slot.closing {
                return Err(Error::Closed);
            }
            slot.admitted = true;
            Ok(())
        }

        /// Terminal policy/owner revocation. No RST or other packet may escape
        /// afterwards, even if a ring retry held an old ticket. Keep the tuple
        /// reserved until the owner joins the relay and explicitly reaps it.
        pub fn revoke(&mut self, id: FlowId) -> Result<(), Error> {
            let slot = self.slots.get_mut(&id).ok_or(Error::Stale)?;
            slot.revoked = true;
            slot.closing = true;
            slot.abort_pending = false;
            slot.link.rx.clear();
            slot.link.tx.clear();
            if self.pending.is_some_and(|(flow, _)| flow == id) {
                self.pending = None;
            }
            match slot.tuple.transport {
                Transport::Tcp => slot.tcp().abort(),
                Transport::Udp => slot.udp().close(),
            }
            Ok(())
        }

        pub fn poll(&mut self, ms: i64) -> Result<(), Error> {
            if ms < self.now {
                return Err(Error::Invalid);
            }
            self.now = ms;
            // Work is bounded by the fixed number of slots and queue capacities.
            for slot in self.slots.values_mut() {
                slot.poll(Instant::from_millis(ms))?;
            }
            Ok(())
        }

        /// Consume only bytes the caller has reserved space for; UDP is atomic,
        /// including zero-length payloads. A too-small buffer consumes nothing.
        pub fn read(&mut self, id: FlowId, out: &mut [u8]) -> Result<Read, Error> {
            let slot = self.slots.get_mut(&id).ok_or(Error::Stale)?;
            if slot.closing {
                return Err(Error::Closed);
            }
            if !slot.admitted {
                return Err(Error::Backpressure);
            }
            match slot.tuple.transport {
                Transport::Tcp => {
                    let s = slot.tcp();
                    if s.can_recv() {
                        if out.is_empty() {
                            return Err(Error::Backpressure);
                        }
                        return s.recv_slice(out).map(Read::Data).map_err(|_| Error::Stack);
                    }
                    Ok(match s.state() {
                        tcp::State::Listen | tcp::State::SynReceived | tcp::State::SynSent => {
                            Read::Pending
                        }
                        tcp::State::Closed => return Err(Error::Closed),
                        _ if s.may_recv() => Read::Pending,
                        _ => Read::Eof,
                    })
                }
                Transport::Udp => {
                    let expected = slot.tuple.source;
                    let local = slot.tuple.destination.ip();
                    let s = slot.udp();
                    if !s.can_recv() {
                        return Ok(Read::Pending);
                    }
                    let (data, meta) = s.peek().map_err(|_| Error::Stack)?;
                    if meta.endpoint != smoltcp::wire::IpEndpoint::from(expected)
                        || meta.local_address != Some(local.into())
                    {
                        return Err(Error::Stack);
                    }
                    if data.len() > out.len() {
                        return Err(Error::Backpressure);
                    }
                    let (n, _) = s.recv_slice(out).map_err(|_| Error::Stack)?;
                    Ok(Read::Data(n))
                }
            }
        }

        /// TCP accepts a prefix when the send window/storage is full. UDP
        /// accepts the entire datagram or returns Backpressure, with no truncation.
        pub fn write(&mut self, id: FlowId, data: &[u8]) -> Result<usize, Error> {
            let slot = self.slots.get_mut(&id).ok_or(Error::Stale)?;
            if slot.closing {
                return Err(Error::Closed);
            }
            if !slot.admitted {
                return Err(Error::Backpressure);
            }
            match slot.tuple.transport {
                Transport::Tcp => {
                    let s = slot.tcp();
                    if !s.may_send() {
                        return Err(
                            if matches!(s.state(), tcp::State::Listen | tcp::State::SynReceived) {
                                Error::Backpressure
                            } else {
                                Error::Closed
                            },
                        );
                    }
                    if !s.can_send() {
                        return Err(Error::Backpressure);
                    }
                    s.send_slice(data).map_err(|_| Error::Stack)
                }
                Transport::Udp => {
                    let tuple = slot.tuple;
                    let max = MTU - if tuple.source.is_ipv4() { 28 } else { 48 };
                    if data.len() > max {
                        return Err(Error::Unsupported);
                    }
                    let s = slot.udp();
                    match s.send_slice(data, tuple.source) {
                        Ok(()) => Ok(data.len()),
                        Err(udp::SendError::BufferFull) => Err(Error::Backpressure),
                        Err(_) => Err(Error::Stack),
                    }
                }
            }
        }

        pub fn write_capacity(&mut self, id: FlowId) -> Result<usize, Error> {
            let slot = self.slots.get_mut(&id).ok_or(Error::Stale)?;
            if slot.closing {
                return Err(Error::Closed);
            }
            if !slot.admitted {
                return Ok(0);
            }
            Ok(match slot.tuple.transport {
                Transport::Tcp => {
                    let s = slot.tcp();
                    if s.can_send() {
                        s.send_capacity() - s.send_queue()
                    } else {
                        0
                    }
                }
                Transport::Udp => {
                    let s = slot.udp();
                    // Reserve one entire maximum packet worth of storage in the
                    // echo harness before consuming its corresponding input.
                    if s.can_send() && s.send_queue() + MTU <= UDP_BYTES {
                        MTU
                    } else {
                        0
                    }
                }
            })
        }

        pub fn finish_tx(&mut self, id: FlowId) -> Result<(), Error> {
            let slot = self.slots.get_mut(&id).ok_or(Error::Stale)?;
            if slot.tuple.transport != Transport::Tcp || slot.closing {
                return Err(Error::Closed);
            }
            if !slot.admitted {
                return Err(Error::Backpressure);
            }
            let s = slot.tcp();
            if matches!(s.state(), tcp::State::Listen | tcp::State::SynReceived) {
                return Err(Error::Backpressure);
            }
            if s.may_send() {
                s.close();
            }
            Ok(())
        }

        /// Abort is terminal. Drop old staged data before sending a possible TCP
        /// RST; do not make room by evicting an unrelated live flow.
        pub fn abort(&mut self, id: FlowId) -> Result<(), Error> {
            if self
                .slots
                .get(&id)
                .is_some_and(|s| !s.admitted || s.revoked)
            {
                return self.revoke(id);
            }
            let slot = self.slots.get_mut(&id).ok_or(Error::Stale)?;
            slot.closing = true;
            slot.link.rx.clear();
            slot.link.tx.clear();
            if self.pending.is_some_and(|(flow, _)| flow == id) {
                self.pending = None;
            }
            match slot.tuple.transport {
                Transport::Tcp => {
                    slot.tcp().abort();
                    slot.abort_pending = true;
                }
                Transport::Udp => slot.udp().close(),
            }
            Ok(())
        }

        /// The owner may release the native tuple only after its relay has ended
        /// and all queued output has been committed or explicitly aborted.
        pub fn reap(&mut self, id: FlowId) -> Result<(), Error> {
            let slot = self.slots.get_mut(&id).ok_or(Error::Stale)?;
            let finished = slot.revoked
                || match slot.tuple.transport {
                    Transport::Tcp => slot.tcp().state() == tcp::State::Closed,
                    Transport::Udp => slot.closing,
                };
            if !finished
                || slot.abort_pending
                || !slot.link.rx.is_empty()
                || !slot.link.tx.is_empty()
                || self.pending.is_some_and(|(flow, _)| flow == id)
            {
                return Err(Error::Backpressure);
            }
            let tuple = slot.tuple;
            self.slots.remove(&id);
            self.by_tuple.remove(&tuple);
            Ok(())
        }

        /// Fair round-robin output with a stable ticket until the driver reports
        /// successful allocation+send. A full ring leaves this exact packet queued.
        pub fn peek_output(&mut self) -> Result<Option<(OutputMeta, &[u8])>, Error> {
            let (id, ticket) = if let Some(pending) = self.pending {
                pending
            } else {
                let id = self
                    .slots
                    .range((Excluded(self.cursor), Unbounded))
                    .chain(self.slots.range(..=self.cursor))
                    .find(|(_, slot)| slot.admitted && !slot.revoked && !slot.link.tx.is_empty())
                    .map(|(id, _)| *id);
                let Some(id) = id else {
                    return Ok(None);
                };
                self.ticket = self.ticket.checked_add(1).ok_or(Error::Capacity)?;
                let ticket = OutputTicket(self.ticket);
                self.pending = Some((id, ticket));
                (id, ticket)
            };
            let slot = self.slots.get(&id).ok_or(Error::Stack)?;
            if !slot.admitted || slot.revoked {
                return Err(Error::Stale);
            }
            let frame = slot.link.tx.front().ok_or(Error::Stack)?;
            let (reverse, _, kind) = packet(frame)?;
            if reverse.source != slot.tuple.destination
                || reverse.destination != slot.tuple.source
                || reverse.transport != slot.tuple.transport
            {
                return Err(Error::Stack);
            }
            Ok(Some((
                OutputMeta {
                    flow: id,
                    tuple: slot.tuple,
                    ticket,
                    kind,
                },
                frame,
            )))
        }

        pub fn commit_output(&mut self, ticket: OutputTicket) -> Result<(), Error> {
            let (id, expected) = self.pending.ok_or(Error::Stale)?;
            if ticket != expected {
                return Err(Error::Stale);
            }
            self.slots
                .get_mut(&id)
                .and_then(|s| s.link.tx.pop_front())
                .ok_or(Error::Stack)?;
            self.pending = None;
            self.cursor = id;
            Ok(())
        }
    }

    #[cfg(test)]
    pub(crate) mod tests {
        use super::*;
        fn peer(local: IpAddr, destination: IpAddr) -> (Interface, Link, SocketSet<'static>) {
            let mut link = Link::default();
            let mut cfg = Config::new(HardwareAddress::Ip);
            cfg.random_seed = 9;
            let mut iface = Interface::new(cfg, &mut link, Instant::from_millis(0));
            iface.update_ip_addrs(|ips| {
                ips.push(IpCidr::new(
                    local.into(),
                    if local.is_ipv4() { 32 } else { 128 },
                ))
                .unwrap();
            });
            match destination {
                IpAddr::V4(ip) => {
                    iface.routes_mut().add_default_ipv4_route(ip).unwrap();
                }
                IpAddr::V6(ip) => {
                    iface.routes_mut().add_default_ipv6_route(ip).unwrap();
                }
            }
            (iface, link, SocketSet::new(Vec::new()))
        }

        fn pump(
            stack: &mut FlowStack,
            iface: &mut Interface,
            link: &mut Link,
            sockets: &mut SocketSet<'_>,
            ms: i64,
        ) {
            let _ = iface.poll(Instant::from_millis(ms), link, sockets);
            while let Some(frame) = link.tx.pop_front() {
                if let Ingress::New(id, _) = stack.ingest(&frame, true).unwrap() {
                    stack.admit(id).unwrap();
                }
            }
            stack.poll(ms).unwrap();
            while let Some((meta, frame)) = stack.peek_output().unwrap() {
                assert!(link.push(frame));
                assert_eq!(stack.tuple(meta.flow), Some(meta.tuple));
                stack.commit_output(meta.ticket).unwrap();
                assert_eq!(stack.commit_output(meta.ticket), Err(Error::Stale));
            }
        }

        // A bounded L3 application fixture for the actual TCP actor pump.
        // Only the test owns this peer; no operating-system routes or
        // physical egress permissions are installed.
        #[cfg(all(windows, target_arch = "x86_64"))]
        pub(crate) struct TcpComponentPeer {
            iface: Interface,
            link: Link,
            sockets: SocketSet<'static>,
            handle: SocketHandle,
        }

        #[cfg(all(windows, target_arch = "x86_64"))]
        impl TcpComponentPeer {
            pub(crate) fn new(source: SocketAddr, destination: SocketAddr) -> Self {
                let (mut iface, link, mut sockets) = peer(source.ip(), destination.ip());
                let mut socket = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; TCP_BYTES]),
                    tcp::SocketBuffer::new(vec![0; TCP_BYTES]),
                );
                socket
                    .connect(iface.context(), destination, source.port())
                    .unwrap();
                let handle = sockets.add(socket);
                Self {
                    iface,
                    link,
                    sockets,
                    handle,
                }
            }

            pub(crate) fn exchange(
                &mut self,
                stack: &mut FlowStack,
                ms: i64,
                mut admit: impl FnMut(FlowId, Tuple),
                mut authorize: impl FnMut(OutputMeta, &[u8]),
            ) {
                let _ =
                    self.iface
                        .poll(Instant::from_millis(ms), &mut self.link, &mut self.sockets);
                while let Some(frame) = self.link.tx.pop_front() {
                    if let Ingress::New(id, tuple) = stack.ingest(&frame, true).unwrap() {
                        admit(id, tuple);
                        stack.admit(id).unwrap();
                    }
                }
                stack.poll(ms).unwrap();
                while let Some((meta, frame)) = stack.peek_output().unwrap() {
                    authorize(meta, frame);
                    assert!(self.link.push(frame));
                    stack.commit_output(meta.ticket).unwrap();
                    assert_eq!(stack.commit_output(meta.ticket), Err(Error::Stale));
                }
                assert!(!self.link.fault);
            }

            // The actor fixture drives the same application endpoint
            // through PacketRing instead of directly touching FlowStack.
            pub(crate) fn take_frames(&mut self, ms: i64) -> Vec<Vec<u8>> {
                let _ =
                    self.iface
                        .poll(Instant::from_millis(ms), &mut self.link, &mut self.sockets);
                assert!(!self.link.fault);
                self.link.tx.drain(..).collect()
            }

            pub(crate) fn accept_frame(&mut self, frame: &[u8]) {
                assert!(self.link.push(frame));
            }

            pub(crate) fn send_once(&mut self, data: &[u8]) -> bool {
                let socket = self.sockets.get_mut::<tcp::Socket>(self.handle);
                if !socket.can_send() {
                    return false;
                }
                assert_eq!(socket.send_slice(data).unwrap(), data.len());
                true
            }

            pub(crate) fn receive(&mut self, out: &mut [u8]) -> usize {
                let socket = self.sockets.get_mut::<tcp::Socket>(self.handle);
                if socket.can_recv() {
                    socket.recv_slice(out).unwrap()
                } else {
                    0
                }
            }

            pub(crate) fn receive_eof(&self) -> bool {
                let socket = self.sockets.get::<tcp::Socket>(self.handle);
                !socket.may_recv() && !socket.can_recv()
            }

            pub(crate) fn close(&mut self) {
                self.sockets.get_mut::<tcp::Socket>(self.handle).close();
            }
        }

        /// Deterministic peer -> actual smoltcp L3 stack -> relay payload ->
        /// committed reverse output -> peer. No Wintun driver or carrier
        /// privileges are simulated as native Windows evidence.
        #[cfg(all(windows, target_arch = "x86_64"))]
        pub(crate) fn diagnostic_roundtrip(
            ipv6: bool,
            transport: Transport,
            port: u16,
            input: &[u8],
            check: impl FnOnce(Tuple, &[u8]),
        ) {
            let (src, dst): (IpAddr, IpAddr) = if ipv6 {
                (
                    "fd54:6865:6961:ffff::1".parse().unwrap(),
                    "fd54:6865:6961::1".parse().unwrap(),
                )
            } else {
                (
                    "198.18.127.1".parse().unwrap(),
                    "198.18.0.1".parse().unwrap(),
                )
            };
            let mut stack = FlowStack::new(
                src.is_ipv4().then_some(src),
                src.is_ipv6().then_some(src),
                13,
            )
            .unwrap();
            let (mut iface, mut link, mut sockets) = peer(src, dst);
            let handle = match transport {
                Transport::Tcp => {
                    let mut socket = tcp::Socket::new(
                        tcp::SocketBuffer::new(vec![0; TCP_BYTES]),
                        tcp::SocketBuffer::new(vec![0; TCP_BYTES]),
                    );
                    socket
                        .connect(iface.context(), SocketAddr::new(dst, port), 41000)
                        .unwrap();
                    sockets.add(socket)
                }
                Transport::Udp => {
                    let mut socket = udp::Socket::new(
                        udp::PacketBuffer::new(
                            vec![udp::PacketMetadata::EMPTY; 8],
                            vec![0; UDP_BYTES],
                        ),
                        udp::PacketBuffer::new(
                            vec![udp::PacketMetadata::EMPTY; 8],
                            vec![0; UDP_BYTES],
                        ),
                    );
                    socket.bind(41000).unwrap();
                    socket
                        .send_slice(input, SocketAddr::new(dst, port))
                        .unwrap();
                    sockets.add(socket)
                }
            };
            let mut check = Some(check);
            let mut sent = transport == Transport::Udp;
            let mut payload = Vec::new();
            let response = b"diagnostic-peer-reply";
            for tick in 0..500 {
                pump(&mut stack, &mut iface, &mut link, &mut sockets, tick * 20);
                match transport {
                    Transport::Tcp => {
                        let socket = sockets.get_mut::<tcp::Socket>(handle);
                        if !sent && socket.can_send() {
                            assert_eq!(socket.send_slice(input).unwrap(), input.len());
                            sent = true;
                        }
                        if socket.recv_queue() >= response.len() {
                            let mut received = vec![0; response.len()];
                            assert_eq!(socket.recv_slice(&mut received).unwrap(), response.len());
                            assert_eq!(received, response);
                            assert!(check.is_none());
                            return;
                        }
                    }
                    Transport::Udp => {
                        let socket = sockets.get_mut::<udp::Socket>(handle);
                        if socket.can_recv() {
                            let (received, _) = socket.recv().unwrap();
                            assert_eq!(received, response);
                            assert!(check.is_none());
                            return;
                        }
                    }
                }
                for id in stack.ids() {
                    let mut bytes = [0; MTU];
                    match stack.read(id, &mut bytes) {
                        Ok(Read::Data(n)) => {
                            payload.extend_from_slice(&bytes[..n]);
                            assert!(payload.len() <= input.len());
                            if payload.len() == input.len() {
                                assert_eq!(payload, input);
                                let tuple = stack.tuple(id).unwrap();
                                assert_eq!(tuple.source, SocketAddr::new(src, 41000));
                                assert_eq!(tuple.destination, SocketAddr::new(dst, port));
                                assert_eq!(tuple.transport, transport);
                                check.take().expect("only one relay invocation")(tuple, &payload);
                                assert_eq!(stack.write(id, response).unwrap(), response.len());
                            }
                        }
                        Ok(Read::Pending) | Err(Error::Backpressure) => {}
                        other => panic!("fixture read: {other:?}"),
                    }
                }
            }
            panic!("L3 peer did not receive committed output");
        }

        #[test]
        fn simultaneous_tcp_same_destination_and_independent_half_close() {
            for (src, dst) in [
                ("192.0.2.1", "203.0.113.17"),
                ("2001:db8::1", "2001:db8:1::17"),
            ] {
                let src: IpAddr = src.parse().unwrap();
                let dst: IpAddr = dst.parse().unwrap();
                let mut stack = FlowStack::new(
                    src.is_ipv4().then_some(src),
                    src.is_ipv6().then_some(src),
                    13,
                )
                .unwrap();
                let (mut iface, mut link, mut sockets) = peer(src, dst);
                let handles: Vec<_> = (0..2)
                    .map(|n| {
                        let mut tcp = tcp::Socket::new(
                            tcp::SocketBuffer::new(vec![0; TCP_BYTES]),
                            tcp::SocketBuffer::new(vec![0; TCP_BYTES]),
                        );
                        tcp.connect(iface.context(), SocketAddr::new(dst, 443), 41000u16 + n)
                            .unwrap();
                        sockets.add(tcp)
                    })
                    .collect();
                let mut sent = [false; 2];
                let mut received = [false; 2];
                let mut done = [false; 2];
                for tick in 0..500 {
                    pump(&mut stack, &mut iface, &mut link, &mut sockets, tick * 20);
                    for (n, handle) in handles.iter().enumerate() {
                        let s = sockets.get_mut::<tcp::Socket>(*handle);
                        if !sent[n] && s.can_send() {
                            assert_eq!(s.send_slice(&[n as u8; 8]).unwrap(), 8);
                            s.close();
                            sent[n] = true;
                        }
                        if s.recv_queue() >= 8 && !received[n] {
                            let mut data = [0; 8];
                            assert_eq!(s.recv_slice(&mut data).unwrap(), 8);
                            assert_eq!(data, [n as u8; 8]);
                            received[n] = true;
                        }
                        done[n] |= received[n] && !s.may_recv();
                    }
                    for id in stack.ids() {
                        let mut data = [0; 32];
                        match stack.read(id, &mut data) {
                            Ok(Read::Data(n)) => {
                                assert!(stack.has_pending_output_capacity(id));
                                assert_eq!(stack.write(id, &data[..n]).unwrap(), n);
                            }
                            Ok(Read::Eof) => stack.finish_tx(id).unwrap(),
                            Ok(Read::Pending) | Err(Error::Closed) => {}
                            Err(e) => panic!("read: {e:?}"),
                        }
                    }
                    if done == [true; 2] {
                        break;
                    }
                }
                assert_eq!(done, [true; 2]);
                assert_eq!(stack.ids().len(), 2);
                let a = stack.tuple(stack.ids()[0]).unwrap();
                let b = stack.tuple(stack.ids()[1]).unwrap();
                assert_ne!(a.source, b.source);
                assert_eq!(a.destination, b.destination);
            }
        }

        #[test]
        fn udp_zero_length_and_ticket_backpressure() {
            let src: IpAddr = "192.0.2.1".parse().unwrap();
            let dst: IpAddr = "203.0.113.18".parse().unwrap();
            let mut stack = FlowStack::new(Some(src), None, 7).unwrap();
            let (mut iface, mut link, mut sockets) = peer(src, dst);
            let mut s = udp::Socket::new(
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; UDP_BYTES]),
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0; UDP_BYTES]),
            );
            s.bind(41001).unwrap();
            s.send_slice(&[], SocketAddr::new(dst, 53)).unwrap();
            let handle = sockets.add(s);
            let _ = iface.poll(Instant::from_millis(0), &mut link, &mut sockets);
            let frame = link.tx.pop_front().unwrap();
            assert_eq!(stack.ingest(&frame, false), Err(Error::Closed));
            let Ingress::New(id, _) = stack.ingest(&frame, true).unwrap() else {
                panic!()
            };
            for _ in 1..QUEUE {
                stack.ingest(&frame, true).unwrap();
            }
            assert_eq!(stack.ingest(&frame, true), Err(Error::Backpressure));
            stack.poll(1).unwrap();
            assert!(!stack.has_pending_input(id));
            assert_eq!(stack.read(id, &mut []), Err(Error::Backpressure));
            assert!(stack.peek_output().unwrap().is_none());
            assert_eq!(stack.write(id, &[]), Err(Error::Backpressure));
            stack.admit(id).unwrap();
            assert!(stack.has_pending_input(id));
            stack.poll(1).unwrap();
            assert!(stack.has_pending_input(id));
            assert_eq!(stack.read(id, &mut []).unwrap(), Read::Data(0));
            assert_eq!(stack.write(id, &[]).unwrap(), 0);
            stack.poll(2).unwrap();
            let (meta, original) = stack.peek_output().unwrap().unwrap();
            let original = original.to_vec();
            assert_eq!(meta.flow, id);
            assert_eq!(meta.kind, OutputKind::Payload);
            let ticket = meta.ticket;
            let (same, packet) = stack.peek_output().unwrap().unwrap();
            assert_eq!(same, meta);
            assert_eq!(packet, original.as_slice());
            assert_eq!(stack.reap(id), Err(Error::Backpressure));
            stack.commit_output(ticket).unwrap();
            assert_eq!(stack.commit_output(ticket), Err(Error::Stale));
            assert!(link.push(&original));
            let _ = iface.poll(Instant::from_millis(3), &mut link, &mut sockets);
            assert_eq!(
                sockets
                    .get_mut::<udp::Socket>(handle)
                    .recv()
                    .unwrap()
                    .0
                    .len(),
                0
            );
            stack.abort(id).unwrap();
            stack.reap(id).unwrap();
            let Ingress::New(next, _) = stack.ingest(&frame, true).unwrap() else {
                panic!()
            };
            assert_ne!(next, id);
            assert_eq!(stack.write(id, &[1]), Err(Error::Stale));
            // Revocation while a reply is waiting on the Wintun send ring
            // invalidates both the queued packet and the old output ticket.
            stack.admit(next).unwrap();
            stack.poll(4).unwrap();
            assert_eq!(stack.read(next, &mut []).unwrap(), Read::Data(0));
            stack.write(next, &[]).unwrap();
            stack.poll(5).unwrap();
            let pending = stack.peek_output().unwrap().unwrap().0;
            assert_eq!(pending.flow, next);
            stack.revoke(next).unwrap();
            assert!(!stack.has_pending_input(next));
            assert_eq!(stack.commit_output(pending.ticket), Err(Error::Stale));
            assert_eq!(stack.admit(next), Err(Error::Closed));
            assert_eq!(stack.ingest(&frame, true), Err(Error::Closed));
            stack.poll(6).unwrap();
            assert!(stack.peek_output().unwrap().is_none());
            stack.reap(next).unwrap();
            let Ingress::New(third, _) = stack.ingest(&frame, true).unwrap() else {
                panic!()
            };
            assert_ne!(third, next);
            assert_eq!(stack.read(third, &mut []), Err(Error::Backpressure));
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_queues_and_backpressure() {
        let mut link = Link::default();
        for _ in 0..QUEUE {
            assert!(link.push(&[0; MTU]));
        }
        assert!(!link.push(&[1]));
        assert!(!link.push(&[0; MTU + 1]));
        assert_eq!(link.rx.len(), QUEUE);
        for _ in 0..QUEUE {
            link.transmit(Instant::from_millis(0))
                .unwrap()
                .consume(1, |b| b[0] = 9);
        }
        assert!(link.transmit(Instant::from_millis(0)).is_none());
        assert!(link.receive(Instant::from_millis(0)).is_none());
        assert_eq!(link.rx.len(), QUEUE);
        link.tx.pop_front();
        assert!(link.receive(Instant::from_millis(0)).is_some());
        assert_eq!(link.rx.len(), QUEUE - 1);
    }
}
