//! Isolated development UDP session for exercising application-space
//! packet protection, STREAM, ACK and retransmission. Raw key fixtures stay
//! loopback-only; TLS sessions support explicitly pinned network trials.
//! This is not a generally selectable production QUIC endpoint.
use super::handshake::ApplicationKeys;
use super::key_material::KeyPair;
use super::listener::SessionIo;
use super::{
    ack_tx::History,
    flow::ReceiveFlow,
    frames::{self, Frame},
    packet::{self, Reader, Writer},
    scheduler::Scheduler,
    send_flow::SendFlow,
    spaces::Space,
};
use super::{
    handshake_udp::{HandshakeTail, TailEvent, TailFlush},
    key_update,
    lifecycle::{Idle, Shutdown, ShutdownPhase},
    path::{ConnectionId, Paths, PeerIds},
};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};
use tokio::net::UdpSocket;

const CID_LEN: usize = 8;
const MTU: usize = 1200;
const MAX_STREAMS: u64 = 8;
const FLOW_LIMIT: u64 = 64 * 1024;

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Scope,
    Protocol,
    Closed,
    Packet(packet::Error),
    Send(super::send_flow::Error),
    Receive(super::flow::Error),
    Schedule(super::scheduler::Error),
}

enum Protection {
    Fixed {
        reader: Reader,
        writer: Writer,
    },
    Rotating {
        reader: Box<key_update::Receiver>,
        writer: key_update::Sender,
    },
}

pub(crate) struct Established {
    pub protection: ApplicationKeys,
    pub idle_timeout: Duration,
    pub binding: zeroize::Zeroizing<[u8; 32]>,
    pub peer_leaf: Option<Vec<u8>>,
    pub peer_limits: super::parameters::Limits,
    pub peer_reset_token: Option<[u8; 16]>,
    pub peer_disable_migration: bool,
    pub tail: Option<HandshakeTail>,
    pub scheduler: Scheduler,
    pub early_application: Vec<Vec<u8>>,
    pub post_handshake: Option<Box<super::handshake::Driver>>,
}

pub(crate) type MarkedSend = io::Result<(usize, super::ecn::Mark)>;

/// Serialize one nonblocking socket poll with frontend cancellation.
/// The guard never lives across Pending or any await.
pub(crate) trait PacketGate: Sync {
    fn poll_send(
        &self,
        stream_sensitive: bool,
        attempt: &mut dyn FnMut() -> std::task::Poll<MarkedSend>,
    ) -> std::task::Poll<Option<MarkedSend>>;
    fn ready(&self) -> &tokio::sync::Notify;

    /// Synchronous close fence for the final native socket handoff.
    /// Standalone/test gates do not grant migration by default.
    fn migration_fence(&self, _commit: &mut dyn FnMut() -> Result<(), Error>) -> Result<(), Error> {
        Err(Error::Scope)
    }

    /// Publish authenticated terminal stream state before any further I/O.
    /// The bridge implements this synchronously; standalone sessions have
    /// no frontend handoff slots to revoke.
    fn publish_peer_terminal(&self, _session: &LabSession) {}
}

pub(super) async fn guarded_packet_send(
    send: impl std::future::Future<Output = MarkedSend>,
    gate: Option<&dyn PacketGate>,
    stream_sensitive: bool,
) -> Option<MarkedSend> {
    let Some(gate) = gate else {
        return Some(send.await);
    };
    tokio::pin!(send);
    loop {
        tokio::select! {
            biased;
            result = std::future::poll_fn(|cx| {
                gate.poll_send(stream_sensitive, &mut || {
                    std::future::Future::poll(send.as_mut(), cx)
                })
            }) => return result,
            _ = gate.ready().notified() => {}
        }
    }
}

pub struct LabSession {
    socket: SessionIo,
    paths: Paths,
    local_ids: BTreeMap<u64, [u8; CID_LEN]>,
    next_local_sequence: u64,
    peer_cid_limit: usize,
    peer_disable_migration: bool,
    auto_cids: bool,
    cid_retry_at: Option<Instant>,
    peer_ids: PeerIds,
    protection: Option<Protection>,
    handshake_tail: Option<HandshakeTail>,
    early_application: VecDeque<Vec<u8>>,
    post_handshake: Option<Box<super::handshake::Driver>>,
    acknowledgments: History,
    send: SendFlow,
    receive: ReceiveFlow,
    scheduler: Scheduler,
    closed: bool,
    shutdown: Shutdown,
    server: bool,
    confirmed: bool,
    idle: Idle,
    binding: Option<zeroize::Zeroizing<[u8; 32]>>,
    peer_leaf: Option<Vec<u8>>,
    peer_application_close: Option<u64>,
}

/// Once a rebind mutates CID or packet state, rollback is no longer safe:
/// the peer may have observed a packet. Cancellation must be terminal,
/// exactly like an uncertain UDP send. Preflight never arms this guard.
struct RebindCommit<'a> {
    session: &'a mut LabSession,
    committed: bool,
}

impl Drop for RebindCommit<'_> {
    fn drop(&mut self) {
        if !self.committed {
            self.session.abort();
        }
    }
}

impl LabSession {
    /// RTT learned by the native authenticated QUIC recovery path.
    pub(crate) fn measured_rtt(&self) -> Option<Duration> {
        self.scheduler.measured_rtt()
    }

    /// Accept only explicitly provided application keys from a completed TLS
    /// session in a controlled fixture. This function does not verify TLS
    /// completion or identity, so it must not be used for product admission.
    pub async fn connect(
        socket: UdpSocket,
        peer: SocketAddr,
        server: bool,
        local_cid: [u8; CID_LEN],
        remote_cid: [u8; CID_LEN],
        keys: impl Into<KeyPair>,
    ) -> Result<Self, Error> {
        let keys = keys.into();
        Self::connect_inner(
            socket.into(),
            peer,
            server,
            local_cid,
            &remote_cid,
            Protection::Fixed {
                reader: Reader::new(keys.remote),
                writer: Writer::new(keys.local),
            },
            false,
        )
    }

    /// Only the UDP handshake driver can construct this session. Server
    /// TLS completion confirms its handshake; the client waits for the
    /// authenticated HANDSHAKE_DONE frame.
    pub(crate) async fn after_handshake(
        socket: SessionIo,
        peer: SocketAddr,
        server: bool,
        local_cid: [u8; CID_LEN],
        remote_cid: &[u8],
        established: Established,
    ) -> Result<Self, Error> {
        let Established {
            protection,
            idle_timeout,
            binding,
            peer_leaf,
            peer_limits,
            peer_reset_token,
            peer_disable_migration,
            tail,
            scheduler,
            early_application,
            post_handshake,
        } = established;
        let ApplicationKeys { local, remote } = protection;
        let protection = Protection::Rotating {
            reader: Box::new(
                key_update::Receiver::from_traffic_secret(remote).map_err(Error::Packet)?,
            ),
            writer: key_update::Sender::from_traffic_secret(local).map_err(Error::Packet)?,
        };
        let mut session = Self::connect_inner(
            socket, peer, server, local_cid, remote_cid, protection, server,
        )?;
        // Preserve the actual path controller and RTT learned during TLS.
        // Fixed-key fixtures still use the isolated CUBIC scheduler.
        session.peer_ids =
            PeerIds::with_initial(remote_cid, peer_reset_token, 2).map_err(|_| Error::Protocol)?;
        session.peer_cid_limit = peer_limits.active_cid_limit.min(8) as usize;
        session.peer_disable_migration = peer_disable_migration;
        use crate::transport_policy as policy;
        let bidi = u64::from(policy::MAX_BIDI_STREAMS);
        let uni = u64::from(policy::MAX_QUIC_UNI_STREAMS);
        let window = u64::from(policy::QUIC_STREAM_RECEIVE_BYTES);
        session.send = SendFlow::from_peer(server, peer_limits, bidi).map_err(Error::Send)?;
        session.receive = ReceiveFlow::new(
            server,
            bidi,
            uni,
            window,
            window as usize,
            u64::from(policy::QUIC_CONNECTION_RECEIVE_BYTES),
        )
        .map_err(Error::Receive)?;
        session
            .receive
            .enable_local_bidi(bidi)
            .map_err(Error::Receive)?;
        session.receive.enable_autotune().map_err(Error::Receive)?;
        session.scheduler = scheduler;
        let options = session.socket.options();
        if options.df {
            session
                .scheduler
                .enable_mtu(peer_limits.max_udp_payload, Instant::now());
        }
        session.scheduler.enable_ecn(options.ecn);
        session.scheduler.application_ack_timing(
            peer_limits.ack_delay_exponent,
            peer_limits.max_ack_delay_ms,
            server,
        );
        session.idle = Idle::new(Instant::now(), idle_timeout);
        session.binding = Some(binding);
        session.peer_leaf = peer_leaf;
        session.handshake_tail = tail;
        session.early_application = early_application.into();
        session.post_handshake = post_handshake;
        if server {
            session
                .scheduler
                .enqueue(vec![0x1e])
                .map_err(Error::Schedule)?;
        }
        Ok(session)
    }

    fn connect_inner(
        socket: SessionIo,
        peer: SocketAddr,
        server: bool,
        local_cid: [u8; CID_LEN],
        remote_cid: &[u8],
        protection: Protection,
        confirmed: bool,
    ) -> Result<Self, Error> {
        let local = socket.local_addr().map_err(Error::Io)?;
        if !socket.scope().permits(local, peer)
            || local_cid.as_slice() == remote_cid
            || local_cid == [0; CID_LEN]
            || remote_cid.is_empty()
            || remote_cid.len() > 20
            || remote_cid.iter().all(|b| *b == 0)
        {
            return Err(Error::Scope);
        }
        // Preserve the exact pinned peer established during the handshake.
        match (socket.native_pinned(), socket.peer_addr()) {
            (true, Ok(connected)) if connected == peer => {}
            (false, Err(error)) if error.kind() == io::ErrorKind::NotConnected => {}
            _ => return Err(Error::Scope),
        }
        let mut send =
            SendFlow::new(server, MAX_STREAMS, FLOW_LIMIT, FLOW_LIMIT).map_err(Error::Send)?;
        send.enable_bidi(MAX_STREAMS, MAX_STREAMS)
            .map_err(Error::Send)?;
        let mut receive = ReceiveFlow::new(
            server,
            MAX_STREAMS,
            MAX_STREAMS,
            FLOW_LIMIT,
            FLOW_LIMIT as usize,
            FLOW_LIMIT,
        )
        .map_err(Error::Receive)?;
        receive
            .enable_local_bidi(MAX_STREAMS)
            .map_err(Error::Receive)?;
        Ok(Self {
            socket,
            paths: Paths::new_validated(peer),
            local_ids: BTreeMap::from([(0, local_cid)]),
            next_local_sequence: 1,
            peer_cid_limit: 2,
            peer_disable_migration: false,
            auto_cids: false,
            cid_retry_at: None,
            peer_ids: PeerIds::with_initial(remote_cid, None, 2).map_err(|_| Error::Protocol)?,
            protection: Some(protection),
            handshake_tail: None,
            early_application: VecDeque::new(),
            post_handshake: None,
            acknowledgments: History::default(),
            send,
            receive,
            scheduler: Scheduler::default(),
            closed: false,
            shutdown: Shutdown::default(),
            server,
            confirmed,
            idle: Idle::new(Instant::now(), Duration::from_secs(30)),
            binding: None,
            peer_leaf: None,
            peer_application_close: None,
        })
    }

    pub(crate) fn peer_leaf(&self) -> Option<&[u8]> {
        self.peer_leaf.as_deref()
    }

    pub fn handshake_confirmed(&self) -> bool {
        self.confirmed
    }

    /// Only TLS-established laboratory sessions have exporter material.
    /// Taking it is not an admission decision; the HTTP layer must verify it.
    pub(crate) fn take_channel_binding(&mut self) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        if self.active() {
            self.binding.take()
        } else {
            None
        }
    }

    pub(crate) fn peer_application_close(&self) -> Option<u64> {
        self.peer_application_close
    }

    pub(crate) fn peer_streams(&self) -> Vec<u64> {
        self.receive.peer_streams()
    }

    pub(crate) fn send_reset_code(&self, id: u64) -> Option<u64> {
        self.send.reset_code(id)
    }

    pub(crate) fn recv_reset_code(&self, id: u64) -> Option<u64> {
        self.receive.reset_code(id)
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.paths.active()
    }

    pub(crate) fn enable_auto_cids(&mut self) {
        self.auto_cids = true;
    }

    fn needs_cid(&self) -> bool {
        self.auto_cids
            && self.confirmed
            && self.active()
            && self.local_ids.len() < self.peer_cid_limit.min(2)
            && self.next_local_sequence <= super::wire::MAX_VARINT
    }

    async fn replenish_cids(&mut self, now: Instant) -> Result<(), Error> {
        if !self.needs_cid()
            || !self.scheduler.can_queue()
            || self.cid_retry_at.is_some_and(|at| now < at)
        {
            return Ok(());
        }
        match self.advertise_connection_id().await {
            Ok(_) => self.cid_retry_at = None,
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => {
                self.cid_retry_at = now.checked_add(Duration::from_secs(1));
            }
            Err(e) => return Err(e),
        }
        Ok(())
    }

    /// Advertise one fresh, registered local CID over authenticated 1-RTT.
    /// Registration precedes transmission; never advertise an unroutable alias.
    /// This is still a laboratory operation, not production admission.
    pub async fn advertise_connection_id(&mut self) -> Result<u64, Error> {
        if !self.confirmed
            || !self.active()
            || self.local_ids.len() >= self.peer_cid_limit
            || !self.scheduler.can_queue()
            || self.next_local_sequence > super::wire::MAX_VARINT
        {
            return Err(Error::Scope);
        }
        let (cid, token) = self.socket.issue_cid().await.map_err(Error::Io)?;
        if cid == [0; CID_LEN] || self.local_ids.values().any(|old| *old == cid) {
            return Err(Error::Protocol);
        }
        let sequence = self.next_local_sequence;
        let mut frame = vec![0x18];
        let mut scratch = [0; 8];
        frame.extend_from_slice(
            super::wire::encode_varint(sequence, &mut scratch).ok_or(Error::Protocol)?,
        );
        frame.extend_from_slice(&[0, CID_LEN as u8]);
        frame.extend_from_slice(&cid);
        frame.extend_from_slice(&token);
        self.scheduler.enqueue(frame).map_err(Error::Schedule)?;
        self.local_ids.insert(sequence, cid);
        self.next_local_sequence += 1;
        Ok(sequence)
    }

    fn queue_retire_cid(&mut self, sequence: u64) -> Result<(), Error> {
        let mut frame = vec![0x19];
        let mut scratch = [0; 8];
        frame.extend_from_slice(
            super::wire::encode_varint(sequence, &mut scratch).ok_or(Error::Protocol)?,
        );
        self.scheduler.enqueue(frame).map_err(Error::Schedule)
    }

    /// Controlled rebinding: a different authorized IP requires a fresh peer
    /// CID and recovery reset. The original socket scope cannot be expanded.
    /// Existing streams and cryptographic packet numbers remain intact.
    pub async fn rebind(&mut self, socket: UdpSocket, now: Instant) -> Result<(), Error> {
        self.rebind_checked(socket, now, None).await
    }

    pub(crate) async fn rebind_checked(
        &mut self,
        socket: UdpSocket,
        now: Instant,
        gate: Option<&dyn PacketGate>,
    ) -> Result<(), Error> {
        // The native carrier lease belongs to the old kernel socket.
        // Never replace it with an unregistered SessionIo::direct.
        // A fresh admitted connection is required until transactional
        // native socket migration is implemented.
        if self.server
            || self.peer_disable_migration
            || !self.confirmed
            || !self.active()
            || self.socket.native_pinned()
        {
            return Err(Error::Scope);
        }
        let previous = self.socket.local_addr().map_err(Error::Io)?;
        let next = socket.local_addr().map_err(Error::Io)?;
        let cross_ip = next.ip() != previous.ip();
        let rotate = self.peer_ids.has_spare();
        let scope = self.socket.scope();
        if !scope.permits(next, self.paths.active())
            || (cross_ip && !rotate)
            || (rotate && !self.scheduler.can_queue())
            || next == previous
            || next == self.paths.active()
            || socket.peer_addr().is_ok()
            || !self.scheduler.can_send_path()
        {
            return Err(Error::Scope);
        }
        let replacement = SessionIo::direct(socket, scope);
        let mut commit = RebindCommit {
            session: self,
            committed: false,
        };
        let session = &mut *commit.session;
        if rotate {
            let retired = session.peer_ids.rotate().ok_or(Error::Protocol)?;
            session.queue_retire_cid(retired)?;
        }
        if cross_ip {
            session.scheduler.restart_path(now);
        } else {
            session.scheduler.reset_mtu(now);
        }
        // Keep ownership of the previous socket until the send resolves.
        // On any error/cancellation the guard makes the mutated session
        // terminal; never try to replay on an obsolete path or packet number.
        let previous = std::mem::replace(&mut session.socket, replacement);
        if !session.socket.options().df {
            session.scheduler.disable_mtu();
        }
        let peer = session.paths.active();
        if !session.send_path(peer, &[1], now, gate).await? {
            return Err(Error::Closed);
        }
        commit.committed = true;
        drop(previous);
        Ok(())
    }

    /// Explicit same-source native migration on the sole H3 driver.
    /// Preparation is reversible. After rotating the CID, uncertain
    /// completion is terminal rather than reusing a CID on the old path.
    pub(crate) async fn migrate_native(
        &mut self,
        gate: &dyn PacketGate,
        cancelled: &std::sync::Mutex<bool>,
    ) -> Result<(), Error> {
        if self.server
            || self.peer_disable_migration
            || !self.confirmed
            || !self.active()
            || !self.socket.native_pinned()
            || self.handshake_tail.is_some()
            || !self.early_application.is_empty()
            || !matches!(&self.protection, Some(Protection::Rotating { .. }))
            || !self.peer_ids.has_spare()
            || !self.scheduler.can_queue()
            || !self.scheduler.can_send_candidate()
        {
            return Err(Error::Scope);
        }
        let now = Instant::now();
        let pto = self.scheduler.base_pto().max(Duration::from_millis(1));
        let limit = pto
            .saturating_mul(3)
            .clamp(Duration::from_secs(3), Duration::from_secs(30));
        let deadline = now.checked_add(limit).ok_or(Error::Protocol)?;
        let deadline = self
            .idle
            .deadline(pto)
            .map_or(deadline, |idle| deadline.min(idle));
        tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.migrate_native_inner(gate, cancelled, pto, deadline),
        )
        .await
        .map_err(|_| Error::Closed)?
    }

    async fn migrate_native_inner(
        &mut self,
        gate: &dyn PacketGate,
        cancelled: &std::sync::Mutex<bool>,
        pto: Duration,
        deadline: Instant,
    ) -> Result<(), Error> {
        use ring::rand::{SecureRandom, SystemRandom};
        let check = || {
            gate.migration_fence(&mut || {
                if *cancelled.lock().map_err(|_| Error::Closed)? {
                    Err(Error::Closed)
                } else {
                    Ok(())
                }
            })
        };
        check()?;
        let mut candidate = self
            .socket
            .prepare_native_replacement()
            .await
            .map_err(Error::Io)?;
        let peer = self.paths.active();
        let next = candidate.local_addr().map_err(Error::Io)?;
        if !self.socket.scope().permits(next, peer) {
            return Err(Error::Scope);
        }
        self.socket
            .check_native_replacement(&candidate)
            .map_err(Error::Io)?;
        let mut challenge = [0; 8];
        SystemRandom::new()
            .fill(&mut challenge)
            .map_err(|_| Error::Protocol)?;
        check()?;

        let mut commit = RebindCommit {
            session: self,
            committed: false,
        };
        let session = &mut *commit.session;
        let retired = session.peer_ids.rotate().ok_or(Error::Protocol)?;
        let mut own_challenge = vec![0x1a];
        own_challenge.extend_from_slice(&challenge);
        let mut next_retry = Instant::now();
        let mut attempts = 0;
        let mut proof = super::path::InitiatorProof::new(challenge);
        let mut last_peer_challenge: Option<[u8; 8]> = None;
        let mut buffer = [0; super::mtu::MAX_UDP_PAYLOAD + 1];

        // The sole driver temporarily pauses application I/O; the old
        // socket/lease stay alive. No application frames received on the
        // candidate are applied or ACKed until commit. Reliable frames
        // still pending are requeued when the new path is installed.
        while !proof.complete() {
            check()?;
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::Closed);
            }
            if attempts < 3 && now >= next_retry {
                // A repeated challenge also replenishes the peer's
                // amplification budget if its own challenge was lost.
                session
                    .send_native_probe(&candidate, &own_challenge, gate, deadline)
                    .await?;
                if let Some(value) =
                    last_peer_challenge.filter(|_| !proof.peer_confirmed() && proof.can_respond())
                {
                    let mut response = vec![0x1b];
                    response.extend_from_slice(&value);
                    let number = session
                        .send_native_probe(&candidate, &response, gate, deadline)
                        .await?;
                    proof.sent_response(number).map_err(|_| Error::Protocol)?;
                }
                attempts += 1;
                next_retry = Instant::now().checked_add(pto).ok_or(Error::Protocol)?;
            }
            let wake_at = if attempts < 3 {
                deadline.min(next_retry)
            } else {
                deadline
            };
            let received = tokio::select! {
                biased;
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake_at)) => continue,
                result = candidate.recv_probe(&mut buffer) => result.map_err(Error::Io)?,
                _ = gate.ready().notified() => continue,
            };
            let now = Instant::now();
            let Some(opened) = session.open_native_probe(&buffer[..received], now)? else {
                continue;
            };
            let frames =
                frames::decode(&opened.payload, Space::Application).map_err(|_| Error::Protocol)?;
            // Reject forged/future/burned ACK evidence before processing
            // any proof or issuing another packet number.
            for frame in &frames {
                if let Frame::Ack(ack) = frame {
                    session
                        .scheduler
                        .validate_ack(ack, now)
                        .map_err(Error::Schedule)?;
                }
            }
            let mut peer_challenge = None;
            for frame in frames {
                match frame {
                    Frame::PathResponse(value) => proof.response(value),
                    Frame::PathChallenge(value) if peer_challenge.is_none() => {
                        peer_challenge = Some(value)
                    }
                    Frame::Ack(ack) => proof.acknowledge(&ack),
                    Frame::Close { .. } => return Err(Error::Closed),
                    // Do not deliver or acknowledge unrelated application
                    // data on the candidate before its validation.
                    _ => {}
                }
            }
            if let Some(value) = peer_challenge {
                last_peer_challenge = Some(value);
                // A fixed response budget limits authenticated peer work.
                if !proof.can_respond() {
                    return Err(Error::Protocol);
                }
                let mut response = vec![0x1b];
                response.extend_from_slice(&value);
                let number = session
                    .send_native_probe(&candidate, &response, gate, deadline)
                    .await?;
                proof.sent_response(number).map_err(|_| Error::Protocol)?;
            }
        }

        // All irreversible changes after the proof are synchronous and
        // serialized with frontend close, request cancellation and owner
        // revoke. Never drop the displaced kernel lease under either lock.
        gate.migration_fence(&mut || {
            let cancellation = cancelled.lock().map_err(|_| Error::Closed)?;
            if *cancellation || Instant::now() >= deadline {
                return Err(Error::Closed);
            }
            session.queue_retire_cid(retired)?;
            session
                .socket
                .install_native_replacement(&mut candidate)
                .map_err(Error::Io)?;
            let now = Instant::now();
            session.scheduler.restart_path(now);
            if !session.socket.options().df {
                session.scheduler.disable_mtu();
            }
            session.idle.received(now);
            Ok(())
        })?;
        commit.committed = true;
        drop(candidate);
        Ok(())
    }

    async fn send_native_probe(
        &mut self,
        candidate: &crate::routing::carrier_socket::PreparedUdp,
        frame: &[u8],
        gate: &dyn PacketGate,
        deadline: Instant,
    ) -> Result<u64, Error> {
        if !self.scheduler.can_send_candidate() {
            return Err(Error::Scope);
        }
        self.socket
            .check_native_replacement(candidate)
            .map_err(Error::Io)?;
        let cid_len = self.peer_ids.current().ok_or(Error::Protocol)?.len();
        let capacity = MTU
            .checked_sub(1 + cid_len + 4 + 16)
            .ok_or(Error::Protocol)?;
        if frame.len() > capacity {
            return Err(Error::Protocol);
        }
        let mut payload = frame.to_vec();
        payload.resize(capacity, 0);
        let (number, packet) = self.seal(&payload)?;
        let result = Self::send_before_idle(
            Some(deadline),
            async {
                candidate
                    .send_probe(&packet)
                    .await
                    .map(|n| (n, super::ecn::Mark::NotEct))
            },
            Some(gate),
            false,
        )
        .await?;
        let now = Instant::now();
        match result {
            Some(Ok((n, _))) if n == packet.len() => {
                self.scheduler
                    .record_candidate_path(number, now)
                    .map_err(Error::Schedule)?;
                Ok(number)
            }
            Some(Err(error)) => Err(Error::Io(error)),
            _ => Err(Error::Closed),
        }
    }

    fn open_native_probe(
        &mut self,
        packet: &[u8],
        now: Instant,
    ) -> Result<Option<packet::Opened>, Error> {
        if !(1 + CID_LEN + 4 + 16..=super::mtu::MAX_UDP_PAYLOAD).contains(&packet.len())
            || packet[0] & 0xc0 != 0x40
        {
            return Ok(None);
        }
        let cid = self
            .local_ids
            .values()
            .find(|cid| packet[1..1 + CID_LEN] == **cid)
            .copied();
        let Some(cid) = cid else {
            if self.peer_ids.matches_reset(packet) {
                return Err(Error::Closed);
            }
            return Ok(None);
        };
        let old_key_deadline = now
            .checked_add(self.scheduler.base_pto().saturating_mul(3))
            .ok_or(Error::Protocol)?;
        let Some(Protection::Rotating { reader, writer }) = self.protection.as_mut() else {
            return Err(Error::Scope);
        };
        match reader.open(&cid, packet, now, old_key_deadline, self.confirmed) {
            Ok(opened) => {
                writer.respond(reader.generation()).map_err(Error::Packet)?;
                Ok(Some(opened))
            }
            Err(packet::Error::Reserved | packet::Error::Limit) => Err(Error::Protocol),
            Err(packet::Error::Crypto | packet::Error::Header)
                if self.peer_ids.matches_reset(packet) =>
            {
                Err(Error::Closed)
            }
            Err(_) => Ok(None),
        }
    }

    /// Bound an unwritable UDP socket by the existing idle deadline.
    /// No new timer policy: idle expiry is terminal and silent.
    async fn send_before_idle(
        deadline: Option<Instant>,
        send: impl std::future::Future<Output = MarkedSend>,
        gate: Option<&dyn PacketGate>,
        stream_sensitive: bool,
    ) -> Result<Option<MarkedSend>, Error> {
        let operation = guarded_packet_send(send, gate, stream_sensitive);
        if let Some(deadline) = deadline {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => Err(Error::Closed),
                result = operation => Ok(result),
            }
        } else {
            Ok(operation.await)
        }
    }

    async fn send_path(
        &mut self,
        peer: SocketAddr,
        frame: &[u8],
        now: Instant,
        gate: Option<&dyn PacketGate>,
    ) -> Result<bool, Error> {
        self.send_path_sized(peer, frame, MTU, now, gate).await
    }

    async fn send_path_sized(
        &mut self,
        peer: SocketAddr,
        frame: &[u8],
        size: usize,
        now: Instant,
        gate: Option<&dyn PacketGate>,
    ) -> Result<bool, Error> {
        if peer == self.paths.active() {
            if !self.scheduler.can_send_path() {
                return Err(Error::Protocol);
            }
        } else if !self.scheduler.can_send_candidate() {
            return Ok(false);
        }
        let mut payload = frame.to_vec();
        // Fixed four-byte PN and the 16-byte AEAD tag used by this fixture.
        let cid_len = self.peer_ids.current().ok_or(Error::Protocol)?.len();
        let capacity = size
            .checked_sub(1 + cid_len + 4 + 16)
            .ok_or(Error::Protocol)?;
        if capacity < frame.len() {
            return Err(Error::Protocol);
        }
        payload.resize(capacity, 0);
        let (number, packet) = self.seal(&payload)?;
        let result = Self::send_before_idle(
            self.idle.deadline(self.scheduler.base_pto()),
            async {
                self.socket
                    .send_to(&packet, peer)
                    .await
                    .map(|n| (n, super::ecn::Mark::NotEct))
            },
            gate,
            false,
        )
        .await?;
        let now = Instant::now().max(now);
        let Some(result) = result else {
            // Path reservations stay charged; the packet was never sent.
            self.scheduler
                .burn_unsent(number, now)
                .map_err(Error::Schedule)?;
            return Ok(false);
        };
        match result {
            Ok((n, _)) if n == packet.len() => {
                if peer == self.paths.active() {
                    self.scheduler
                        .record_path(number, n, now)
                        .map_err(Error::Schedule)?;
                    self.idle.sent(now);
                } else {
                    self.scheduler
                        .record_candidate_path(number, now)
                        .map_err(Error::Schedule)?;
                    if let Some(challenge) = frame.strip_prefix(&[0x1a]) {
                        if let Ok(challenge) = <[u8; 8]>::try_from(challenge) {
                            self.paths.challenge_sent(peer, challenge, now);
                        }
                    }
                }
                Ok(true)
            }
            // A failed candidate must not kill the old validated route.
            // These synchronous failures did not transmit this packet;
            // its PN remains burned and its amplification reservation stays charged.
            Err(e)
                if peer != self.paths.active()
                    && (matches!(
                        e.kind(),
                        io::ErrorKind::NetworkUnreachable
                            | io::ErrorKind::HostUnreachable
                            | io::ErrorKind::AddrNotAvailable
                    ) || super::mtu::message_too_large(&e)) =>
            {
                self.scheduler
                    .burn_unsent(number, now)
                    .map_err(Error::Schedule)?;
                Ok(false)
            }
            Ok(_) => Err(Error::Protocol),
            Err(e) => Err(Error::Io(e)),
        }
    }

    pub fn update_keys(&mut self) -> Result<(), Error> {
        if !self.active() {
            return Err(Error::Closed);
        }
        match self.protection.as_mut().ok_or(Error::Closed)? {
            Protection::Rotating { writer, .. } => {
                writer.update(self.confirmed).map_err(Error::Packet)
            }
            Protection::Fixed { .. } => Err(Error::Protocol),
        }
    }

    pub fn open_uni(&mut self) -> Result<u64, Error> {
        if !self.active() {
            return Err(Error::Closed);
        }
        self.send.open().map_err(Error::Send)
    }

    pub fn open_bidi(&mut self) -> Result<u64, Error> {
        if !self.active() {
            return Err(Error::Closed);
        }
        if !self.receive.can_open_local_bidi() {
            return Err(Error::Send(super::send_flow::Error::Limit));
        }
        let id = self.send.open_bidi().map_err(Error::Send)?;
        if let Err(e) = self.receive.register_local_bidi(id) {
            self.abort();
            return Err(Error::Receive(e));
        }
        Ok(id)
    }

    pub fn queue(&mut self, id: u64, bytes: &[u8], fin: bool) -> Result<(), Error> {
        if !self.active() {
            return Err(Error::Closed);
        }
        if !self.scheduler.can_queue() {
            return Err(Error::Schedule(super::scheduler::Error::Limit));
        }
        let frame = self.send.encode(id, bytes, fin).map_err(Error::Send)?;
        self.scheduler.enqueue(frame).map_err(Error::Schedule)
    }

    pub fn reset_stream(&mut self, id: u64, code: u64) -> Result<(), Error> {
        if !self.active() {
            return Err(Error::Closed);
        }
        // A FIN/RESET acknowledged in full is already terminal on the
        // wire. Do not create a new terminal frame after that state.
        if self.send.terminal(id) && !self.scheduler.stream_pending(id) {
            return Ok(());
        }
        // Commit final offset once, discard every unsent/retransmittable
        // STREAM reference, then use the bounded terminal reserve. A full
        // data queue must not let a cancelled stream continue emitting.
        if let Some(frame) = self.send.reset(id, code).map_err(Error::Send)? {
            self.scheduler.cancel_stream(id);
            if let Err(e) = self.scheduler.enqueue_terminal(frame) {
                self.abort();
                return Err(Error::Schedule(e));
            }
        }
        Ok(())
    }

    pub fn stop_sending(&mut self, id: u64, code: u64) -> Result<(), Error> {
        if !self.active() {
            return Err(Error::Closed);
        }
        if !self.receive.needs_stop(id).map_err(Error::Receive)? {
            return Ok(());
        }
        let mut frame = vec![5];
        for value in [id, code] {
            let mut scratch = [0; 8];
            frame.extend_from_slice(
                super::wire::encode_varint(value, &mut scratch).ok_or(Error::Protocol)?,
            );
        }
        if let Err(e) = self.scheduler.enqueue_terminal(frame) {
            self.abort();
            return Err(Error::Schedule(e));
        }
        self.receive.abandon(id).map_err(Error::Receive)
    }

    pub(crate) fn send_capacity(&self, id: u64) -> usize {
        self.send.available(id)
    }

    pub(crate) fn lifetime_exhausted(&self, bidi: bool) -> bool {
        self.send.lifetime_exhausted(bidi)
    }

    /// A peer stream earns a new stream ID only after both relevant halves
    /// terminate and reliable STREAM/RESET frames are acknowledged.
    pub(crate) fn retire_stream(&mut self, id: u64, tx: bool, rx: bool) -> Result<bool, Error> {
        if tx && (!self.send.terminal(id) || self.scheduler.stream_pending(id)) {
            return Ok(false);
        }
        if !rx {
            if tx {
                self.send.retire(id);
            }
            return Ok(true);
        }
        let Some((grant, data)) = self.receive.retirement_credit(id) else {
            return Ok(false);
        };
        // Terminal final size is known. Remove obsolete controls before
        // reserving exactly the credit updates that change a limit.
        // A locally initiated bidi with consumed FIN needs no credit frame.
        self.scheduler.cancel_receive_stream(id);
        let slots = usize::from(grant.is_some()) + usize::from(data.is_some());
        if !self.scheduler.can_queue_n(slots) {
            return Ok(false);
        }
        let Some((grant, data)) = self.receive.retire(id) else {
            return Err(Error::Protocol);
        };
        if let Some(limit) = grant {
            let bidi = id & 2 == 0;
            if bidi {
                self.send.grant_peer_bidi(limit);
            }
            self.queue_credit(if bidi { 0x12 } else { 0x13 }, limit)?;
        }
        if let Some(limit) = data {
            self.queue_credit(0x10, limit)?;
        }
        if tx {
            self.send.retire(id);
        }
        Ok(true)
    }

    fn queue_credit(&mut self, ty: u8, limit: u64) -> Result<(), Error> {
        let mut frame = vec![ty];
        let mut scratch = [0; 8];
        frame.extend_from_slice(
            super::wire::encode_varint(limit, &mut scratch).ok_or(Error::Protocol)?,
        );
        self.scheduler.enqueue(frame).map_err(Error::Schedule)
    }

    pub fn pending(&self) -> usize {
        if self.active() {
            self.scheduler.pending()
        } else {
            0
        }
    }

    pub fn read(&mut self, id: u64, bytes: &mut [u8]) -> Result<usize, Error> {
        if !self.active() {
            return Err(Error::Closed);
        }
        self.receive.read(id, bytes).map_err(Error::Receive)
    }

    /// Explicit window replenishment for streaming fixtures. Reserving queue
    /// capacity first prevents granting credit without its reliable update.
    pub fn read_replenish(&mut self, id: u64, bytes: &mut [u8]) -> Result<usize, Error> {
        if !self.active() {
            return Err(Error::Closed);
        }
        // Reporting a terminal RESET needs no MAX_DATA or MAX_STREAM_DATA.
        if let Some(code) = self.receive.reset_code(id) {
            return Err(Error::Receive(super::flow::Error::Receive(
                super::stream::ReceiveError::Reset(code),
            )));
        }
        // A consumed or empty FIN needs no credit update. Report EOF even
        // when an unrelated stream has filled every reliable-frame slot.
        if self.receive.finished(id) {
            return Ok(0);
        }
        if !self.scheduler.can_queue_n(2) {
            return Err(Error::Schedule(super::scheduler::Error::Limit));
        }
        let (n, connection, stream) = self
            .receive
            .read_replenish_at(
                id,
                bytes,
                Instant::now(),
                self.scheduler.measured_rtt().unwrap_or_default(),
            )
            .map_err(Error::Receive)?;
        if n != 0 {
            for (ty, numbers) in [(0x10, vec![connection]), (0x11, vec![id, stream])] {
                let mut frame = vec![ty];
                for value in numbers {
                    let mut scratch = [0; 8];
                    frame.extend_from_slice(
                        super::wire::encode_varint(value, &mut scratch).ok_or(Error::Protocol)?,
                    );
                }
                if let Err(e) = self.scheduler.enqueue(frame) {
                    self.abort();
                    return Err(Error::Schedule(e));
                }
            }
        }
        Ok(n)
    }

    pub fn finished(&self, id: u64) -> bool {
        self.active() && self.receive.finished(id)
    }

    fn register_implicit(&mut self, id: u64) -> Result<(), Error> {
        self.receive.register_implicit(id).map_err(Error::Receive)?;
        if id & 2 == 0 && id & 1 != u64::from(self.server) {
            for prior in self
                .receive
                .peer_streams()
                .into_iter()
                .filter(|id| id & 2 == 0)
            {
                self.send.register_peer_bidi(prior).map_err(Error::Send)?;
            }
        }
        Ok(())
    }

    fn active(&self) -> bool {
        !self.closed && self.shutdown.is_open()
    }

    fn abort(&mut self) {
        self.closed = true;
        self.shutdown.abort();
        self.protection = None;
        self.handshake_tail = None;
        self.early_application.clear();
        self.post_handshake = None;
        self.binding = None;
    }

    /// No new streams, data or key changes after local closing begins.
    pub fn close(&mut self, code: u64, now: Instant) -> Result<(), Error> {
        if !self.active() {
            return Err(Error::Closed);
        }
        self.shutdown
            .local(now, self.scheduler.base_pto(), code)
            .map_err(|_| Error::Protocol)
    }

    pub fn shutdown_phase(&self) -> ShutdownPhase {
        self.shutdown.phase()
    }

    fn tick(&mut self, now: Instant) {
        self.paths.expire(now);
        if self.active()
            && self
                .idle
                .deadline(self.scheduler.base_pto())
                .is_some_and(|at| now >= at)
        {
            self.abort();
            return;
        }
        if self.shutdown.expire(now) {
            self.abort();
        } else if let Some(Protection::Rotating { reader, .. }) = &mut self.protection {
            reader.expire(now);
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        let old_keys = match &self.protection {
            Some(Protection::Rotating { reader, .. }) => reader.retirement_deadline(),
            _ => None,
        };
        let recovery = if self.active() {
            self.scheduler.deadline()
        } else {
            None
        };
        let idle = if self.active() {
            self.idle.deadline(self.scheduler.base_pto())
        } else {
            None
        };
        let path_retry = if self.active() && self.scheduler.can_send_candidate() {
            self.paths
                .challenge_deadline(MTU as u64, self.scheduler.base_pto())
        } else {
            None
        };
        [
            self.shutdown.deadline(),
            self.cid_retry_at
                .filter(|_| self.needs_cid() && self.scheduler.can_queue()),
            self.handshake_tail
                .as_ref()
                .map(HandshakeTail::deadline)
                .filter(|_| self.active()),
            old_keys,
            recovery,
            self.paths.deadline(),
            idle,
            path_retry,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Send at most one datagram per call, ACKs first. The caller owns the
    /// drive loop and timer. Any uncertain send outcome is terminal.
    pub async fn flush(&mut self, now: Instant) -> Result<bool, Error> {
        self.flush_checked(now, None).await
    }

    pub(crate) async fn flush_checked(
        &mut self,
        now: Instant,
        gate: Option<&dyn PacketGate>,
    ) -> Result<bool, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        self.tick(now);
        if self.closed || self.shutdown.phase() == ShutdownPhase::Draining {
            return Ok(false);
        }
        let result = if self.shutdown.phase() == ShutdownPhase::Closing {
            self.flush_close(now).await
        } else {
            self.flush_inner(now, gate).await
        };
        if result.is_err() {
            self.abort();
        }
        result
    }

    async fn flush_close(&mut self, now: Instant) -> Result<bool, Error> {
        let Some(code) = self.shutdown.take_close(now, self.scheduler.base_pto()) else {
            return Ok(false);
        };
        let mut payload = vec![0x1d];
        let mut scratch = [0; 8];
        payload.extend_from_slice(
            super::wire::encode_varint(code, &mut scratch).ok_or(Error::Protocol)?,
        );
        payload.push(0); // empty reason
                         // CONNECTION_CLOSE is not ACK-eliciting. Once closing, no normal
                         // recovery or application frames are driven, but PN never resets.
        let (_, packet) = self.seal(&payload)?;
        // A permanently non-writable socket must not extend closing past
        // the existing three-PTO shutdown deadline.
        let deadline = self.shutdown.deadline().ok_or(Error::Protocol)?;
        match tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            self.socket.send_to(&packet, self.paths.active()),
        )
        .await
        {
            Ok(Ok(n)) if n == packet.len() => Ok(true),
            Ok(Ok(_)) => Err(Error::Protocol),
            Ok(Err(error)) => Err(Error::Io(error)),
            Err(_) => {
                self.tick(Instant::now());
                Ok(false)
            }
        }
    }

    fn seal(&mut self, payload: &[u8]) -> Result<(u64, Vec<u8>), Error> {
        let mut header = vec![0x43];
        let remote_cid = self.peer_ids.current().ok_or(Error::Protocol)?;
        header.extend_from_slice(remote_cid);
        header.extend_from_slice(&[0; 4]);
        match self.protection.as_mut().ok_or(Error::Closed)? {
            Protection::Fixed { writer, .. } => writer.seal(&header, payload),
            Protection::Rotating { writer, .. } => writer.seal(remote_cid, payload),
        }
        .map_err(Error::Packet)
    }

    async fn flush_inner(
        &mut self,
        now: Instant,
        gate: Option<&dyn PacketGate>,
    ) -> Result<bool, Error> {
        if let Some(tail) = self.handshake_tail.as_mut() {
            match tail
                .flush(&self.socket, self.paths.active(), now, gate)
                .await
                .map_err(|_| Error::Protocol)?
            {
                TailFlush::Idle => {}
                TailFlush::Cancelled => return Ok(true),
                TailFlush::Sent { eliciting, at } => {
                    if eliciting {
                        self.idle.sent(at);
                    }
                    return Ok(true);
                }
            }
        }
        self.scheduler.on_timer(now).map_err(Error::Schedule)?;
        self.replenish_cids(now).await?;
        if self.scheduler.can_send_candidate() {
            let pto = self.scheduler.base_pto();
            if let Some((peer, challenge)) = self.paths.due_challenge(MTU as u64, now, pto) {
                if self.paths.reserve_challenge(peer, MTU as u64, now, pto) {
                    let mut frame = vec![0x1a];
                    frame.extend_from_slice(&challenge);
                    self.send_path(peer, &frame, now, gate).await?;
                    return Ok(true);
                }
            }
        }
        let ack = self.acknowledgments.encode();
        let cid_len = self.peer_ids.current().ok_or(Error::Protocol)?.len();
        let overhead = 1 + cid_len + 4 + 16;
        // Discover only after confirmation and when ACK/path work is clear.
        if ack.is_none() {
            if let Some(size) = self.scheduler.mtu_probe(now) {
                let mut payload = vec![1];
                payload.resize(size - overhead, 0);
                let (number, packet) = self.seal(&payload)?;
                let result = Self::send_before_idle(
                    self.idle.deadline(self.scheduler.base_pto()),
                    async {
                        self.socket
                            .send_to(&packet, self.paths.active())
                            .await
                            .map(|n| (n, super::ecn::Mark::NotEct))
                    },
                    gate,
                    false,
                )
                .await?;
                let now = Instant::now().max(now);
                let Some(result) = result else {
                    self.scheduler
                        .burn_unsent(number, now)
                        .map_err(Error::Schedule)?;
                    return Ok(true);
                };
                match result {
                    Ok((n, _)) if n == packet.len() => {
                        self.scheduler
                            .record_mtu_probe(number, n, now)
                            .map_err(Error::Schedule)?;
                        self.idle.sent(now);
                    }
                    Err(e) if super::mtu::message_too_large(&e) => {
                        self.scheduler
                            .reject_mtu(number, packet.len(), now)
                            .map_err(Error::Schedule)?;
                    }
                    Ok(_) => return Err(Error::Protocol),
                    Err(e) => return Err(Error::Io(e)),
                }
                return Ok(true);
            }
        }
        let (payload, ids, probe) = if let Some(ack) = ack {
            (ack, Vec::new(), false)
        } else if let Some((ids, frame, probe)) = self
            .scheduler
            .candidate_batch(now, self.scheduler.current_mtu() - overhead)
            .map_err(Error::Schedule)?
        {
            (frame, ids, probe)
        } else {
            return Ok(false);
        };
        let (number, packet) = self.seal(&payload)?;
        let ect = self.confirmed && !ids.is_empty() && !probe && self.scheduler.should_mark_ecn();
        // Independent control traffic may commit immediately during stream
        // cancellation, but must yield if blocked. All normal packets are
        // fenced by connection close. A rejected poll is definitively
        // unsent: burn the PN without flight accounting.
        let result = Self::send_before_idle(
            self.idle.deadline(self.scheduler.base_pto()),
            self.socket.send_marked(&packet, self.paths.active(), ect),
            gate,
            !ids.is_empty(),
        )
        .await?;
        // A writable wait is not time in flight. Use the actual completion
        // time for RTT, pacing, PTO, ECN and idle accounting.
        let now = Instant::now().max(now);
        let Some(result) = result else {
            self.scheduler
                .burn_unsent(number, now)
                .map_err(Error::Schedule)?;
            return Ok(true);
        };
        match result {
            Ok((n, mark)) if n == packet.len() => {
                self.scheduler
                    .record_batch(number, n, &ids, probe, now)
                    .map_err(Error::Schedule)?;
                if ect {
                    self.scheduler.record_ecn(number, mark, now);
                }
            }
            Err(e) if packet.len() > MTU && super::mtu::message_too_large(&e) => {
                self.scheduler
                    .reject_mtu(number, packet.len(), now)
                    .map_err(Error::Schedule)?;
                return Ok(true);
            }
            Ok(_) => return Err(Error::Protocol),
            Err(e) => return Err(Error::Io(e)),
        }
        if ids.is_empty() {
            self.acknowledgments.sent();
        } else {
            self.idle.sent(now);
        }
        Ok(true)
    }

    /// Read at most one datagram. Malformed unauthenticated packets are
    /// dropped; authenticated protocol errors terminate this lab session.
    pub async fn recv(&mut self, wait: Duration) -> Result<bool, Error> {
        self.recv_with_wake(wait, None, None).await
    }

    /// Wake only while waiting for UDP, never cancel an authenticated packet
    /// handler after it has consumed a datagram or reserved a packet number.
    pub(crate) async fn recv_with_wake(
        &mut self,
        wait: Duration,
        wake: Option<&tokio::sync::Notify>,
        gate: Option<&dyn PacketGate>,
    ) -> Result<bool, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let now = Instant::now();
        self.tick(now);
        if self.closed {
            return Ok(false);
        }
        let idle = if self.active() {
            self.idle.deadline(self.scheduler.base_pto())
        } else {
            None
        };
        let wait = [self.shutdown.deadline(), idle]
            .into_iter()
            .flatten()
            .fold(wait, |wait, at| wait.min(at.saturating_duration_since(now)));
        let result = self.recv_inner(wait, wake, gate).await;
        if result.is_err() {
            self.abort();
        } else {
            self.tick(Instant::now());
        }
        result
    }

    fn receive_stateless_reset(
        &mut self,
        packet: &[u8],
        source: SocketAddr,
        now: Instant,
    ) -> Result<bool, Error> {
        if source != self.paths.active()
            || packet.len() > super::mtu::MAX_UDP_PAYLOAD
            || !self.peer_ids.matches_reset(packet)
        {
            return Ok(false);
        }
        self.enter_draining(now)?;
        Ok(true)
    }

    fn enter_draining(&mut self, now: Instant) -> Result<(), Error> {
        self.shutdown
            .peer(now, self.scheduler.base_pto())
            .map_err(|_| Error::Protocol)?;
        self.protection = None;
        self.handshake_tail = None;
        self.early_application.clear();
        self.post_handshake = None;
        self.binding = None;
        Ok(())
    }

    async fn recv_inner(
        &mut self,
        wait: Duration,
        wake: Option<&tokio::sync::Notify>,
        gate: Option<&dyn PacketGate>,
    ) -> Result<bool, Error> {
        let mut buf = [0; super::mtu::MAX_UDP_PAYLOAD + 1];
        let (n, source, mark) = if let Some(packet) = self.early_application.pop_front() {
            if packet.len() > super::mtu::MAX_UDP_PAYLOAD {
                return Err(Error::Protocol);
            }
            buf[..packet.len()].copy_from_slice(&packet);
            (packet.len(), self.paths.active(), super::ecn::Mark::NotEct)
        } else {
            let incoming = tokio::time::timeout(wait, self.socket.recv_from(&mut buf));
            let received = if let Some(wake) = wake {
                tokio::select! { biased; packet = incoming => packet, _ = wake.notified() => return Ok(false) }
            } else {
                incoming.await
            };
            match received {
                Ok(Err(e)) if super::mtu::message_too_large(&e) => return Ok(false),
                Ok(result) => result.map_err(Error::Io)?,
                Err(_) => return Ok(false),
            }
        };
        if self.shutdown.phase() == ShutdownPhase::Draining {
            return Ok(false);
        }
        if n > super::mtu::MAX_UDP_PAYLOAD {
            return Ok(false);
        }
        let new_path = source != self.paths.active();
        if new_path
            && (!self.server
                || !self.confirmed
                || !self.active()
                || !self
                    .socket
                    .scope()
                    .permits(self.socket.local_addr().map_err(Error::Io)?, source))
        {
            return Ok(false);
        }
        let mut packet = &buf[..n];
        // A coalesced datagram can carry the last Handshake ACK and the
        // first HANDSHAKE_DONE/STREAM. Apply each protected space separately.
        if packet.first().is_some_and(|first| first & 0x80 != 0) {
            if new_path || n > super::mtu::MAX_UDP_PAYLOAD {
                return Ok(false);
            }
            let Ok(parts) = super::datagram::split(packet) else {
                return Ok(false);
            };
            let mut application = None;
            for part in parts {
                match part.kind {
                    super::datagram::PacketKind::Handshake => {
                        if let Some(tail) = self.handshake_tail.as_mut() {
                            let now = Instant::now();
                            match tail.receive(part.bytes, now).map_err(|_| Error::Protocol)? {
                                TailEvent::Ignored => {}
                                TailEvent::Authenticated => self.idle.received(now),
                                TailEvent::Close => {
                                    self.enter_draining(now)?;
                                    return Ok(true);
                                }
                            }
                        }
                    }
                    super::datagram::PacketKind::Application => application = Some(part.bytes),
                    _ => {}
                }
            }
            let Some(application) = application else {
                return Ok(false);
            };
            packet = application;
        }
        let n = packet.len();
        let destination = if (1 + CID_LEN + 4 + 16..=super::mtu::MAX_UDP_PAYLOAD).contains(&n)
            && packet[0] & 0xc0 == 0x40
        {
            self.local_ids
                .iter()
                .find_map(|(&seq, cid)| (packet[1..1 + CID_LEN] == *cid).then_some((seq, *cid)))
        } else {
            None
        };
        let Some((destination_sequence, destination_cid)) = destination else {
            return self.receive_stateless_reset(packet, source, Instant::now());
        };
        let now = Instant::now();
        let old_key_deadline = now
            .checked_add(self.scheduler.base_pto().saturating_mul(3))
            .ok_or(Error::Protocol)?;
        let result = match self.protection.as_mut().ok_or(Error::Closed)? {
            Protection::Fixed { reader, .. } => reader.open(packet, 1 + CID_LEN),
            Protection::Rotating { reader, writer } => {
                match reader.open(
                    &destination_cid,
                    packet,
                    now,
                    old_key_deadline,
                    self.confirmed,
                ) {
                    Ok(packet) => {
                        writer.respond(reader.generation()).map_err(Error::Packet)?;
                        Ok(packet)
                    }
                    Err(e) => Err(e),
                }
            }
        };
        let opened = match result {
            Ok(p) => p,
            Err(packet::Error::Reserved | packet::Error::Limit) => return Err(Error::Protocol),
            Err(packet::Error::Crypto | packet::Error::Header) => {
                return self.receive_stateless_reset(packet, source, now)
            }
            Err(_) => return Ok(false),
        };
        if matches!(&self.protection, Some(Protection::Fixed { .. }))
            && opened.header[0] & 0x04 != 0
        {
            return Err(Error::Protocol);
        }
        let parsed =
            frames::decode(&opened.payload, Space::Application).map_err(|_| Error::Protocol)?;
        if new_path {
            // Even a matching PATH_RESPONSE cannot authorize a packet
            // that acknowledges an unsent PN. Check the entire candidate
            // ACK evidence without feeding it into active recovery.
            if parsed.iter().any(|frame| {
                matches!(frame, Frame::Ack(ack) if self.scheduler.validate_ack(ack, now).is_err())
            }) {
                return Ok(false);
            }
            // Only authenticated 1-RTT packets can establish a candidate.
            // Never apply stream data, ACKs or close from an unvalidated path.
            let old_ip = self.paths.active().ip();
            let pto = self.scheduler.base_pto();
            let Ok(challenge) =
                self.paths
                    .begin_with_timeout(source, n as u64, now, pto.saturating_mul(3))
            else {
                return Ok(false);
            };
            if !parsed.iter().any(|f| {
                matches!(f, Frame::PathResponse(value)
                    if self.paths.response(source, *value, now))
            }) {
                // A peer may validate its own new path simultaneously. Answer
                // only the first challenge, within this candidate's budget.
                // No stream data, ACK or close is applied before validation.
                if self.scheduler.can_send_candidate() {
                    if let Some(Frame::PathChallenge(value)) =
                        parsed.iter().find(|f| matches!(f, Frame::PathChallenge(_)))
                    {
                        let cid_len = self.peer_ids.current().ok_or(Error::Protocol)?.len();
                        let minimum = 1 + cid_len + 4 + 16 + 9;
                        let size = if self.paths.reserve_candidate_send(source, MTU as u64, now) {
                            Some(MTU)
                        } else if self
                            .paths
                            .reserve_candidate_send(source, minimum as u64, now)
                        {
                            Some(minimum)
                        } else {
                            None
                        };
                        if let Some(size) = size {
                            let mut frame = vec![0x1b];
                            frame.extend_from_slice(value);
                            self.send_path_sized(source, &frame, size, now, gate)
                                .await?;
                        }
                    }
                }
                if self.scheduler.can_send_candidate()
                    && self.paths.reserve_challenge(
                        source,
                        MTU as u64,
                        now,
                        self.scheduler.base_pto(),
                    )
                {
                    let mut frame = vec![0x1a];
                    frame.extend_from_slice(&challenge);
                    self.send_path(source, &frame, now, gate).await?;
                }
                return Ok(false);
            }
            // A validated cross-IP path starts a fresh congestion/RTT model;
            // same-IP NAT rebinding may preserve the old estimates.
            if old_ip != source.ip() {
                self.scheduler.restart_path(now);
            } else {
                self.scheduler.reset_mtu(now);
            }
        }
        self.idle.received(now);
        if let Some(Frame::Close {
            application, code, ..
        }) = parsed
            .iter()
            .find(|frame| matches!(frame, Frame::Close { .. }))
        {
            if *application {
                self.peer_application_close = Some(*code);
            }
            // Draining is silent. Drop keys now; retain the connection
            // object/route until the shutdown deadline.
            self.enter_draining(now)?;
            return Ok(true);
        }
        if self.shutdown.phase() == ShutdownPhase::Closing {
            self.shutdown.authenticated_packet(now);
            return Ok(true);
        }
        let eliciting = parsed
            .iter()
            .any(|f| !matches!(f, Frame::Ack(_) | Frame::Padding | Frame::Close { .. }));
        // The entire authenticated datagram arrived before any response
        // sent while handling it. Defer outbound PATH_RESPONSE so a later
        // ACK cannot see a newly committed PN or a newer send timestamp.
        let mut path_responses = Vec::new();
        let mut retired_cids = Vec::new();
        let mut terminal_changed = false;
        for frame in parsed {
            match frame {
                Frame::Padding | Frame::Ping | Frame::PathResponse(_) => {}
                Frame::PathChallenge(value) if self.confirmed => {
                    path_responses.push(value);
                }
                Frame::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    cid,
                    reset_token,
                } => {
                    let retired = self
                        .peer_ids
                        .insert(
                            ConnectionId {
                                sequence,
                                cid: cid.to_vec(),
                                reset_token,
                            },
                            retire_prior_to,
                        )
                        .map_err(|_| Error::Protocol)?;
                    if !self.scheduler.can_queue_n(retired.len()) {
                        return Err(Error::Protocol);
                    }
                    for sequence in retired {
                        self.queue_retire_cid(sequence)?;
                    }
                }
                Frame::RetireConnectionId(sequence) => {
                    if sequence >= self.next_local_sequence || sequence == destination_sequence {
                        return Err(Error::Protocol);
                    }
                    if let Some(cid) = self.local_ids.get(&sequence).copied() {
                        if self.local_ids.len() <= 1 {
                            return Err(Error::Protocol);
                        }
                        // The sole reader cannot receive another datagram
                        // before the route command completes. Stage the
                        // bounded removal locally; listener failure is terminal.
                        self.local_ids.remove(&sequence);
                        retired_cids.push(cid);
                    }
                }
                Frame::Ack(ack) => {
                    self.scheduler
                        .acknowledge(&ack, now)
                        .map_err(Error::Schedule)?;
                    if let Some(Protection::Rotating { writer, .. }) = &mut self.protection {
                        if let Some(range) = ack.ranges.first() {
                            writer.acknowledged(range.last);
                        }
                    }
                }
                Frame::HandshakeDone
                    if !self.server
                        && matches!(&self.protection, Some(Protection::Rotating { .. })) =>
                {
                    self.confirmed = true;
                    self.scheduler.confirm_handshake();
                    self.handshake_tail = None;
                }
                Frame::Stream {
                    id,
                    offset,
                    data,
                    fin,
                } => {
                    self.receive
                        .insert(id, offset, data, fin)
                        .map_err(Error::Receive)?;
                    self.register_implicit(id)?;
                }
                Frame::ResetStream {
                    id,
                    code,
                    final_size,
                } => {
                    self.receive
                        .reset(id, final_size, code)
                        .map_err(Error::Receive)?;
                    self.register_implicit(id)?;
                    terminal_changed = true;
                }
                Frame::Crypto { offset, data } if !self.server => {
                    // Independent TLS 1.3 peers may send NewSessionTicket
                    // in 1-RTT, even though we never resume. Feed only the
                    // authenticated, bounded CRYPTO stream to BoringSSL.
                    // Fixed-key fixtures and server-side peers cannot use
                    // this path; unexpected TLS output is a protocol error.
                    let driver = self.post_handshake.as_mut().ok_or(Error::Protocol)?;
                    driver
                        .receive(super::handshake::Level::Application, offset, data)
                        .map_err(|_| Error::Protocol)?;
                    if driver.poll_output().map_err(|_| Error::Protocol)?.is_some() {
                        return Err(Error::Protocol);
                    }
                }
                Frame::NewToken(_) if !self.server => {
                    // No address-token cache or 0-RTT in this backend. Never
                    // accept a peer's token as identity or admission evidence.
                }
                Frame::DataBlocked(_) | Frame::StreamsBlocked { .. } => {}
                Frame::StreamDataBlocked { id, .. } => {
                    self.receive.check_stop(id).map_err(Error::Receive)?;
                    self.register_implicit(id)?;
                }
                Frame::StopSending { id, code } => {
                    if id & 2 == 0 && id & 1 != u64::from(self.server) {
                        self.register_implicit(id)?;
                    }
                    self.reset_stream(id, code)?;
                    terminal_changed = true;
                }
                Frame::MaxData(n) => self.send.max_data(n).map_err(Error::Send)?,
                Frame::MaxStreamData { id, limit } => {
                    if id & 2 == 0 && id & 1 != u64::from(self.server) {
                        self.register_implicit(id)?;
                    }
                    self.send.max_stream_data(id, limit).map_err(Error::Send)?
                }
                Frame::MaxStreams { bidi: false, limit } => {
                    self.send.max_streams(limit).map_err(Error::Send)?
                }
                Frame::MaxStreams { bidi: true, limit } => {
                    self.send.max_bidi(limit).map_err(Error::Send)?
                }
                _ => return Err(Error::Protocol),
            }
        }
        self.acknowledgments
            .record_marked(opened.number, eliciting, mark);
        // An authenticated STOP/RESET must revoke frontend handoffs even
        // when listener CID commands or response socket writes are pending.
        if terminal_changed {
            if let Some(gate) = gate {
                gate.publish_peer_terminal(self);
            }
        }
        for cid in retired_cids {
            self.socket.retire_cid(cid).await.map_err(Error::Io)?;
        }
        // Bounded by the authenticated frame decoder's limit. No send
        // occurs until all inbound ACK/STOP/RESET validation has completed.
        for value in path_responses {
            if !self.scheduler.can_send_path() {
                break;
            }
            let mut response = vec![0x1b];
            response.extend_from_slice(&value);
            self.send_path(source, &response, Instant::now(), gate)
                .await?;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        task::Poll,
    };
    use tokio::sync::Notify;

    struct TestGate {
        cancelled: AtomicBool,
        ready: Notify,
    }

    impl PacketGate for TestGate {
        fn poll_send(
            &self,
            _stream_sensitive: bool,
            attempt: &mut dyn FnMut() -> Poll<MarkedSend>,
        ) -> Poll<Option<MarkedSend>> {
            if self.cancelled.load(Ordering::Acquire) {
                Poll::Ready(None)
            } else {
                attempt().map(Some)
            }
        }

        fn ready(&self) -> &Notify {
            &self.ready
        }
    }

    #[tokio::test]
    async fn abandoned_rebind_commit_closes_session() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let keys = super::super::key_material::initial_pair(
            super::super::wire::Version::V1,
            &[7; 8],
            false,
        )
        .unwrap();
        let mut session = LabSession::connect(
            socket,
            peer.local_addr().unwrap(),
            false,
            [1; 8],
            [2; 8],
            keys,
        )
        .await
        .unwrap();
        let stream = session.open_uni().unwrap();
        session.queue(stream, b"pending", false).unwrap();
        {
            let commit = RebindCommit {
                session: &mut session,
                committed: false,
            };
            // Model a future dropped after the replacement has been
            // installed but before its first send has completed.
            commit.session.socket = SessionIo::direct(
                UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                super::super::scope::NetworkScope::loopback(),
            );
        }
        assert_eq!(session.shutdown_phase(), ShutdownPhase::Closed);
        assert!(session.protection.is_none());
        assert!(matches!(session.open_uni(), Err(Error::Closed)));
        assert!(matches!(
            session.queue(stream, b"retry", false),
            Err(Error::Closed)
        ));
    }

    #[tokio::test]
    async fn rebind_send_cancelled_by_driver_gate_cannot_commit() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let keys = super::super::key_material::initial_pair(
            super::super::wire::Version::V1,
            &[7; 8],
            false,
        )
        .unwrap();
        let mut session = LabSession::connect(
            socket,
            peer.local_addr().unwrap(),
            false,
            [1; 8],
            [2; 8],
            keys,
        )
        .await
        .unwrap();
        session.confirmed = true;
        let gate = TestGate {
            cancelled: AtomicBool::new(true),
            ready: Notify::new(),
        };
        let replacement = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(matches!(
            session
                .rebind_checked(replacement, Instant::now(), Some(&gate))
                .await,
            Err(Error::Closed)
        ));
        assert_eq!(session.shutdown_phase(), ShutdownPhase::Closed);
        assert!(session.protection.is_none());
        let mut buffer = [0; MTU];
        assert!(
            tokio::time::timeout(Duration::from_millis(40), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn pinned_socket_rebind_rejection_preserves_live_transport() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let socket = UdpSocket::bind(bind).await.unwrap();
            let peer = UdpSocket::bind(bind).await.unwrap();
            let local = socket.local_addr().unwrap();
            let remote = peer.local_addr().unwrap();
            socket.connect(remote).await.unwrap();
            let keys = super::super::key_material::initial_pair(
                super::super::wire::Version::V1,
                &[7; 8],
                false,
            )
            .unwrap();
            let io = SessionIo::direct_carrier(
                socket,
                super::super::scope::NetworkScope::loopback(),
                Default::default(),
                Some(remote),
            );
            let mut session = LabSession::connect_inner(
                io,
                remote,
                false,
                [1; 8],
                &[2; 8],
                Protection::Fixed {
                    reader: Reader::new(keys.remote),
                    writer: Writer::new(keys.local),
                },
                true,
            )
            .unwrap();
            let stream = session.open_uni().unwrap();
            session.queue(stream, b"still live", false).unwrap();
            let pending = session.pending();
            let replacement = UdpSocket::bind(bind).await.unwrap();
            assert!(matches!(
                session.rebind(replacement, Instant::now()).await,
                Err(Error::Scope)
            ));
            assert!(session.socket.native_pinned());
            assert_eq!(session.socket.local_addr().unwrap(), local);
            assert_eq!(session.peer_addr(), remote);
            assert_eq!(session.pending(), pending);
            assert!(session.flush(Instant::now()).await.unwrap());
            let mut buf = [0; MTU];
            let (n, source) =
                tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert!(n > 0);
            assert_eq!(source, local);
        }
    }

    #[tokio::test]
    async fn terminal_receive_progress_does_not_require_unrelated_credit_slots() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let keys = super::super::key_material::initial_pair(
            super::super::wire::Version::V1,
            &[7; 8],
            false,
        )
        .unwrap();
        let mut session = LabSession::connect(
            socket,
            peer.local_addr().unwrap(),
            false,
            [1; 8],
            [2; 8],
            keys,
        )
        .await
        .unwrap();

        let local = session.open_bidi().unwrap();
        session.receive.insert(local, 0, b"", true).unwrap();
        // Simulate an already acknowledged local send FIN.
        session.send.encode(local, b"", true).unwrap();
        let remote = 3;
        session.receive.insert(remote, 0, b"", true).unwrap();
        let reset = 7;
        session.receive.reset(reset, 4, 17).unwrap();
        let unrelated = [
            session.open_uni().unwrap(),
            session.open_uni().unwrap(),
            session.open_uni().unwrap(),
        ];
        for id in unrelated {
            session.queue(id, b"x", false).unwrap();
        }
        while session.scheduler.can_queue() {
            session.scheduler.enqueue(vec![1]).unwrap();
        }
        let pending = session.pending();
        assert_eq!(session.read_replenish(local, &mut [0; 1]).unwrap(), 0);
        assert!(session.finished(local));
        assert!(session.retire_stream(local, true, true).unwrap());
        assert_eq!(session.pending(), pending);
        assert_eq!(session.read_replenish(remote, &mut [0; 1]).unwrap(), 0);
        assert!(!session.retire_stream(remote, false, true).unwrap());
        // A terminal reset also bypasses the saturated credit queue.
        assert!(matches!(
            session.read_replenish(reset, &mut [0; 1]),
            Err(Error::Receive(super::super::flow::Error::Receive(
                super::super::stream::ReceiveError::Reset(17),
            )))
        ));
        assert!(!session.retire_stream(reset, false, true).unwrap());

        // Cancel one unrelated queued STREAM reference. The empty peer FIN
        // needs exactly one cumulative MAX_STREAMS frame, not two.
        session.scheduler.cancel_stream(unrelated[0]);
        assert!(session.scheduler.can_queue_n(1));
        assert!(!session.scheduler.can_queue_n(2));
        assert!(session.retire_stream(remote, false, true).unwrap());
        assert_eq!(session.pending(), pending);
        assert!(!session.retire_stream(remote, false, true).unwrap());

        // The unread reset requires both MAX_STREAMS and MAX_DATA. Do not
        // commit its retirement when only one update fits.
        session.scheduler.cancel_stream(unrelated[1]);
        assert!(!session.retire_stream(reset, false, true).unwrap());
        assert_eq!(
            session.receive.retirement_credit(reset),
            Some((Some(10), Some(FLOW_LIMIT + 4)))
        );
        session.scheduler.cancel_stream(unrelated[2]);
        assert!(session.retire_stream(reset, false, true).unwrap());
        assert_eq!(session.pending(), pending);
        assert!(!session.retire_stream(reset, false, true).unwrap());
    }

    #[tokio::test]
    async fn candidate_path_rejects_wrong_response_and_prevalidation_stream_data() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let socket = UdpSocket::bind(bind).await.unwrap();
            let local = socket.local_addr().unwrap();
            let old = UdpSocket::bind(bind).await.unwrap();
            let next = UdpSocket::bind(bind).await.unwrap();
            let original = old.local_addr().unwrap();
            let candidate = next.local_addr().unwrap();
            let server_keys = super::super::key_material::initial_pair(
                super::super::wire::Version::V1,
                &[7; 8],
                true,
            )
            .unwrap();
            let client_keys = super::super::key_material::initial_pair(
                super::super::wire::Version::V1,
                &[7; 8],
                false,
            )
            .unwrap();
            let mut session =
                LabSession::connect(socket, original, true, [1; 8], [2; 8], server_keys)
                    .await
                    .unwrap();
            session.confirmed = true;
            let mut reader = Reader::new(client_keys.remote);
            let mut writer = Writer::new(client_keys.local);
            let mut header = vec![0x43];
            header.extend_from_slice(&[1; 8]);
            header.extend_from_slice(&[0; 4]);
            let mut seal = |frame: &[u8]| {
                let mut payload = frame.to_vec();
                payload.resize(MTU - header.len() - 16, 0);
                writer.seal(&header, &payload).unwrap().1
            };

            // STREAM on an authenticated but unvalidated path must not
            // reach the receive flow, even though its AEAD is valid.
            next.send_to(&seal(&[0x0a, 0, 3, b'b', b'a', b'd']), local)
                .await
                .unwrap();
            assert!(!session.recv(Duration::from_secs(1)).await.unwrap());
            assert_eq!(session.peer_addr(), original);
            let mut packet = [0; MTU];
            let (n, source) =
                tokio::time::timeout(Duration::from_secs(1), next.recv_from(&mut packet))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(source, local);
            let opened = reader.open(&packet[..n], 1 + CID_LEN).unwrap();
            let challenge = frames::decode(&opened.payload, Space::Application)
                .unwrap()
                .into_iter()
                .find_map(|frame| match frame {
                    Frame::PathChallenge(value) => Some(value),
                    _ => None,
                })
                .expect("authenticated challenge on the candidate tuple");

            let mut wrong = challenge;
            wrong[0] ^= 1;
            let mut response = vec![0x1b];
            response.extend_from_slice(&wrong);
            next.send_to(&seal(&response), local).await.unwrap();
            assert!(!session.recv(Duration::from_secs(1)).await.unwrap());
            assert_eq!(session.peer_addr(), original);

            response.truncate(1);
            response.extend_from_slice(&challenge);
            old.send_to(&seal(&response), local).await.unwrap();
            assert!(session.recv(Duration::from_secs(1)).await.unwrap());
            assert_eq!(session.peer_addr(), original);

            let mut invalid = response.clone();
            invalid.extend_from_slice(&[2, 63, 0, 0, 0]);
            next.send_to(&seal(&invalid), local).await.unwrap();
            assert!(!session.recv(Duration::from_secs(1)).await.unwrap());
            assert_eq!(session.peer_addr(), original);

            next.send_to(&seal(&response), local).await.unwrap();
            assert!(session.recv(Duration::from_secs(1)).await.unwrap());
            assert_eq!(session.peer_addr(), candidate);
            next.send_to(&seal(&[0x0b, 0, 3, b'n', b'e', b'w']), local)
                .await
                .unwrap();
            assert!(session.recv(Duration::from_secs(1)).await.unwrap());
            let mut bytes = [0; 3];
            assert_eq!(session.read(0, &mut bytes).unwrap(), 3);
            assert_eq!(&bytes, b"new");
            assert!(session.finished(0));
        }
    }

    #[tokio::test]
    async fn path_challenge_before_ack_cannot_ack_a_future_response() {
        for forged in [false, true] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let local = socket.local_addr().unwrap();
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let local_keys = super::super::key_material::initial_pair(
                super::super::wire::Version::V1,
                &[7; 8],
                false,
            )
            .unwrap();
            let peer_keys = super::super::key_material::initial_pair(
                super::super::wire::Version::V1,
                &[7; 8],
                true,
            )
            .unwrap();
            let mut session = LabSession::connect(
                socket,
                peer.local_addr().unwrap(),
                false,
                [1; 8],
                [2; 8],
                local_keys,
            )
            .await
            .unwrap();
            session.confirmed = true;
            let stream = session.open_uni().unwrap();
            session.queue(stream, b"x", false).unwrap();
            assert!(session.flush(Instant::now()).await.unwrap());
            let mut buffer = [0; MTU];
            tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();

            let mut writer = Writer::new(peer_keys.local);
            let mut header = vec![0x43];
            header.extend_from_slice(&[1; 8]);
            header.extend_from_slice(&[0; 4]);
            let mut payload = vec![0x1a];
            payload.extend_from_slice(&[3; 8]);
            // ACK PN 0 (sent) or PN 1 (the not-yet-sent response).
            payload.extend_from_slice(&[2, u8::from(forged), 0, 0, 0]);
            let (_, packet) = writer.seal(&header, &payload).unwrap();
            peer.send_to(&packet, local).await.unwrap();
            let result = session.recv(Duration::from_secs(1)).await;
            if forged {
                assert!(matches!(
                    result,
                    Err(Error::Schedule(super::super::scheduler::Error::Ledger))
                ));
                assert!(tokio::time::timeout(
                    Duration::from_millis(40),
                    peer.recv_from(&mut buffer)
                )
                .await
                .is_err());
            } else {
                assert!(result.unwrap());
                tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(session.pending(), 0);
            }
        }
    }

    #[tokio::test]
    async fn authenticated_terminal_state_published_before_blocked_path_response() {
        struct TerminalGate {
            stream: u64,
            published: AtomicBool,
            entered: Notify,
            released: AtomicBool,
            ready: Notify,
        }
        impl PacketGate for TerminalGate {
            fn poll_send(
                &self,
                stream_sensitive: bool,
                _attempt: &mut dyn FnMut() -> Poll<MarkedSend>,
            ) -> Poll<Option<MarkedSend>> {
                assert!(!stream_sensitive);
                assert!(self.published.load(Ordering::Acquire));
                self.entered.notify_one();
                if self.released.load(Ordering::Acquire) {
                    Poll::Ready(None)
                } else {
                    Poll::Pending
                }
            }

            fn ready(&self) -> &Notify {
                &self.ready
            }

            fn publish_peer_terminal(&self, session: &LabSession) {
                assert_eq!(session.recv_reset_code(self.stream), Some(17));
                assert_eq!(session.send_reset_code(self.stream), Some(18));
                self.published.store(true, Ordering::Release);
            }
        }

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = socket.local_addr().unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_keys = super::super::key_material::initial_pair(
            super::super::wire::Version::V1,
            &[7; 8],
            false,
        )
        .unwrap();
        let peer_keys = super::super::key_material::initial_pair(
            super::super::wire::Version::V1,
            &[7; 8],
            true,
        )
        .unwrap();
        let mut session = LabSession::connect(
            socket,
            peer.local_addr().unwrap(),
            false,
            [1; 8],
            [2; 8],
            local_keys,
        )
        .await
        .unwrap();
        session.confirmed = true;
        let stream = session.open_bidi().unwrap();
        assert_eq!(stream, 0);
        let mut writer = Writer::new(peer_keys.local);
        let mut header = vec![0x43];
        header.extend_from_slice(&[1; 8]);
        header.extend_from_slice(&[0; 4]);
        let mut payload = vec![0x1a];
        payload.extend_from_slice(&[3; 8]);
        payload.extend_from_slice(&[4, 0, 17, 0, 5, 0, 18]);
        let (_, packet) = writer.seal(&header, &payload).unwrap();
        peer.send_to(&packet, local).await.unwrap();
        let gate = TerminalGate {
            stream,
            published: AtomicBool::new(false),
            entered: Notify::new(),
            released: AtomicBool::new(false),
            ready: Notify::new(),
        };
        let (received, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                session.recv_with_wake(Duration::from_secs(1), None, Some(&gate)),
                async {
                    gate.entered.notified().await;
                    assert!(gate.published.load(Ordering::Acquire));
                    gate.released.store(true, Ordering::Release);
                    gate.ready.notify_one();
                }
            )
        })
        .await
        .unwrap();
        assert!(received.unwrap());
        let mut buffer = [0; MTU];
        assert!(
            tokio::time::timeout(Duration::from_millis(40), peer.recv_from(&mut buffer))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn idle_deadline_cancels_pending_socket_poll() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let keys = super::super::key_material::initial_pair(
            super::super::wire::Version::V1,
            &[7; 8],
            false,
        )
        .unwrap();
        let mut session = LabSession::connect(
            socket,
            peer.local_addr().unwrap(),
            false,
            [1; 8],
            [2; 8],
            keys,
        )
        .await
        .unwrap();
        let start = Instant::now();
        // Expire the original idle policy without extending the deadline
        // or waiting thirty seconds in the mandatory native suite.
        session.idle = Idle::new(start - Duration::from_secs(40), Duration::from_secs(30));
        let result = LabSession::send_before_idle(
            session.idle.deadline(session.scheduler.base_pto()),
            std::future::pending::<MarkedSend>(),
            None,
            true,
        )
        .await;
        assert!(matches!(result, Err(Error::Closed)));
    }

    #[tokio::test]
    async fn delayed_socket_commit_arms_pto_and_cancelled_probe_keeps_backoff() {
        struct DelayedGate {
            entered: Notify,
            ready: Notify,
            released: AtomicBool,
        }
        impl PacketGate for DelayedGate {
            fn poll_send(
                &self,
                _stream_sensitive: bool,
                attempt: &mut dyn FnMut() -> Poll<MarkedSend>,
            ) -> Poll<Option<MarkedSend>> {
                if self.released.load(Ordering::Acquire) {
                    attempt().map(Some)
                } else {
                    self.entered.notify_one();
                    Poll::Pending
                }
            }

            fn ready(&self) -> &Notify {
                &self.ready
            }
        }
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let keys = super::super::key_material::initial_pair(
            super::super::wire::Version::V1,
            &[7; 8],
            false,
        )
        .unwrap();
        let mut session = LabSession::connect(
            socket,
            peer.local_addr().unwrap(),
            false,
            [1; 8],
            [2; 8],
            keys,
        )
        .await
        .unwrap();
        let stream = session.open_uni().unwrap();
        session.queue(stream, b"reliable", false).unwrap();
        let gate = DelayedGate {
            entered: Notify::new(),
            ready: Notify::new(),
            released: AtomicBool::new(false),
        };
        let selected = Instant::now();
        let (sent, released_at) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(session.flush_checked(selected, Some(&gate)), async {
                gate.entered.notified().await;
                // Ensure a distinct monotonic time even on coarse clocks.
                tokio::time::sleep(Duration::from_millis(10)).await;
                let at = Instant::now();
                gate.released.store(true, Ordering::Release);
                gate.ready.notify_one();
                at
            })
        })
        .await
        .unwrap();
        assert!(sent.unwrap());
        let mut bytes = [0; MTU];
        tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        let pto = session.scheduler.base_pto();
        let first = session.scheduler.pto_deadline().unwrap();
        assert!(released_at > selected);
        assert!(first >= released_at + pto);

        // A selected but unsent PTO probe must not advance backoff, lose
        // the original frame, or consume the next probe's flight budget.
        let cancelled = TestGate {
            cancelled: AtomicBool::new(true),
            ready: Notify::new(),
        };
        assert!(session
            .flush_checked(first, Some(&cancelled))
            .await
            .unwrap());
        assert_eq!(session.scheduler.pto_deadline(), Some(first));
        assert_eq!(session.pending(), 1);
        assert!(session.flush(first).await.unwrap());
        tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert!(session.scheduler.pto_deadline().unwrap() >= first + pto * 2);
    }

    #[tokio::test]
    async fn cancellation_wakes_pending_packet_without_socket_readiness() {
        let gate = TestGate {
            cancelled: AtomicBool::new(false),
            ready: Notify::new(),
        };
        let entered = Notify::new();
        let send = std::future::poll_fn(|_| {
            entered.notify_one();
            Poll::Pending::<MarkedSend>
        });
        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(guarded_packet_send(send, Some(&gate), true), async {
                entered.notified().await;
                gate.cancelled.store(true, Ordering::Release);
                gate.ready.notify_one();
            })
        })
        .await
        .unwrap();
        assert!(result.is_none());
    }
}
