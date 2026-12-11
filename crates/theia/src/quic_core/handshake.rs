//! TLS CRYPTO stream driver. Incoming data must be opened with the
//! corresponding packet protection keys before it is passed here.
//! No UDP I/O, CID validation, admission or H3 is implemented by this driver.
use super::{
    key_material::{KeyPair, Suite, TrafficSecret},
    stream::{ReceiveBuffer, ReceiveError},
    wire::Version,
};
use crate::net::boringssl_quic::{Bridge, Event, Level as BoringLevel};
use rustls::quic::{self, Connection};

const MAX_CRYPTO: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Level {
    Initial,
    Handshake,
    Application,
}

#[derive(Debug)]
pub enum Error {
    Level,
    Limit,
    Receive(ReceiveError),
    Tls(rustls::Error),
    BoringTls,
    Failed,
}

/// Ownership transfers exactly once after the corresponding TLS level.
pub enum ApplicationKeys {
    Legacy { keys: quic::Keys, next: quic::Secrets },
    Native { local: TrafficSecret, remote: TrafficSecret },
}

pub enum KeyChange {
    Handshake(KeyPair),
    Application(ApplicationKeys),
}

enum Engine {
    Legacy(Box<Connection>),
    Boring(Box<Boring>),
}

struct Boring {
    bridge: Bridge,
    version: Version,
    // Buffer one bounded callback batch until the directional key pair is
    // complete. CRYPTO is emitted in level order, not callback order.
    crypto: [Vec<u8>; 3],
    secrets: [[Option<(Suite, TrafficSecret)>; 2]; 3],
    params: Option<Vec<u8>>,
}

impl Boring {
    fn new(ssl: btls::ssl::Ssl, server: bool, version: Version, params: &[u8]) -> Result<Self, Error> {
        let mut bridge = Bridge::new(ssl, server, params).map_err(|_| Error::BoringTls)?;
        bridge.advance().map_err(|_| Error::BoringTls)?;
        Ok(Self {
            bridge,
            version,
            crypto: std::array::from_fn(|_| Vec::new()),
            secrets: std::array::from_fn(|_| [None, None]),
            params: None,
        })
    }

    fn collect(&mut self) -> Result<(), Error> {
        while let Some(event) = self.bridge.next().map_err(|_| Error::BoringTls)? {
            match event {
                Event::Crypto(level, data) => {
                    let bytes = &mut self.crypto[level as usize];
                    if bytes.len().saturating_add(data.len()) > MAX_CRYPTO {
                        return Err(Error::Limit);
                    }
                    bytes.extend_from_slice(&data);
                }
                Event::Secret { level, write, suite, bytes } => {
                    let suite = Suite::from_tls_id(suite).map_err(|_| Error::BoringTls)?;
                    let slot = &mut self.secrets[level as usize][if write { 1 } else { 0 }];
                    if slot.is_some() {
                        return Err(Error::Level);
                    }
                    *slot = Some((suite, TrafficSecret::new(suite, self.version, &bytes).map_err(|_| Error::BoringTls)?));
                }
            }
        }
        if self.params.is_none() && self.bridge.authenticated() {
            self.params = Some(self.bridge.params().map_err(|_| Error::BoringTls)?);
        }
        Ok(())
    }

    fn take_pair(&mut self, level: Level) -> Result<Option<(TrafficSecret, TrafficSecret)>, Error> {
        let pair = &mut self.secrets[level as usize];
        if pair.iter().any(Option::is_none) {
            return Ok(None);
        }
        let (remote_suite, remote) = pair[0].take().ok_or(Error::Level)?;
        let (local_suite, local) = pair[1].take().ok_or(Error::Level)?;
        if remote_suite != local_suite {
            return Err(Error::BoringTls);
        }
        Ok(Some((local, remote)))
    }

    fn output(&mut self, level: Level) -> Result<(Vec<u8>, Option<KeyChange>), Error> {
        self.collect()?;
        let data = std::mem::take(&mut self.crypto[level as usize]);
        let keys = match level {
            Level::Initial => self.take_pair(Level::Handshake)?.map(|(local, remote)| {
                Ok::<_, Error>(KeyChange::Handshake(KeyPair {
                    local: local.keys().map_err(|_| Error::BoringTls)?.into(),
                    remote: remote.keys().map_err(|_| Error::BoringTls)?.into(),
                }))
            }).transpose()?,
            Level::Handshake => self.take_pair(Level::Application)?.map(|(local, remote)| {
                KeyChange::Application(ApplicationKeys::Native { local, remote })
            }),
            Level::Application => None,
        };
        Ok((data, keys))
    }
}

pub struct Flight {
    pub level: Level,
    pub offset: u64,
    pub data: Vec<u8>,
    /// Keys apply to subsequent output, never to data in this Flight.
    pub keys: Option<KeyChange>,
}

pub struct Driver {
    tls: Engine,
    level: Level,
    receive: [ReceiveBuffer; 3],
    sent: [u64; 3],
    failed: bool,
}

impl Driver {
    pub fn new(tls: Connection) -> Self {
        Self::with_engine(Engine::Legacy(Box::new(tls)))
    }

    pub(crate) fn new_boring(ssl: btls::ssl::Ssl, server: bool, version: Version, params: &[u8]) -> Result<Self, Error> {
        Ok(Self::with_engine(Engine::Boring(Box::new(Boring::new(ssl, server, version, params)?))))
    }

    fn with_engine(tls: Engine) -> Self {
        Self {
            tls,
            level: Level::Initial,
            receive: std::array::from_fn(|_| {
                ReceiveBuffer::new(MAX_CRYPTO, MAX_CRYPTO as u64).expect("valid fixed bounds")
            }),
            sent: [0; 3],
            failed: false,
        }
    }

    pub(crate) fn consumed_handshake(&self) -> u64 {
        self.receive[Level::Handshake as usize].consumed_offset()
    }

    pub fn tls_complete(&self) -> bool {
        !self.failed && match &self.tls {
            Engine::Legacy(tls) => !tls.is_handshaking(),
            Engine::Boring(tls) => tls.bridge.authenticated(),
        }
    }

    pub fn peer_parameters(&self) -> Option<&[u8]> {
        if self.tls_complete() {
            match &self.tls {
                Engine::Legacy(tls) => tls.quic_transport_parameters(),
                Engine::Boring(tls) => tls.params.as_deref(),
            }
        } else {
            None
        }
    }

    pub(crate) fn peer_leaf(&self) -> Option<Vec<u8>> {
        if !self.tls_complete() {
            return None;
        }
        match &self.tls {
            Engine::Legacy(tls) => tls.peer_certificates()?.first().map(|cert| cert.as_ref().to_vec()),
            Engine::Boring(tls) => tls.bridge.peer_leaf(),
        }
    }

    pub(crate) fn channel_binding(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, Error> {
        if !self.tls_complete() {
            return Err(Error::Failed);
        }
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        match &self.tls {
            Engine::Legacy(tls) => {
                tls.export_keying_material(
                    &mut key[..],
                    crate::channel_binding::LABEL,
                    Some(crate::channel_binding::H3),
                ).map_err(Error::Tls)?;
                Ok(key)
            }
            Engine::Boring(tls) => tls.bridge.exporter().map_err(|_| Error::BoringTls),
        }
    }

    pub fn negotiated_alpn(&self) -> Option<&[u8]> {
        if self.tls_complete() {
            match &self.tls {
                Engine::Legacy(tls) => tls.alpn_protocol(),
                Engine::Boring(_) => Some(b"h3"),
            }
        } else {
            None
        }
    }

    /// Consume reassembled TLS bytes at one encryption level. A future
    /// endpoint may buffer packets from an unavailable level separately.
    pub fn receive(&mut self, level: Level, offset: u64, data: &[u8]) -> Result<(), Error> {
        if self.failed {
            return Err(Error::Failed);
        }
        if level as usize > self.level as usize {
            return Err(Error::Level);
        }
        let result = self.receive_inner(level, offset, data);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn receive_inner(&mut self, level: Level, offset: u64, data: &[u8]) -> Result<(), Error> {
        let buffer = &mut self.receive[level as usize];
        buffer.insert(offset, data, false).map_err(Error::Receive)?;
        let mut scratch = [0; 4096];
        loop {
            let n = buffer.read(&mut scratch);
            if n == 0 {
                return Ok(());
            }
            // Once TLS has changed levels, only previously consumed
            // retransmissions are accepted at an older level.
            if (level as usize) < self.level as usize && level == Level::Initial {
                return Err(Error::Level);
            }
            match &mut self.tls {
                Engine::Legacy(tls) => tls.read_hs(&scratch[..n]).map_err(Error::Tls)?,
                Engine::Boring(tls) => tls.bridge.receive(match level {
                    Level::Initial => BoringLevel::Initial,
                    Level::Handshake => BoringLevel::Handshake,
                    Level::Application => BoringLevel::Application,
                }, &scratch[..n]).map_err(|_| Error::BoringTls)?,
            }
        }
    }

    pub fn poll_output(&mut self) -> Result<Option<Flight>, Error> {
        if self.failed {
            return Err(Error::Failed);
        }
        let result = self.output_inner();
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn output_inner(&mut self) -> Result<Option<Flight>, Error> {
        let level = self.level;
        let (data, keys) = match &mut self.tls {
            Engine::Legacy(tls) => {
                let mut data = Vec::new();
                let keys = tls.write_hs(&mut data).map(|keys| match keys {
                    quic::KeyChange::Handshake { keys } => KeyChange::Handshake(keys.into()),
                    quic::KeyChange::OneRtt { keys, next } => KeyChange::Application(ApplicationKeys::Legacy { keys, next }),
                });
                (data, keys)
            }
            Engine::Boring(tls) => tls.output(level)?,
        };
        let offset = self.sent[level as usize];
        let end = offset.checked_add(data.len() as u64).ok_or(Error::Limit)?;
        if end > MAX_CRYPTO as u64 {
            return Err(Error::Limit);
        }
        self.sent[level as usize] = end;
        match &keys {
            Some(KeyChange::Handshake(_)) if level == Level::Initial => {
                self.level = Level::Handshake
            }
            Some(KeyChange::Application(_)) if level == Level::Handshake => {
                self.level = Level::Application
            }
            Some(_) => return Err(Error::Level),
            None => {}
        }
        if data.is_empty() && keys.is_none() {
            return Ok(None);
        }
        Ok(Some(Flight {
            level,
            offset,
            data,
            keys,
        }))
    }
}
