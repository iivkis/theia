//! BoringSSL QUIC TLS bridge. No socket, packet encryption,
//! application admission, or runtime selection. Only authenticated TLS
//! handshake inputs/outputs and owned traffic-secret events cross this boundary.
#![deny(unsafe_op_in_unsafe_fn)]

use btls::{
    ex_data::Index,
    ssl::{Ssl, SslRef},
};
use btls_sys as ffi;
use foreign_types::{ForeignType, ForeignTypeRef};
use std::{
    collections::VecDeque,
    sync::{Mutex, OnceLock},
};
use zeroize::Zeroizing;

const MAX_CRYPTO: usize = 256 * 1024;
const MAX_EVENTS: usize = 128;
const MAX_PARAMS: usize = 16 * 1024;
type RawLevel = ffi::ssl_encryption_level_t;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Level {
    Initial,
    Handshake,
    Application,
}

impl Level {
    fn from_raw(value: RawLevel) -> Option<Self> {
        match value {
            RawLevel::ssl_encryption_initial => Some(Self::Initial),
            RawLevel::ssl_encryption_handshake => Some(Self::Handshake),
            RawLevel::ssl_encryption_application => Some(Self::Application),
            _ => None, // 0-RTT and unknown levels are forbidden.
        }
    }

    fn raw(self) -> RawLevel {
        match self {
            Self::Initial => RawLevel::ssl_encryption_initial,
            Self::Handshake => RawLevel::ssl_encryption_handshake,
            Self::Application => RawLevel::ssl_encryption_application,
        }
    }
}

pub(crate) enum Event {
    Crypto(Level, Vec<u8>),
    Secret {
        level: Level,
        write: bool,
        suite: u16,
        bytes: Zeroizing<Vec<u8>>,
    },
}

#[derive(Default)]
struct State {
    events: VecDeque<Event>,
    sent: [usize; 3],
    secrets: [[bool; 2]; 3],
    failed: bool,
}

impl State {
    fn crypto(&mut self, level: Level, bytes: &[u8]) -> bool {
        let index = level as usize;
        let Some(total) = self.sent[index].checked_add(bytes.len()) else {
            return false;
        };
        if total > MAX_CRYPTO || self.events.len() >= MAX_EVENTS {
            return false;
        }
        self.sent[index] = total;
        self.events.push_back(Event::Crypto(level, bytes.to_vec()));
        true
    }

    fn secret(&mut self, level: Level, write: bool, suite: u16, bytes: &[u8]) -> bool {
        let length = match suite {
            0x1301 | 0x1303 => 32,
            0x1302 => 48,
            _ => return false,
        };
        if level == Level::Initial || bytes.len() != length || self.events.len() >= MAX_EVENTS {
            return false;
        }
        let installed = &mut self.secrets[level as usize][if write { 1 } else { 0 }];
        if *installed {
            return false;
        }
        *installed = true;
        self.events.push_back(Event::Secret {
            level,
            write,
            suite,
            bytes: Zeroizing::new(bytes.to_vec()),
        });
        true
    }
}

fn index() -> Option<Index<Ssl, Mutex<State>>> {
    static INDEX: OnceLock<Option<Index<Ssl, Mutex<State>>>> = OnceLock::new();
    *INDEX.get_or_init(|| Ssl::new_ex_index().ok())
}

// Only synchronous BoringSSL callbacks may enter this function. SSL owns
// its typed ex-data, allocated once before handshake and dropped with SSL.
// No raw pointer or reference is retained across the callback boundary.
fn event(ssl: *mut ffi::SSL, callback: impl FnOnce(&mut State) -> bool) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if ssl.is_null() {
            return 0;
        }
        // SAFETY: BoringSSL passes the live SSL on the synchronous callback.
        let ssl = unsafe { SslRef::from_ptr(ssl) };
        let Some(state) = index().and_then(|i| ssl.ex_data(i)) else {
            return 0;
        };
        let Ok(mut state) = state.lock() else {
            return 0;
        };
        if state.failed || !callback(&mut state) {
            state.failed = true;
            state.events.clear();
            return 0;
        }
        1
    }))
    .unwrap_or(0)
}

fn secret(
    ssl: *mut ffi::SSL,
    level: RawLevel,
    cipher: *const ffi::SSL_CIPHER,
    data: *const u8,
    len: usize,
    write: bool,
) -> i32 {
    event(ssl, |state| {
        let Some(level) = Level::from_raw(level) else {
            return false;
        };
        if cipher.is_null() || data.is_null() || !matches!(len, 32 | 48) {
            return false;
        }
        // SAFETY: the cipher and bounded secret bytes are supplied by
        // BoringSSL for this callback, and copied before it returns.
        let (suite, bytes) = unsafe {
            (
                ffi::SSL_CIPHER_get_protocol_id(cipher),
                std::slice::from_raw_parts(data, len),
            )
        };
        state.secret(level, write, suite, bytes)
    })
}

unsafe extern "C" fn read_secret(
    ssl: *mut ffi::SSL,
    level: RawLevel,
    cipher: *const ffi::SSL_CIPHER,
    data: *const u8,
    len: usize,
) -> i32 {
    secret(ssl, level, cipher, data, len, false)
}

unsafe extern "C" fn write_secret(
    ssl: *mut ffi::SSL,
    level: RawLevel,
    cipher: *const ffi::SSL_CIPHER,
    data: *const u8,
    len: usize,
) -> i32 {
    secret(ssl, level, cipher, data, len, true)
}

unsafe extern "C" fn add_data(
    ssl: *mut ffi::SSL,
    level: RawLevel,
    data: *const u8,
    len: usize,
) -> i32 {
    event(ssl, |state| {
        let Some(level) = Level::from_raw(level) else {
            return false;
        };
        if len == 0 {
            return true;
        }
        if data.is_null() || len > MAX_CRYPTO {
            return false;
        }
        // SAFETY: callback input remains live for this bounded copy.
        state.crypto(level, unsafe { std::slice::from_raw_parts(data, len) })
    })
}

unsafe extern "C" fn flush(ssl: *mut ffi::SSL) -> i32 {
    event(ssl, |_| true)
}

unsafe extern "C" fn alert(ssl: *mut ffi::SSL, _: RawLevel, _: u8) -> i32 {
    event(ssl, |_| false)
}

static METHOD: ffi::ssl_quic_method_st = ffi::ssl_quic_method_st {
    set_read_secret: Some(read_secret),
    set_write_secret: Some(write_secret),
    add_handshake_data: Some(add_data),
    flush_flight: Some(flush),
    send_alert: Some(alert),
};

pub(crate) struct Bridge {
    ssl: Ssl,
    received: [usize; 3],
    failed: bool,
}

impl Bridge {
    // The caller supplies an SSL with the full verified TLS policy. This
    // bridge owns the SSL and never exposes a partially verified session.
    pub(crate) fn new(mut ssl: Ssl, server: bool, params: &[u8]) -> Result<Self, ()> {
        if params.len() > MAX_PARAMS {
            return Err(());
        }
        ssl.set_ex_data(index().ok_or(())?, Mutex::new(State::default()));
        // SAFETY: fresh owned SSL, callback table has static lifetime,
        // BoringSSL copies transport parameters.
        unsafe {
            if ffi::SSL_set_quic_method(ssl.as_ptr(), &METHOD) != 1
                || ffi::SSL_set_quic_transport_params(ssl.as_ptr(), params.as_ptr(), params.len())
                    != 1
            {
                return Err(());
            }
            ffi::SSL_set_early_data_enabled(ssl.as_ptr(), 0);
            if server {
                ffi::SSL_set_accept_state(ssl.as_ptr());
            } else {
                ffi::SSL_set_connect_state(ssl.as_ptr());
            }
        }
        Ok(Self {
            ssl,
            received: [0; 3],
            failed: false,
        })
    }

    pub(crate) fn advance(&mut self) -> Result<(), ()> {
        if self.failed {
            return Err(());
        }
        // SAFETY: unique owned SSL; callbacks only access its separate
        // typed ex-data. No mutex is held while entering the library.
        let ok = unsafe {
            let result = ffi::SSL_do_handshake(self.ssl.as_ptr());
            result == 1 || ffi::SSL_get_error(self.ssl.as_ptr(), result) == ffi::SSL_ERROR_WANT_READ
        };
        if !ok {
            self.failed = true;
            return Err(());
        }
        Ok(())
    }

    pub(crate) fn receive(&mut self, level: Level, bytes: &[u8]) -> Result<(), ()> {
        if self.failed {
            return Err(());
        }
        let total = self.received[level as usize]
            .checked_add(bytes.len())
            .ok_or(())?;
        if total > MAX_CRYPTO {
            self.failed = true;
            return Err(());
        }
        if bytes.is_empty() {
            return Ok(());
        }
        self.received[level as usize] = total;
        // SAFETY: unique live SSL and valid slice for synchronous call.
        if unsafe {
            ffi::SSL_provide_quic_data(self.ssl.as_ptr(), level.raw(), bytes.as_ptr(), bytes.len())
        } != 1
        {
            self.failed = true;
            return Err(());
        }
        if self.ssl.is_init_finished() {
            // SAFETY: established SSL, post-handshake QUIC messages only.
            if unsafe { ffi::SSL_process_quic_post_handshake(self.ssl.as_ptr()) } != 1 {
                self.failed = true;
                return Err(());
            }
            Ok(())
        } else {
            self.advance()
        }
    }

    pub(crate) fn next(&mut self) -> Result<Option<Event>, ()> {
        if self.failed {
            return Err(());
        }
        let mut state = self
            .ssl
            .ex_data(index().ok_or(())?)
            .ok_or(())?
            .lock()
            .map_err(|_| ())?;
        if state.failed {
            return Err(());
        }
        Ok(state.events.pop_front())
    }

    pub(crate) fn authenticated(&self) -> bool {
        !self.failed
            && crate::net::boringssl::verified(&self.ssl, crate::transport_policy::Carrier::H3)
            && index()
                .and_then(|i| self.ssl.ex_data(i))
                .is_some_and(|state| {
                    state.lock().is_ok_and(|state| {
                        !state.failed
                            && state.secrets[Level::Handshake as usize] == [true; 2]
                            && state.secrets[Level::Application as usize] == [true; 2]
                    })
                })
    }

    pub(crate) fn exporter(&self) -> Result<crate::channel_binding::Key, ()> {
        if !self.authenticated() {
            return Err(());
        }
        crate::net::boringssl::exporter(&self.ssl, crate::transport_policy::Carrier::H3)
            .map_err(|_| ())
    }

    pub(crate) fn peer_leaf(&self) -> Option<Vec<u8>> {
        if !self.authenticated() {
            return None;
        }
        crate::net::boringssl::peer_certificates(&self.ssl)
            .ok()?
            .into_iter()
            .next()
    }

    pub(crate) fn params(&self) -> Result<Vec<u8>, ()> {
        if !self.authenticated() {
            return Err(());
        }
        let mut ptr = std::ptr::null();
        let mut len = 0;
        // SAFETY: established borrowed SSL owns the returned buffer.
        unsafe {
            ffi::SSL_get_peer_quic_transport_params(self.ssl.as_ptr(), &mut ptr, &mut len);
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        if ptr.is_null() || len > MAX_PARAMS {
            return Err(());
        }
        // SAFETY: bounded copy from the live SSL.
        Ok(unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec())
    }
}

#[test]
fn bounded_callback_state_refuses_early_data_duplicate_secrets_and_overflow() {
    assert!(Level::from_raw(RawLevel::ssl_encryption_early_data).is_none());
    let mut state = State::default();
    assert!(!state.secret(Level::Initial, false, 0x1301, &[0; 32]));
    assert!(!state.secret(Level::Handshake, true, 0x1302, &[0; 32]));
    assert!(state.secret(Level::Handshake, true, 0x1301, &[0; 32]));
    assert!(!state.secret(Level::Handshake, true, 0x1301, &[0; 32]));
    assert!(state.crypto(Level::Initial, &vec![0; MAX_CRYPTO]));
    assert!(!state.crypto(Level::Initial, &[0]));
}

#[cfg(test)]
fn fixture_pair(name: &str, alpn: &[u8], trusted: bool) -> (Bridge, Bridge) {
    use crate::net::boringssl;
    use btls::{
        pkey::PKey,
        ssl::{select_next_proto, AlpnError, SslAcceptor, SslConnector, SslMethod, SslVerifyMode},
        x509::{store::X509StoreBuilder, X509},
    };
    let identity = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = X509::from_der(identity.cert.der().as_ref()).unwrap();
    let key = PKey::private_key_from_der(&identity.key_pair.serialize_der()).unwrap();
    let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    boringssl::full_handshake(&mut server).unwrap();
    server.set_certificate(&cert).unwrap();
    server.set_private_key(&key).unwrap();
    server.check_private_key().unwrap();
    server.set_alpn_select_callback(|_, offered| {
        select_next_proto(b"\x02h3", offered).ok_or(AlpnError::ALERT_FATAL)
    });
    let server = Ssl::new(server.build().context()).unwrap();
    let mut client = SslConnector::builder(SslMethod::tls()).unwrap();
    boringssl::full_handshake(&mut client).unwrap();
    let mut roots = X509StoreBuilder::new().unwrap();
    if trusted {
        roots.add_cert(cert).unwrap();
    } else {
        let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        roots
            .add_cert(X509::from_der(other.cert.der().as_ref()).unwrap())
            .unwrap();
    }
    client.set_verify_cert_store(roots.build()).unwrap();
    client.set_verify(SslVerifyMode::PEER);
    client.set_alpn_protos(alpn).unwrap();
    let client = client.build().configure().unwrap().into_ssl(name).unwrap();
    (
        Bridge::new(client, false, &[1, 1, 1]).unwrap(),
        Bridge::new(server, true, &[1, 1, 2]).unwrap(),
    )
}

#[cfg(test)]
type Secret = (Level, bool, u16, Zeroizing<Vec<u8>>);

#[cfg(test)]
fn transfer(from: &mut Bridge, to: &mut Bridge, keys: &mut Vec<Secret>) -> Result<bool, ()> {
    let mut progress = false;
    while let Some(event) = from.next()? {
        progress = true;
        match event {
            // Fragment the ordered TLS CRYPTO stream at the API boundary.
            // Network reordering/reassembly belongs to the existing driver.
            Event::Crypto(level, data) => {
                for part in data.chunks(37) {
                    to.receive(level, part)?;
                }
            }
            Event::Secret {
                level,
                write,
                suite,
                bytes,
            } => keys.push((level, write, suite, bytes)),
        }
    }
    Ok(progress)
}

#[test]
fn real_boringssl_quic_handshake_produces_matching_directional_secrets() {
    use crate::{net::boringssl, transport_policy::Carrier};
    let (mut client, mut server) = fixture_pair("localhost", b"\x02h3", true);
    client.advance().unwrap();
    let (mut ck, mut sk) = (Vec::new(), Vec::new());
    for _ in 0..16 {
        let a = transfer(&mut client, &mut server, &mut ck).unwrap();
        let b = transfer(&mut server, &mut client, &mut sk).unwrap();
        if !a && !b {
            break;
        }
    }
    assert!(boringssl::verified(&client.ssl, Carrier::H3));
    assert!(boringssl::verified(&server.ssl, Carrier::H3));
    assert_eq!(client.params().unwrap(), [1, 1, 2]);
    assert_eq!(server.params().unwrap(), [1, 1, 1]);
    assert_eq!(ck.len(), 4);
    assert_eq!(sk.len(), 4);
    for (level, write, suite, bytes) in ck {
        assert!(sk.iter().any(|(l, w, s, b)| *l == level
            && *w != write
            && *s == suite
            && b.as_slice() == bytes.as_slice()));
    }
    assert_eq!(
        &client.exporter().unwrap()[..],
        &server.exporter().unwrap()[..]
    );
}

#[test]
fn boringssl_quic_refuses_wrong_name_root_or_alpn_without_exporter() {
    for (name, alpn, trusted) in [
        ("wrong.invalid", b"\x02h3".as_slice(), true),
        ("localhost", b"\x02h3".as_slice(), false),
        ("localhost", b"\x02h2".as_slice(), true),
    ] {
        let (mut client, mut server) = fixture_pair(name, alpn, trusted);
        client.advance().unwrap();
        let (mut ck, mut sk) = (Vec::new(), Vec::new());
        let mut rejected = false;
        for _ in 0..16 {
            if transfer(&mut client, &mut server, &mut ck).is_err()
                || transfer(&mut server, &mut client, &mut sk).is_err()
            {
                rejected = true;
                break;
            }
        }
        assert!(rejected);
        assert!(client.failed || server.failed);
        assert!(client.exporter().is_err());
        assert!(server.exporter().is_err());
        assert!(client.params().is_err());
        assert!(server.params().is_err());
    }
}
