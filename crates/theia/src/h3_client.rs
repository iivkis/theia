//! Explicit H3 client core with bounded per-profile connection reuse.
use crate::{
    client::{bearer_header, ClientError},
    diagnostics::{self, Value},
    protocol::{self, Address, Frame, Session},
    quic_core::{dial, h3_adapter, handshake_udp, negotiation::VersionPolicy, wire::Version},
    xhttp::frame_reader::FrameQueue,
};
use bytes::{Buf, Bytes};
use h3::{client::RequestStream, quic};
use http::{header, HeaderValue, Request, Uri};
use rustls_pki_types::ServerName;
use crate::pki::TrustRoots;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};

use crate::xhttp::session::{
    self, CarrierKind, Driver, FrameReader, FrameWriter, OpenAdapter, IO_TIMEOUT, OPEN_TIMEOUT,
};
type Tx = RequestStream<h3_adapter::SendSide, Bytes>;
type Rx = RequestStream<h3_adapter::RecvSide, Bytes>;

pub struct H3Client {
    remote: SocketAddr,
    name: String,
    uri: Uri,
    authorization: HeaderValue,
    own_trust: crate::own_tls::Trust,
    identity_quic: Option<handshake_udp::Config>,
    native_lab: Option<crate::quic_core::wire::Version>,
    native_pins: Option<(SocketAddr, crate::quic_core::scope::NetworkScope)>,
    identity_routes: Option<crate::split_http::IdentityRoutes>,
    padding: crate::descriptor::Padding,
    own_routes: Option<crate::split_http::IdentityRoutes>,
    connect_timeout: Duration,
    certificate_pin: Option<crate::security_profile::CertificatePin>,
    stream_up: bool,
    auto_mode: Option<crate::split_http::AutoMode>,
    pool: crate::connection_pool::Pool<H3Connection>,
    slots: crate::xhttp::slots::Cache<PreparedH3>,
    reuse_connections: bool,
}

impl H3Client {
    /// Only the configured server address is resolved by the composition
    /// root. Target DNS names remain opaque SmartTheia addresses.
    pub fn new(
        remote: SocketAddr,
        name: &str,
        token: &str,
        roots: impl Into<TrustRoots>,
    ) -> Result<Self, ClientError> {
        Self::new_with_trust(remote, name, token, crate::own_tls::Trust::Roots(roots.into()))
    }

    pub(crate) fn new_with_trust(
        remote: SocketAddr,
        name: &str,
        token: &str,
        trust: crate::own_tls::Trust,
    ) -> Result<Self, ClientError> {
        if remote.port() == 0 || remote.ip().is_unspecified() || !trust.usable() {
            return Err(ClientError::Configuration);
        }
        if !matches!(ServerName::try_from(name), Ok(ServerName::DnsName(_))) {
            return Err(ClientError::Configuration);
        }
        let uri = Uri::builder()
            .scheme("https")
            .authority(name)
            .path_and_query("/v1/theia-example/session")
            .build()
            .map_err(|_| ClientError::Configuration)?;
        Ok(Self {
            remote,
            name: name.to_owned(),
            uri,
            authorization: bearer_header(token)?,
            own_trust: trust,
            identity_quic: None,
            native_lab: None,
            native_pins: None,
            identity_routes: None,
            padding: crate::descriptor::Padding::default(),
            own_routes: Some(crate::split_http::IdentityRoutes::new(
                crate::split_http::EXAMPLE_PREFIX,
            )?),
            connect_timeout: Duration::from_secs(10),
            certificate_pin: None,
            stream_up: false,
            auto_mode: None,
            pool: crate::connection_pool::Pool::default(),
            slots: crate::xhttp::slots::Cache::default(),
            reuse_connections: false,
        })
    }

    pub(crate) fn identity_fixture(
        remote: SocketAddr,
        token: &str,
        value: &crate::descriptor::Verified,
    ) -> Result<Self, ClientError> {
        let d = value.descriptor();
        if !remote.ip().is_loopback()
            || d.scope.endpoint != remote.to_string()
            || !value.effective_modes().h3
        {
            return Err(ClientError::Configuration);
        }
        let trust = crate::identity_tls::boring_trust(
            &d.scope, value.signer(), crate::identity_tls::Branch::H3,
        ).map_err(|_| ClientError::Tls)?;
        let quic = crate::h2_btls::Client::for_carrier("localhost", &trust, crate::transport_policy::Carrier::H3)?;
        Self::identity_carrier(remote, "localhost", token, value, quic)
    }

    pub(crate) fn admitted_fixture(
        remote: SocketAddr,
        token: &str,
        value: &crate::descriptor::Verified,
        secret: Arc<crate::reality_admission::Secret>,
    ) -> Result<Self, ClientError> {
        let d = value.descriptor();
        if !remote.ip().is_loopback()
            || d.scope.endpoint != remote.to_string()
            || !value.effective_modes().h3
        {
            return Err(ClientError::Configuration);
        }
        let name = &d
            .references
            .get(usize::from(d.active_reference))
            .ok_or(ClientError::Configuration)?
            .server_name;
        let quic = crate::identity_tls::boring_admitted_client(
            value,
            crate::identity_tls::Branch::H3,
            secret,
        )
        .map_err(|_| ClientError::Tls)?;
        Self::identity_carrier(remote, name, token, value, quic)
    }

    pub(crate) fn admitted_runtime(
        remote: SocketAddr,
        token: &str,
        value: &crate::descriptor::Verified,
        secret: Arc<crate::reality_admission::Secret>,
    ) -> Result<Self, ClientError> {
        let d = value.descriptor();
        if remote.port() == 0 || remote.ip().is_unspecified() || !value.effective_modes().h3 {
            return Err(ClientError::Configuration);
        }
        let name = &d
            .references
            .get(usize::from(d.active_reference))
            .ok_or(ClientError::Configuration)?
            .server_name;
        let quic = crate::identity_tls::boring_admitted_client(
            value,
            crate::identity_tls::Branch::H3,
            secret,
        )
        .map_err(|_| ClientError::Tls)?;
        Self::identity_carrier(remote, name, token, value, quic)
    }

    fn identity_carrier(
        remote: SocketAddr,
        name: &str,
        token: &str,
        value: &crate::descriptor::Verified,
        quic: crate::h2_btls::Client,
    ) -> Result<Self, ClientError> {
        let d = value.descriptor();
        let routes = crate::split_http::IdentityRoutes::new(&d.path_prefix)?;
        let uri = Uri::builder()
            .scheme("https")
            .authority(name)
            .path_and_query(routes.single.as_str())
            .build()
            .map_err(|_| ClientError::Configuration)?;
        let mut client = Self {
            remote,
            name: name.to_owned(),
            uri,
            authorization: bearer_header(token)?,
            own_trust: crate::own_tls::Trust::Roots(crate::pki::TrustRoots::empty()),
            identity_quic: Some(handshake_udp::Config::Boring {
                server: false,
                factory: Arc::new(move || quic.ssl().map_err(|_| ())),
            }),
            native_lab: None,
            native_pins: None,
            identity_routes: Some(routes),
            padding: d.padding.clone(),
            own_routes: None,
            connect_timeout: Duration::from_secs(10),
            certificate_pin: None,
            stream_up: false,
            auto_mode: None,
            pool: crate::connection_pool::Pool::with_rotation(&value.descriptor().rotation),
            slots: crate::xhttp::slots::Cache::default(),
            reuse_connections: false,
        };
        let modes = value.effective_modes();
        client = if modes.stream_one && modes.stream_up {
            client.with_auto_stream_up(Duration::from_secs(900))?
        } else {
            client.with_stream_up(modes.stream_up)?
        };
        Ok(client)
    }

    pub(crate) async fn fetch_identity_descriptor(&self) -> Result<String, ClientError> {
        self.fetch_identity_document(false).await
    }

    pub(crate) async fn fetch_identity_document(
        &self,
        successor: bool,
    ) -> Result<String, ClientError> {
        let routes = self
            .identity_routes
            .as_ref()
            .ok_or(ClientError::Configuration)?;
        timeout(OPEN_TIMEOUT, async {
            let connection = self.connect_verified(diagnostics::next_id()).await?;
            let mut sender = connection
                .sender
                .lock()
                .map_err(|_| ClientError::Http3)?
                .clone();
            let mut parts = self.uri.clone().into_parts();
            parts.path_and_query = Some(
                (if successor {
                    &routes.successor
                } else {
                    &routes.descriptor
                })
                .parse()
                .map_err(|_| ClientError::Configuration)?,
            );
            let uri = Uri::from_parts(parts).map_err(|_| ClientError::Configuration)?;
            let request = Request::get(uri)
                .header(header::AUTHORIZATION, self.authorization.clone())
                .body(())
                .map_err(|_| ClientError::Configuration)?;
            let mut stream = sender
                .send_request(self.padding.request(request)?)
                .await
                .map_err(|_| ClientError::Http3)?;
            // A peer may reject the request and cancel its receive side before
            // our empty request's FIN completes. Preserve the explicit HTTP
            // rejection, but never accept a successful response after a failed FIN.
            let finished = stream.finish().await;
            let response = stream
                .recv_response()
                .await
                .map_err(|_| ClientError::Http3)?;
            check_resource_status(response.status(), finished.is_ok())?;
            let expected = crate::identity_data::validate_descriptor_headers(response.headers())?;
            let mut bytes = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.map_err(|_| ClientError::Http3)? {
                if chunk.remaining() > expected.saturating_sub(bytes.len()) {
                    return Err(ClientError::Protocol);
                }
                let chunk = chunk.copy_to_bytes(chunk.remaining());
                crate::identity_data::append_descriptor(&mut bytes, &chunk, expected)?;
            }
            if stream
                .recv_trailers()
                .await
                .map_err(|_| ClientError::Http3)?
                .is_some()
            {
                return Err(ClientError::Protocol);
            }
            crate::identity_data::finish_descriptor(bytes, expected)
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    /// Authenticated binary policy snapshot for this exact inbound path.
    pub(crate) async fn fetch_routing(
        &self,
        known: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, ClientError> {
        self.routing_resource(None, known, false).await
    }

    pub(crate) async fn diagnostic_domains(
        &self,
        digest: [u8; 32],
    ) -> Result<Vec<String>, ClientError> {
        let bytes = self.routing_resource(None, Some(digest), true).await?;
        crate::routing::exchange::decode_diagnostic_domains(&bytes, digest)
    }

    pub(crate) async fn resolve_routing(
        &self,
        name: &str,
        digest: [u8; 32],
    ) -> Result<Vec<std::net::IpAddr>, ClientError> {
        let bytes = self
            .routing_resource(Some((name, digest, false)), None, false)
            .await?;
        crate::routing::exchange::decode_ips(&bytes)
    }

    #[cfg(any(
        target_os = "linux",
        all(target_os = "windows", target_arch = "x86_64")
    ))]
    pub(crate) async fn resolve_native_dns(
        &self,
        name: &str,
        digest: [u8; 32],
    ) -> Result<Vec<std::net::IpAddr>, ClientError> {
        let bytes = self
            .routing_resource(Some((name, digest, true)), None, false)
            .await?;
        crate::routing::exchange::decode_ips(&bytes)
    }

    pub(crate) fn own_routing_scope(&self) -> Option<&str> {
        self.own_routes
            .as_ref()?
            .routing
            .strip_prefix("/v1/")?
            .strip_suffix("/routing")
    }

    async fn routing_resource(
        &self,
        domain: Option<(&str, [u8; 32], bool)>,
        known: Option<[u8; 32]>,
        diagnostic: bool,
    ) -> Result<Vec<u8>, ClientError> {
        let routes = self
            .identity_routes
            .as_ref()
            .or(self.own_routes.as_ref())
            .ok_or(ClientError::Configuration)?;
        timeout(crate::routing::exchange::TRANSFER_TIMEOUT, async {
            let route = crate::network_scope::observe(self.remote);
            let reusable = self.reuse_connections && self.certificate_pin.is_none();
            let mut lease = self
                .pool
                .acquire(
                    route,
                    reusable,
                    |connection| !connection.driver.is_finished(),
                    self.connect_verified(diagnostics::next_id()),
                )
                .await?;
            if route.is_some() && crate::network_scope::observe(self.remote) != route {
                lease.retire();
                return Err(ClientError::Io);
            }
            if !lease.accepting_new_streams() {
                return Err(ClientError::Http3);
            }
            let connection = lease.connection();
            let mut sender = connection
                .sender
                .lock()
                .map_err(|_| ClientError::Http3)?
                .clone();
            let mut parts = self.uri.clone().into_parts();
            parts.path_and_query = Some(
                routes
                    .routing
                    .parse()
                    .map_err(|_| ClientError::Configuration)?,
            );
            let uri = Uri::from_parts(parts).map_err(|_| ClientError::Configuration)?;
            let mut request = Request::get(uri)
                .header(header::AUTHORIZATION, self.authorization.clone())
                .body(())
                .map_err(|_| ClientError::Configuration)?;
            if let Some((name, digest, native)) = domain {
                crate::routing::exchange::request_domain(&mut request, name, digest)?;
                if native {
                    request.headers_mut().insert(
                        crate::routing::exchange::NATIVE_DNS_HEADER,
                        http::HeaderValue::from_static("1"),
                    );
                }
            } else if let Some(digest) = known {
                crate::routing::exchange::request_digest(&mut request, digest)?;
            }
            if diagnostic {
                request.headers_mut().insert(
                    crate::routing::exchange::DIAGNOSTIC_HEADER,
                    http::HeaderValue::from_static("1"),
                );
            }
            let request = crate::channel_binding::attach(
                connection.binding.as_ref(),
                self.padding.request(request)?,
            )?;
            let mut stream = sender
                .send_request(request)
                .await
                .map_err(|_| ClientError::Http3)?;
            // A peer may reject the request and cancel its receive side before
            // our empty request's FIN completes. Preserve the explicit HTTP
            // rejection, but never accept a successful response after a failed FIN.
            let finished = stream.finish().await;
            let response = stream
                .recv_response()
                .await
                .map_err(|_| ClientError::Http3)?;
            check_resource_status(response.status(), finished.is_ok())?;
            let expected = crate::routing::exchange::validate_headers(response.headers())?;
            if (diagnostic && expected > crate::routing::exchange::DIAGNOSTIC_LIMIT)
                || (domain.is_some() && expected > crate::routing::exchange::DNS_LIMIT)
            {
                return Err(ClientError::Protocol);
            }
            let mut bytes = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.map_err(|_| ClientError::Http3)? {
                if chunk.remaining() > expected.saturating_sub(bytes.len()) {
                    return Err(ClientError::Protocol);
                }
                let chunk = chunk.copy_to_bytes(chunk.remaining());
                crate::routing::exchange::append(&mut bytes, &chunk, expected)?;
            }
            if stream
                .recv_trailers()
                .await
                .map_err(|_| ClientError::Http3)?
                .is_some()
            {
                return Err(ClientError::Protocol);
            }
            let bytes = crate::routing::exchange::finish(bytes, expected)?;
            lease.admitted();
            Ok(bytes)
        })
        .await
        .map_err(|_| ClientError::Timeout)?
    }

    /// Reuse verified own-TLS connections within this immutable profile.
    pub(crate) fn set_profile_budget(&mut self, budget: std::sync::Arc<tokio::sync::Semaphore>) {
        self.pool.set_profile_budget(budget);
    }

    pub(crate) fn profile_budget(&self) -> std::sync::Arc<tokio::sync::Semaphore> {
        self.pool.profile_budget()
    }

    pub(crate) fn with_mode_cache_ttl(mut self, ttl: Duration) -> Self {
        if let Some(mode) = self.auto_mode.as_mut() {
            mode.set_ttl(ttl);
        }
        self
    }

    pub fn with_connection_pool(mut self) -> Self {
        self.reuse_connections = true;
        self
    }

    /// Enable the common production Own-TLS padding policy. Identity
    /// carriers always keep the immutable signed descriptor policy.
    pub(crate) fn with_own_tls_policy(mut self) -> Result<Self, ClientError> {
        if self.identity_routes.is_some() || self.certificate_pin.is_some() {
            return Err(ClientError::Configuration);
        }
        self.padding = crate::padding::OWN_TLS_PADDING;
        Ok(self)
    }

    /// Set the exact configured inbound route, before admitting any session.
    pub fn with_path_prefix(mut self, prefix: &str) -> Result<Self, ClientError> {
        if self.identity_routes.is_some() {
            return Err(ClientError::Configuration);
        }
        let routes = crate::split_http::IdentityRoutes::new(prefix)?;
        let mut parts = self.uri.clone().into_parts();
        parts.path_and_query = Some(
            routes
                .single
                .parse()
                .map_err(|_| ClientError::Configuration)?,
        );
        self.uri = http::Uri::from_parts(parts).map_err(|_| ClientError::Configuration)?;
        self.own_routes = Some(routes);
        Ok(self)
    }

    pub fn with_certificate_pin(
        mut self,
        pin: Option<crate::security_profile::CertificatePin>,
    ) -> Result<Self, ClientError> {
        if pin.is_some() && self.auto_mode.is_some() {
            return Err(ClientError::Configuration);
        }
        if pin.is_none() && self.certificate_pin.is_some() {
            return Err(ClientError::Configuration);
        }
        self.certificate_pin = pin;
        Ok(self)
    }

    /// Explicit XHTTP split mode with the same TLS verification and credentials.
    pub fn with_stream_up(mut self, enabled: bool) -> Result<Self, ClientError> {
        if self.auto_mode.is_some() || (self.stream_up && !enabled) {
            return Err(ClientError::Configuration);
        }
        self.stream_up = enabled;
        Ok(self)
    }

    /// Opt-in auto XHTTP for own TLS; legacy pinned profiles remain exact.
    pub fn with_auto_stream_up(mut self, ttl: Duration) -> Result<Self, ClientError> {
        if self.certificate_pin.is_some() || self.stream_up || self.auto_mode.is_some() {
            return Err(ClientError::Configuration);
        }
        self.auto_mode = Some(crate::split_http::AutoMode::new(self.remote, ttl));
        Ok(self)
    }

    pub(crate) fn remote(&self) -> SocketAddr {
        self.remote
    }

    pub fn with_connect_timeout(mut self, duration: Duration) -> Result<Self, ClientError> {
        if !(Duration::from_millis(500)..=Duration::from_secs(15)).contains(&duration) {
            return Err(ClientError::Configuration);
        }
        self.connect_timeout = duration;
        Ok(self)
    }

    pub async fn open(
        &self,
        address: Address,
        port: u16,
        digest: [u8; 32],
    ) -> Result<H3Tunnel, ClientError> {
        self.open_frame(Frame::OpenTcp { address, port }, digest)
            .await
    }

    pub(crate) async fn open_udp(
        &self,
        address: Address,
        port: u16,
        digest: [u8; 32],
    ) -> Result<H3Tunnel, ClientError> {
        self.open_frame(Frame::OpenUdp { address, port }, digest)
            .await
    }

    async fn open_frame(&self, open: Frame, digest: [u8; 32]) -> Result<H3Tunnel, ClientError> {
        Box::pin(session::open(self, open, digest)).await
    }

    /// A full authenticated transport handshake, shared by tunnel opens and
    /// idle-cache rechecks. No HTTP request or bearer is sent here.
    /// Explicit non-production carrier. Never used by config, Auto or REALITY.
    /// Certificate pinning cannot be bypassed by selecting this fixture.
    pub fn with_native_lab(
        mut self,
        version: crate::quic_core::wire::Version,
    ) -> Result<Self, ClientError> {
        if !self.remote.ip().is_loopback()
            || self.identity_quic.is_some()
            || self.certificate_pin.is_some()
        {
            return Err(ClientError::Configuration);
        }
        self.pool = crate::connection_pool::Pool::default();
        self.native_lab = Some(version);
        self.native_pins = None;
        Ok(self)
    }

    /// Explicit non-production pinned own-TLS carrier. Uses the identical
    /// H3/XHTTP pool and request FSM, without bypassing certificate validation.
    pub fn with_native_pinned(
        mut self,
        version: crate::quic_core::wire::Version,
        local: SocketAddr,
        scope: crate::quic_core::scope::NetworkScope,
    ) -> Result<Self, ClientError> {
        if !scope.is_pinned()
            || !scope.allows_local(local.ip())
            || !scope.allows_peer(self.remote.ip())
            || local.is_ipv4() != self.remote.is_ipv4()
            || self.identity_quic.is_some()
            || self.certificate_pin.is_some()
        {
            return Err(ClientError::Configuration);
        }
        self.pool = crate::connection_pool::Pool::default();
        self.native_lab = Some(version);
        self.native_pins = Some((local, scope));
        Ok(self)
    }

    // Box the handshake future to keep native QUIC state off the executable's
    // small Windows main stack. All paths verify the actual TLS handshake,
    // ALPN, transport parameters and optional DER pin before opening H3.
    fn native_connection(
        &self,
    ) -> impl std::future::Future<Output = Result<crate::quic_core::endpoint::LabSession, ClientError>>
           + Send
           + '_ {
        Box::pin(async move {
            let tls = match &self.identity_quic {
                Some(config) => config.clone(),
                None => {
                    let factory = crate::h2_btls::Client::for_carrier(
                        &self.name, &self.own_trust, crate::transport_policy::Carrier::H3,
                    )?;
                    handshake_udp::Config::Boring {
                        server: false,
                        factory: Arc::new(move || factory.ssl().map_err(|_| ())),
                    }
                }
            };
            let session = if let Some(version) = self.native_lab {
                // Keep explicit test scopes; never broaden a caller's pinned
                // addresses or bypass an identity/pin using the lab selectors.
                if self.identity_quic.is_some() || self.certificate_pin.is_some() {
                    return Err(ClientError::Configuration);
                }
                timeout(self.connect_timeout, async {
                    let (_, mut session) = match self.native_pins {
                        Some((local, scope)) => {
                            handshake_udp::connect_config_scoped(
                                local,
                                self.remote,
                                VersionPolicy::exact(version),
                                tls,
                                scope,
                            )
                            .await
                        }
                        None => {
                            handshake_udp::connect_config_scoped(
                                SocketAddr::new(self.remote.ip(), 0),
                                self.remote,
                                VersionPolicy::exact(version),
                                tls,
                                crate::quic_core::scope::NetworkScope::loopback(),
                            )
                            .await
                        }
                    }
                    .map_err(|_| ClientError::Tls)?;
                    dial::confirm(&mut session).await.map_err(dial_error)?;
                    Ok::<_, ClientError>(session)
                })
                .await
                .map_err(|_| ClientError::Timeout)??
            } else {
                // Keep v1 for the still-compatible REALITY server. A version
                // restart for plain TLS must authenticate version_information.
                let policy = if self.identity_quic.is_some() {
                    VersionPolicy::exact(Version::V1)
                } else {
                    VersionPolicy::both()
                };
                dial::connect_config(self.remote, tls, None, policy, self.connect_timeout)
                    .await
                    .map_err(dial_error)?
                    .1
            };
            if let Some(pin) = self.certificate_pin {
                pin.verify(session.peer_leaf().ok_or(ClientError::Tls)?)?;
            }
            Ok(session)
        })
    }

    /// Check only the configured peer, PKI/identity, ALPN and optional pin.
    /// No HTTP stream, credential or application byte is sent by this probe.
    pub(crate) async fn probe(&self) -> Result<(), ClientError> {
        let session = self.native_connection().await?;
        dial::close_probe(session).await.map_err(dial_error)
    }

    pub(crate) async fn warm_carrier(&self) -> Result<(), ClientError> {
        if !self.reuse_connections || self.certificate_pin.is_some() {
            return Ok(());
        }
        let route = crate::network_scope::observe(self.remote);
        self.pool
            .warm(
                route,
                |connection| !connection.driver.is_finished(),
                self.connect_verified(crate::diagnostics::next_id()),
                || route.is_some() && crate::network_scope::observe(self.remote) == route,
            )
            .await
    }

    async fn connect_verified(&self, operation: u64) -> Result<H3Connection, ClientError> {
        let session = self.native_connection().await?;
        let (transport, key) =
            h3_adapter::NativeConnection::start(session).map_err(|_| ClientError::Tls)?;
        let binding = self.certificate_pin.map(|_| key);
        let close_opener = quic::Connection::opener(&transport);
        crate::diag!(
            Trace,
            "client.h3",
            "quic_tls_bbr_verified",
            "op" = Value::Count(operation)
        );
        let mut builder = h3::client::builder();
        builder.max_field_section_size(u64::from(crate::transport_policy::MAX_HEADER_LIST_BYTES));
        let (mut driver, sender) = builder
            .build::<_, _, Bytes>(transport)
            .await
            .map_err(|_| ClientError::Http3)?;
        // h3 closes the connection when the final SendRequest is dropped.
        // Keep a sender alive with the owned driver throughout relay.
        let keep_sender = sender.clone();
        let driver = Driver::spawn(async move {
            let _keep_sender = keep_sender;
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        Ok(H3Connection {
            sender: std::sync::Mutex::new(sender),
            driver,
            binding,
            close_opener,
        })
    }

    // Only pooled own-TLS profiles initially use warm admission. REALITY
    // needs a separate signed descriptor generation proof before enabling it.
    fn slots_enabled(&self) -> bool {
        self.reuse_connections && self.certificate_pin.is_none() && self.identity_routes.is_none()
    }

    #[cfg(test)]
    pub(crate) fn slot_ready(&self) -> bool {
        self.slots.occupied().unwrap_or(false)
    }

    pub(crate) async fn maintain_slots(&self) -> Result<(), ClientError> {
        if !self.slots_enabled() {
            return std::future::pending().await;
        }
        self.slots
            .maintain(|digest| Box::pin(session::prepare_slot(self, digest)))
            .await
    }

    async fn prepare_inner(
        &self,
        operation: u64,
        stream_up: bool,
        stage: &mut crate::split_http::HelloOutcome,
        warm_only: bool,
        digest: [u8; 32],
    ) -> Result<PreparedH3, ClientError> {
        let route = crate::network_scope::observe(self.remote);
        let reusable = self.reuse_connections && self.certificate_pin.is_none();
        let lease = if warm_only {
            if !self.slots_enabled() {
                return Err(ClientError::Configuration);
            }
            self.pool
                .try_existing(route, |connection| !connection.driver.is_finished())?
        } else {
            self.pool
                .acquire(
                    route,
                    reusable,
                    |connection| !connection.driver.is_finished(),
                    self.connect_verified(operation),
                )
                .await?
        };
        session::validate_handoff(
            CarrierKind::H3,
            operation,
            &lease,
            route,
            session::PreparedAdapter::route(self),
            lease.connection().driver.is_finished(),
            session::Handoff::HttpAdmission,
        )?;
        let check_admission = || {
            session::validate_handoff(
                CarrierKind::H3,
                operation,
                &lease,
                route,
                session::PreparedAdapter::route(self),
                lease.connection().driver.is_finished(),
                session::Handoff::HttpAdmission,
            )
        };
        // Only a protocol-level graceful refusal during HTTP admission can
        // retry. The lease's Drop removes the draining connection from reuse
        // while other admitted leases retain it.
        let mut admission_error = |error: h3::error::StreamError| {
            if matches!(&error, h3::error::StreamError::RemoteClosing { .. })
                || matches!(&error, h3::error::StreamError::RemoteTerminate { code, .. }
                    if *code == h3::error::Code::H3_REQUEST_REJECTED)
            {
                lease.retire();
                *stage = crate::split_http::HelloOutcome::Draining;
            }
            ClientError::Http3
        };
        let connection = lease.connection();
        let binding = connection.binding.as_ref();
        let mut sender = connection
            .sender
            .lock()
            .map_err(|_| ClientError::Http3)?
            .clone();
        let headers = session::AdmissionHeaders {
            routes: self.identity_routes.as_ref().or(self.own_routes.as_ref()),
            uri: &self.uri,
            authorization: &self.authorization,
            pair_id: lease.id(),
            digest,
            padding: &self.padding,
            binding,
        };
        let (mut state, hello) = session::begin_hello()?;
        // Only the destination-free HELLO may precede HTTP admission.
        // A denied HTTP status wins over a concurrent body write failure.
        let (response, mut tx, mut rx, hello_sent) = if stream_up {
            use crate::split_http::{self, Leg};
            let mut download = session::admission_wait(
                sender.send_request(headers.request(Some(Leg::Download))?),
                &check_admission,
                &mut admission_error,
            )
            .await?;
            download.finish().await.map_err(&mut admission_error)?;
            session::validate_handoff(
                CarrierKind::H3,
                operation,
                &lease,
                route,
                session::PreparedAdapter::route(self),
                lease.connection().driver.is_finished(),
                session::Handoff::HttpAdmission,
            )?;
            let mut upload = session::admission_wait(
                sender.send_request(headers.request(Some(Leg::Upload))?),
                &check_admission,
                &mut admission_error,
            )
            .await?;
            let hello_sent = match session::validate_handoff(
                CarrierKind::H3,
                operation,
                &lease,
                route,
                session::PreparedAdapter::route(self),
                lease.connection().driver.is_finished(),
                session::Handoff::HttpAdmission,
            ) {
                Ok(()) => send(&mut upload, &hello).await,
                Err(error) => Err(error),
            };
            let upload_response = upload.recv_response().await.map_err(&mut admission_error)?;
            split_http::check_tunnel_status(upload_response.status())?;
            if upload
                .recv_data()
                .await
                .map_err(|_| ClientError::Http3)?
                .is_some()
                || upload
                    .recv_trailers()
                    .await
                    .map_err(|_| ClientError::Http3)?
                    .is_some()
            {
                return Err(ClientError::Protocol);
            }
            let response = download
                .recv_response()
                .await
                .map_err(&mut admission_error)?;
            let (tx, _) = upload.split();
            let (_, rx) = download.split();
            (response, tx, rx, hello_sent)
        } else {
            let mut stream = session::admission_wait(
                sender.send_request(headers.request(None)?),
                &check_admission,
                &mut admission_error,
            )
            .await?;
            let hello_sent = match session::validate_handoff(
                CarrierKind::H3,
                operation,
                &lease,
                route,
                session::PreparedAdapter::route(self),
                lease.connection().driver.is_finished(),
                session::Handoff::HttpAdmission,
            ) {
                Ok(()) => send(&mut stream, &hello).await,
                Err(error) => Err(error),
            };
            let response = stream.recv_response().await.map_err(&mut admission_error)?;
            let (tx, rx) = stream.split();
            (response, tx, rx, hello_sent)
        };
        crate::diag!(
            Trace,
            "client.h3",
            "response_received",
            "op" = Value::Count(operation),
            "status" = Value::Count(u64::from(response.status().as_u16()))
        );
        crate::split_http::check_tunnel_status(response.status())?;

        let mut decoder = Incoming::default();
        hello_sent?;
        session::Handshake {
            kind: CarrierKind::H3,
            operation,
            auto_stream_one: self.auto_mode.is_some() && !stream_up,
        }
        .acknowledge(
            &mut state,
            &mut H3FrameReader {
                decoder: &mut decoder,
                stream: &mut rx,
            },
            &mut tx,
            &self.padding,
            stage,
        )
        .await?;
        Ok(PreparedH3 {
            tx,
            rx,
            decoder,
            state,
            lease,
            route,
            #[cfg(test)]
            pre_admitted: warm_only,
        })
    }

    async fn finish_open(
        &self,
        prepared: PreparedH3,
        open: &Frame,
        operation: u64,
        stream_up: bool,
    ) -> Result<H3Tunnel, ClientError> {
        // Extract the test witness separately. Attributes inside struct
        // patterns are valid Rust but unsupported by the pinned CI parser.
        #[cfg(test)]
        let pre_admitted = prepared.pre_admitted;
        let mut tx = prepared.tx;
        let mut rx = prepared.rx;
        let mut decoder = prepared.decoder;
        let mut state = prepared.state;
        let mut lease = prepared.lease;
        let route = prepared.route;
        session::validate_handoff(
            CarrierKind::H3,
            operation,
            &lease,
            route,
            session::PreparedAdapter::route(self),
            lease.connection().driver.is_finished(),
            session::Handoff::Open,
        )?;
        lease.begin_open()?;
        session::finish_open(
            CarrierKind::H3,
            operation,
            &mut state,
            &mut H3FrameReader {
                decoder: &mut decoder,
                stream: &mut rx,
            },
            &mut tx,
            open,
            &|| {
                session::validate_handoff(
                    CarrierKind::H3,
                    operation,
                    &lease,
                    route,
                    session::PreparedAdapter::route(self),
                    lease.connection().driver.is_finished(),
                    session::Handoff::Open,
                )
            },
        )
        .await?;
        lease.admitted();
        Ok(H3Tunnel {
            #[cfg(test)]
            pre_admitted,
            operation,
            stream_up,
            rx,
            tx,
            decoder,
            state,
            _lease: lease,
        })
    }
}

fn dial_error(error: dial::Error) -> ClientError {
    use crate::net::error::{EndpointUnavailable, FailureClass};
    match error.class() {
        FailureClass::Configuration => ClientError::Configuration,
        FailureClass::LocalSetup => ClientError::Io,
        FailureClass::AmbiguousTimeout => ClientError::Timeout,
        FailureClass::EndpointUnavailable(EndpointUnavailable::NoResponse) => {
            ClientError::QuicUnreachable
        }
        FailureClass::EndpointUnavailable(EndpointUnavailable::Refused) => {
            ClientError::QuicEndpointNetworkRefused
        }
        _ => ClientError::Tls,
    }
}

impl OpenAdapter for H3Client {
    type Tunnel = H3Tunnel;
    const KIND: CarrierKind = CarrierKind::H3;
    fn explicit_stream_up(&self) -> bool {
        self.stream_up
    }
    fn automatic_mode(&self) -> Option<&crate::split_http::AutoMode> {
        self.auto_mode.as_ref()
    }
    async fn open_attempt<'a>(
        &'a self,
        open: &'a Frame,
        digest: [u8; 32],
        operation: u64,
        stream_up: bool,
        stage: &'a mut crate::split_http::HelloOutcome,
    ) -> Result<H3Tunnel, ClientError> {
        session::open_prepared(self, open, digest, operation, stream_up, stage).await
    }
}

impl session::PreparedAdapter for H3Client {
    type Prepared = PreparedH3;

    fn route(&self) -> Option<crate::network_scope::Scope> {
        crate::network_scope::observe(self.remote)
    }

    fn cache(&self) -> Option<&crate::xhttp::slots::Cache<Self::Prepared>> {
        self.slots_enabled().then_some(&self.slots)
    }

    fn usable(prepared: &Self::Prepared) -> bool {
        prepared.lease.accepting_new_streams() && !prepared.lease.connection().driver.is_finished()
    }

    async fn prepare<'a>(
        &'a self,
        operation: u64,
        stream_up: bool,
        stage: &'a mut crate::split_http::HelloOutcome,
        warm_only: bool,
        digest: [u8; 32],
    ) -> Result<Self::Prepared, ClientError> {
        Box::pin(self.prepare_inner(operation, stream_up, stage, warm_only, digest)).await
    }

    async fn finish<'a>(
        &'a self,
        prepared: Self::Prepared,
        open: &'a Frame,
        operation: u64,
        stream_up: bool,
    ) -> Result<H3Tunnel, ClientError> {
        self.finish_open(prepared, open, operation, stream_up).await
    }
}

struct H3Connection {
    sender: std::sync::Mutex<h3::client::SendRequest<h3_adapter::Opener, Bytes>>,
    driver: Driver,
    binding: Option<crate::channel_binding::Key>,
    close_opener: h3_adapter::Opener,
}

impl Drop for H3Connection {
    fn drop(&mut self) {
        // The driver owns the HTTP/3 critical streams. Commit the connection
        // close before aborting it or dropping SendRequest: otherwise their
        // stream destructors can queue RESET_STREAM / STOP_SENDING while the
        // native UDP worker is still open, racing the graceful close.
        // close() preserves any earlier terminal transport error.
        quic::OpenStreams::<Bytes>::close(
            &mut self.close_opener,
            h3::error::Code::H3_NO_ERROR,
            b"",
        );
    }
}

/// A tunnel retains a lease on its verified QUIC connection.
/// Its constructor is private and reachable only after valid OPEN_OK.
// A prepared stream has a validated HELLO_ACK but is not a Tunnel.
pub(crate) struct PreparedH3 {
    #[cfg(test)]
    pre_admitted: bool,
    tx: Tx,
    rx: Rx,
    decoder: Incoming,
    state: Session,
    lease: crate::connection_pool::Lease<H3Connection>,
    route: Option<crate::network_scope::Scope>,
}

pub struct H3Tunnel {
    #[cfg(test)]
    pre_admitted: bool,
    operation: u64,
    stream_up: bool,
    tx: Tx,
    rx: Rx,
    decoder: Incoming,
    state: Session,
    _lease: crate::connection_pool::Lease<H3Connection>,
}

impl H3Tunnel {
    #[cfg(test)]
    pub(crate) fn used_pre_admission(&self) -> bool {
        self.pre_admitted
    }

    pub(crate) async fn relay_udp(
        mut self,
        first: Option<Vec<u8>>,
        upload: tokio::sync::mpsc::Receiver<Vec<u8>>,
        download: tokio::sync::mpsc::Sender<Vec<u8>>,
        flow: Option<&crate::routing::flow::FlowLease>,
    ) -> Result<(), ClientError> {
        let mut reader = H3FrameReader {
            decoder: &mut self.decoder,
            stream: &mut self.rx,
        };
        let lease = &self._lease;
        session::relay_udp(
            CarrierKind::H3,
            self.operation,
            &self.state,
            &mut self.tx,
            &mut reader,
            first,
            upload,
            download,
            flow,
            |bytes| lease.record_data(bytes),
        )
        .await
    }

    pub(crate) fn opened_stream_up(&self) -> bool {
        self.stream_up
    }
    #[cfg(test)]
    pub(crate) async fn rebind_for_test(
        &self,
        socket: std::net::UdpSocket,
    ) -> Result<(), ClientError> {
        self._lease
            .connection()
            .close_opener
            .rebind_for_test(socket)
            .await
            .map_err(|_| ClientError::Io)
    }

    /// True when both tunnels share one verified transport connection.
    /// Does not reveal peer addresses, credentials or connection identifiers.
    pub fn shares_transport_with(&self, other: &Self) -> bool {
        self._lease.shares_connection(&other._lease)
    }

    pub async fn relay<S>(self, local: S) -> Result<(), ClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.relay_guarded(local, None).await
    }

    pub(crate) async fn relay_guarded<S>(
        mut self,
        local: S,
        flow: Option<&crate::routing::flow::FlowLease>,
    ) -> Result<(), ClientError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut reader = H3FrameReader {
            decoder: &mut self.decoder,
            stream: &mut self.rx,
        };
        let lease = &self._lease;
        session::relay_tcp(
            CarrierKind::H3,
            self.operation,
            &mut self.state,
            &mut self.tx,
            &mut reader,
            local,
            flow,
            |bytes| lease.record_data(bytes),
        )
        .await
    }
}

impl FrameWriter for Tx {
    async fn send<'a>(&'a mut self, frame: &'a Frame) -> Result<(), ClientError> {
        send(self, frame).await
    }
    async fn finish(&mut self) -> Result<(), ClientError> {
        send(self, &Frame::Fin).await?;
        timeout(IO_TIMEOUT, RequestStream::finish(self))
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::Http3)
    }

    fn abort(&mut self) {
        self.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
    }
}

struct H3FrameReader<'a> {
    decoder: &'a mut Incoming,
    stream: &'a mut Rx,
}
impl FrameReader for H3FrameReader<'_> {
    async fn next(&mut self) -> Result<Option<Frame>, ClientError> {
        self.decoder.next(self.stream).await
    }

    fn hello_silent(&self) -> bool {
        self.decoder.frames.hello_silent()
    }
}

#[derive(Default)]
struct Incoming {
    frames: FrameQueue,
}

impl Incoming {
    async fn next<S: quic::RecvStream>(
        &mut self,
        stream: &mut RequestStream<S, Bytes>,
    ) -> Result<Option<Frame>, ClientError> {
        loop {
            if let Some(frame) = self.frames.pop() {
                return Ok(Some(frame));
            }
            let data = stream.recv_data().await.map_err(|_| ClientError::Http3)?;
            let Some(data) = data else {
                self.frames.finish().map_err(|_| ClientError::Protocol)?;
                let trailers = timeout(IO_TIMEOUT, stream.recv_trailers())
                    .await
                    .map_err(|_| ClientError::Timeout)?
                    .map_err(|_| ClientError::Http3)?;
                if trailers.is_some() {
                    return Err(ClientError::Protocol);
                }
                return Ok(None);
            };
            self.frames
                .feed_buf(data)
                .map_err(|_| ClientError::Protocol)?;
        }
    }
}

fn check_resource_status(status: http::StatusCode, finished: bool) -> Result<(), ClientError> {
    crate::split_http::check_status(status)?;
    if !finished {
        return Err(ClientError::Http3);
    }
    Ok(())
}

async fn send<S: quic::SendStream<Bytes>>(
    stream: &mut RequestStream<S, Bytes>,
    frame: &Frame,
) -> Result<(), ClientError> {
    let bytes = Bytes::from(protocol::encode(frame).map_err(|_| ClientError::Protocol)?);
    timeout(IO_TIMEOUT, stream.send_data(bytes))
        .await
        .map_err(|_| ClientError::Timeout)?
        .map_err(|_| ClientError::Http3)
}

#[cfg(test)]
mod probe_tests {
    use super::*;
    use crate::security_profile::CertificatePin;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    #[test]
    fn early_resource_rejection_preserves_status_without_accepting_failed_fin() {
        use http::StatusCode;
        for finished in [false, true] {
            assert!(matches!(
                check_resource_status(StatusCode::NOT_FOUND, finished),
                Err(ClientError::Rejected(404))
            ));
            assert!(matches!(
                check_resource_status(StatusCode::FORBIDDEN, finished),
                Err(ClientError::Unauthorized)
            ));
        }
        assert!(matches!(
            check_resource_status(StatusCode::OK, false),
            Err(ClientError::Http3)
        ));
        assert!(check_resource_status(StatusCode::OK, true).is_ok());
    }

    async fn check_no_application_streams(server: &quinn::Endpoint) {
        let incoming = server.accept().await.unwrap();
        // A credential-free probe may close immediately after the verified
        // client handshake, before the server confirms its final flight.
        if let Ok(Ok(connection)) = timeout(Duration::from_secs(3), incoming).await {
            assert!(!matches!(
                timeout(Duration::from_millis(250), connection.accept_bi()).await,
                Ok(Ok(_))
            ));
            assert!(!matches!(
                timeout(Duration::from_millis(250), connection.accept_uni()).await,
                Ok(Ok(_))
            ));
        }
    }

    #[tokio::test]
    async fn background_probe_preserves_pki_hostname_and_pin() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let other = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let der = cert.cert.der().clone();
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
        let server = crate::quinn_reference::server_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            vec![der.clone()],
            key.into(),
        )
        .unwrap();
        let remote = server.local_addr().unwrap();
        let mut roots = TrustRoots::empty();
        roots.add(der.clone()).unwrap();
        let mut wrong_roots = TrustRoots::empty();
        wrong_roots.add(other.cert.der().clone()).unwrap();
        let token = URL_SAFE_NO_PAD.encode([0x42u8; 32]);
        let pin = CertificatePin::from_der(der.as_ref());
        let wrong_pin = CertificatePin::from_der(other.cert.der().as_ref());
        let cases = [
            ("localhost", roots.clone(), pin, Ok(())),
            ("localhost", roots.clone(), wrong_pin, Err(ClientError::Tls)),
            ("localhost", wrong_roots, pin, Err(ClientError::Tls)),
            ("wrong.invalid", roots, pin, Err(ClientError::Tls)),
        ];
        for (name, roots, pin, expected) in cases {
            let client = H3Client::new(remote, name, &token, roots)
                .unwrap()
                .with_certificate_pin(Some(pin))
                .unwrap();
            let (result, ()) = timeout(Duration::from_secs(15), async {
                tokio::join!(client.probe(), check_no_application_streams(&server))
            })
            .await
            .expect("bounded native handshake probe");
            assert_eq!(result, expected);
        }
    }
}
