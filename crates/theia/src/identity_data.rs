//! Identity-authenticated REALITY application-plane composition.
//!
//! This implementation is deliberately restricted to loopback controlled
//! fixtures. It exercises existing H2/H3 transport, bearer/grants, XHTTP
//! routing, TCP relay and signed descriptor delivery without enabling the
//! not-yet-integrated public REALITY admission or reference relay.
#![forbid(unsafe_code)]

#[cfg(any(feature = "client-runtime", test))]
use crate::{
    client::{H2Client, Tunnel},
    descriptor::Verified,
    h3_client::{H3Client, H3Tunnel},
    protocol::Address,
};
#[cfg(feature = "server-runtime")]
use crate::{
    config::{Inbound, ServerPolicy, User},
    descriptor::{Anchor, ClientPolicy},
    identity_tls::Identity,
    server::{ServerContext, ServerError},
};
use crate::{descriptor, identity_tls::Branch, net::error::ClientError};
#[cfg(any(feature = "client-runtime", test))]
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(feature = "server-runtime")]
use tokio::{net::TcpListener, task::JoinSet};

pub(crate) fn validate_descriptor_headers(headers: &http::HeaderMap) -> Result<usize, ClientError> {
    use http::header;
    if headers.get_all(header::CONTENT_TYPE).iter().count() != 1
        || headers.get(header::CONTENT_TYPE).map(|v| v.as_bytes())
            != Some(b"application/octet-stream".as_slice())
        || headers.get_all(header::CONTENT_LENGTH).iter().count() != 1
        || headers.contains_key(header::CONTENT_ENCODING)
    {
        return Err(ClientError::Protocol);
    }
    let raw = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .ok_or(ClientError::Protocol)?;
    let len: usize = raw.parse().map_err(|_| ClientError::Protocol)?;
    if !(1..=descriptor::MAX_DOCUMENT).contains(&len) || raw != len.to_string() {
        return Err(ClientError::Protocol);
    }
    Ok(len)
}

pub(crate) fn append_descriptor(
    bytes: &mut Vec<u8>,
    chunk: &[u8],
    expected: usize,
) -> Result<(), ClientError> {
    if expected > descriptor::MAX_DOCUMENT
        || bytes
            .len()
            .checked_add(chunk.len())
            .is_none_or(|len| len > expected)
    {
        return Err(ClientError::Protocol);
    }
    bytes.extend_from_slice(chunk);
    Ok(())
}

pub(crate) fn finish_descriptor(bytes: Vec<u8>, expected: usize) -> Result<String, ClientError> {
    if bytes.len() != expected {
        return Err(ClientError::Protocol);
    }
    String::from_utf8(bytes).map_err(|_| ClientError::Protocol)
}

#[cfg(any(feature = "client-runtime", test))]
fn now() -> Result<u64, ClientError> {
    crate::reference_health::unix_now().map_err(|_| ClientError::Configuration)
}

/// Local fixture controller. It can renew only the original identity's
/// compatible signed descriptor; it cannot activate another listener.
#[cfg(feature = "server-runtime")]
pub struct FixtureControl(Arc<ServerContext>);

#[cfg(feature = "server-runtime")]
impl FixtureControl {
    pub fn renew(&self, document: &str, expected: [u8; 32]) -> Result<u64, ServerError> {
        self.0.renew_identity_fixture(document, expected)
    }
}

#[cfg(feature = "server-runtime")]
pub struct PreparedFixture {
    tcp: TcpListener,
    h2: crate::server::H2Acceptor,
    h3: Option<crate::h3_server::OwnTlsEndpoint>,
    context: Arc<ServerContext>,
}

#[cfg(feature = "server-runtime")]
impl PreparedFixture {
    /// Only a prebound loopback TCP listener is allowed. No external
    /// reference is contacted; the fixture name is localhost, not a third
    /// party's domain. The identity and signed descriptor must match exactly.
    pub fn new(
        tcp: TcpListener,
        identity: &Identity,
        signed: &str,
        inbound: &Inbound,
        users: &[User],
        policy: &ServerPolicy,
    ) -> Result<Self, ServerError> {
        Self::build(tcp, identity, signed, inbound, users, policy, None)
    }

    /// Exercise admission and identity verification with real native
    /// carriers, without contacting an external reference.
    pub fn new_admitted(
        tcp: TcpListener,
        identity: &Identity,
        signed: &str,
        inbound: &Inbound,
        users: &[User],
        policy: &ServerPolicy,
        admission: (
            Arc<crate::reality_admission::Secret>,
            Arc<crate::reality_admission::ReplayGuard>,
        ),
    ) -> Result<Self, ServerError> {
        Self::build(
            tcp,
            identity,
            signed,
            inbound,
            users,
            policy,
            Some(admission),
        )
    }

    fn build(
        tcp: TcpListener,
        identity: &Identity,
        signed: &str,
        inbound: &Inbound,
        users: &[User],
        policy: &ServerPolicy,
        admission: Option<(
            Arc<crate::reality_admission::Secret>,
            Arc<crate::reality_admission::ReplayGuard>,
        )>,
    ) -> Result<Self, ServerError> {
        let local = tcp.local_addr().map_err(|_| ServerError::Io)?;
        if !local.ip().is_loopback()
            || identity.scope().endpoint != local.to_string()
            || identity.scope().inbound != inbound.id
        {
            return Err(ServerError::Config);
        }
        let anchor = Anchor::new(
            identity.scope().clone(),
            identity.public_key(),
            1,
            ClientPolicy {
                transport: crate::config::Transport::Auto,
                xhttp_mode: crate::config::XhttpMode::Auto,
            },
        )
        .map_err(|_| ServerError::Config)?;
        let value = descriptor::verify(signed, &anchor).map_err(|_| ServerError::Config)?;
        let now = crate::reference_health::unix_now().map_err(|_| ServerError::Config)?;
        value.check_time(now).map_err(|_| ServerError::Config)?;
        let context = Arc::new(ServerContext::identity_fixture(
            inbound,
            users,
            policy,
            &value,
            Arc::from(signed),
        )?);
        let tls = match &admission {
            Some((secret, guard)) => crate::identity_tls::checked_boring_server_for_reference(
                identity,
                &value,
                Branch::H2,
                secret.clone(),
                guard.clone(),
                usize::from(value.descriptor().active_reference),
            ),
            None => identity.boring_server("localhost", Branch::H2),
        }
        .map_err(|_| ServerError::Tls)?;
        let h2 = crate::server::H2Acceptor::Renewing(tls);
        let h3 = if value.descriptor().h3 {
            Some(
                crate::h3_server::OwnTlsEndpoint::bind(
                    local,
                    crate::h3_server::OwnTlsConfig::from_native(
                        crate::identity_tls::boring_quic_server(
                            match &admission {
                                Some((secret, guard)) => {
                                    crate::identity_tls::checked_boring_server_for_reference(
                                        identity,
                                        &value,
                                        Branch::H3,
                                        secret.clone(),
                                        guard.clone(),
                                        usize::from(value.descriptor().active_reference),
                                    )
                                }
                                None => identity.boring_server("localhost", Branch::H3),
                            }
                            .map_err(|_| ServerError::Tls)?,
                        ),
                    ),
                )
                .map_err(|_| ServerError::Io)?,
            )
        } else {
            None
        };
        Ok(Self {
            tcp,
            h2,
            h3,
            context,
        })
    }

    pub fn control(&self) -> FixtureControl {
        FixtureControl(self.context.clone())
    }

    pub async fn serve(self) -> Result<(), ServerError> {
        let mut tasks = JoinSet::new();
        tasks.spawn(crate::server::serve_owned(
            self.tcp,
            self.h2,
            self.context.clone(),
        ));
        if let Some(h3) = self.h3 {
            tasks.spawn(crate::h3_server::serve(h3, self.context));
        }
        match tasks.join_next().await {
            Some(Ok(result)) => result,
            _ => Err(ServerError::Io),
        }
    }
}

#[cfg(any(feature = "client-runtime", test))]
enum Carrier {
    H2(Box<H2Client>),
    H3(Box<H3Client>),
}

#[cfg(any(feature = "client-runtime", test))]
pub struct FixtureClient {
    carrier: Carrier,
    value: Verified,
}

#[cfg(any(feature = "client-runtime", test))]
pub enum FixtureTunnel {
    H2(Tunnel),
    H3(Box<H3Tunnel>),
}

#[cfg(any(feature = "client-runtime", test))]
impl FixtureTunnel {
    pub async fn relay<S>(self, socket: S) -> Result<(), ClientError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        match self {
            Self::H2(tunnel) => tunnel.relay(socket).await,
            Self::H3(tunnel) => (*tunnel).relay(socket).await,
        }
    }
}

#[cfg(any(feature = "client-runtime", test))]
impl FixtureClient {
    /// Verified comes from the independent Anchor / persistent Store, not
    /// from a trust-on-first-use peer. No credentials are sent at construction.
    pub fn new(
        remote: SocketAddr,
        token: &str,
        value: Verified,
        branch: Branch,
    ) -> Result<Self, ClientError> {
        value.check_time(now()?).map_err(|_| ClientError::Tls)?;
        let carrier = match branch {
            Branch::H2 => Carrier::H2(Box::new(H2Client::identity_fixture(remote, token, &value)?)),
            Branch::H3 => Carrier::H3(Box::new(H3Client::identity_fixture(remote, token, &value)?)),
        };
        Ok(Self { carrier, value })
    }

    pub fn new_admitted(
        remote: SocketAddr,
        token: &str,
        value: Verified,
        branch: Branch,
        secret: Arc<crate::reality_admission::Secret>,
    ) -> Result<Self, ClientError> {
        value.check_time(now()?).map_err(|_| ClientError::Tls)?;
        let carrier = match branch {
            Branch::H2 => Carrier::H2(Box::new(H2Client::admitted_fixture(
                remote, token, &value, secret,
            )?)),
            Branch::H3 => Carrier::H3(Box::new(H3Client::admitted_fixture(
                remote, token, &value, secret,
            )?)),
        };
        Ok(Self { carrier, value })
    }

    pub async fn open(&self, target: Address, port: u16) -> Result<FixtureTunnel, ClientError> {
        self.value
            .check_time(now()?)
            .map_err(|_| ClientError::Tls)?;
        // The loopback fixture uses the same authenticated publication as
        // the application path, not a guessed empty-policy digest.
        let wire = match &self.carrier {
            Carrier::H2(client) => client.fetch_routing(None).await?,
            Carrier::H3(client) => client.fetch_routing(None).await?,
        };
        let digest = crate::routing::snapshot::Snapshot::decode(
            &wire,
            &self.value.descriptor().scope.inbound,
        )
        .map_err(|_| ClientError::Protocol)?
        .digest();
        self.value
            .check_time(now()?)
            .map_err(|_| ClientError::Tls)?;
        match &self.carrier {
            Carrier::H2(client) => client
                .open(target, port, digest)
                .await
                .map(FixtureTunnel::H2),
            Carrier::H3(client) => client
                .open(target, port, digest)
                .await
                .map(|tunnel| FixtureTunnel::H3(Box::new(tunnel))),
        }
    }

    /// A received document is never automatically trusted or applied.
    /// The durable Store checks signature, scope, current key, revision,
    /// expiry and local mode restrictions before atomic replacement.
    pub async fn refresh(
        &self,
        store: &descriptor::Store,
    ) -> Result<descriptor::Change, ClientError> {
        self.value
            .check_time(now()?)
            .map_err(|_| ClientError::Tls)?;
        let raw = match &self.carrier {
            Carrier::H2(client) => client.fetch_identity_descriptor().await?,
            Carrier::H3(client) => client.fetch_identity_descriptor().await?,
        };
        let timestamp = now()?;
        store
            .update_matching(&raw, &self.value, timestamp)
            .map_err(|_| ClientError::Tls)
    }
}

/// Persistent trust-backed application-plane client for controlled loopback
/// fixtures. Re-read the verified store before every new logical operation.
/// A new signed revision (or explicitly promoted signer) replaces the
/// carrier/pool as one generation; outstanding tunnels own their leases.
#[cfg(any(feature = "client-runtime", test))]
pub struct ManagedFixtureClient {
    remote: SocketAddr,
    branch: Branch,
    token: zeroize::Zeroizing<String>,
    store: descriptor::Store,
    current: tokio::sync::Mutex<Option<Arc<FixtureClient>>>,
}

#[cfg(any(feature = "client-runtime", test))]
impl ManagedFixtureClient {
    pub fn new(
        remote: SocketAddr,
        branch: Branch,
        token: &str,
        store: descriptor::Store,
    ) -> Result<Self, ClientError> {
        if !remote.ip().is_loopback() {
            return Err(ClientError::Configuration);
        }
        let value = store.load(now()?).map_err(|_| ClientError::Tls)?;
        let first = Self::build(remote, token, value, branch)?;
        Ok(Self {
            remote,
            branch,
            token: zeroize::Zeroizing::new(token.to_owned()),
            store,
            current: tokio::sync::Mutex::new(Some(Arc::new(first))),
        })
    }

    fn build(
        remote: SocketAddr,
        token: &str,
        value: Verified,
        branch: Branch,
    ) -> Result<FixtureClient, ClientError> {
        let mut client = FixtureClient::new(remote, token, value, branch)?;
        client.carrier = match client.carrier {
            Carrier::H2(h2) => Carrier::H2(Box::new((*h2).with_connection_pool())),
            Carrier::H3(h3) => Carrier::H3(Box::new((*h3).with_connection_pool())),
        };
        Ok(client)
    }

    async fn generation(&self) -> Result<Arc<FixtureClient>, ClientError> {
        let mut slot = self.current.lock().await;
        let value = self.store.load(now()?).map_err(|_| ClientError::Tls)?;
        if let Some(previous) = slot.as_ref() {
            let old = &previous.value;
            if old.descriptor().scope != value.descriptor().scope
                || value.descriptor().revision < old.descriptor().revision
            {
                return Err(ClientError::Tls);
            }
            if old.signer() == value.signer() {
                if old.compare(&value).map_err(|_| ClientError::Tls)?
                    == descriptor::Change::Unchanged
                {
                    return Ok(previous.clone());
                }
            } else if value.descriptor().revision <= old.descriptor().revision {
                return Err(ClientError::Tls);
            }
        }
        // No fallback to the previous carrier on policy, key, expiry or
        // construction errors. A separately promoted signer must already be
        // authenticated by the full persisted Store history.
        let next = Arc::new(Self::build(self.remote, &self.token, value, self.branch)?);
        *slot = Some(next.clone());
        Ok(next)
    }

    pub async fn revision(&self) -> Result<u64, ClientError> {
        Ok(self.generation().await?.value.descriptor().revision)
    }

    pub async fn open(&self, target: Address, port: u16) -> Result<FixtureTunnel, ClientError> {
        self.generation().await?.open(target, port).await
    }

    pub async fn refresh(&self) -> Result<descriptor::Change, ClientError> {
        let current = self.generation().await?;
        let change = current.refresh(&self.store).await?;
        // Rebuild before any subsequent new connection. If another local
        // operation superseded the update, the latest verified Store wins.
        self.generation().await?;
        Ok(change)
    }
}

#[cfg(all(
    test,
    feature = "server-runtime",
    any(target_os = "linux", all(windows, target_arch = "x86_64"))
))]
mod migration_tests {
    use super::*;
    use crate::{
        config::{Transport, XhttpMode},
        descriptor::{Descriptor, Padding, Reference, Rotation, Scope, SecurityMode},
        routing::carrier_socket::{self, migration_fixture::Owner},
    };
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use sha2::{Digest, Sha256};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn admitted_identity_h3_migration_preserves_existing_authorized_streams() {
        tokio::time::timeout(Duration::from_secs(20), async {
            // Reserve UDP first to avoid Windows UDP-only exclusion ranges.
            let mut rejected = Vec::new();
            let tcp = loop {
                assert!(rejected.len() < 256);
                let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                match TcpListener::bind(udp.local_addr().unwrap()).await {
                    Ok(tcp) => break tcp,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
                        ) =>
                    {
                        rejected.push(udp)
                    }
                    Err(error) => panic!("fixture bind: {error}"),
                }
            };
            drop(rejected);
            let remote = tcp.local_addr().unwrap();
            let scope = Scope {
                inbound: "edge".into(),
                endpoint: remote.to_string(),
            };
            let identity = Identity::generate(scope.clone()).unwrap();
            let now = crate::reference_health::unix_now().unwrap();
            let descriptor = Descriptor {
                schema_version: 1,
                wire_version: 1,
                security_mode: SecurityMode::SmartReality,
                revision: 1,
                not_before: now.saturating_sub(1),
                not_after: now + 600,
                active_reference: 0,
                h3: true,
                stream_one: true,
                stream_up: true,
                path_prefix: "/v1/fixture-prefix".into(),
                next_identity: None,
                scope,
                padding: Padding {
                    header_min: 0,
                    header_max: 128,
                    frame_min: 0,
                    frame_max: 512,
                },
                rotation: Rotation {
                    lifetime_min_s: 60,
                    lifetime_max_s: 60,
                    volume_min_bytes: 1024 * 1024,
                    volume_max_bytes: 1024 * 1024,
                },
                references: vec![Reference {
                    server_name: "reference.example.org".into(),
                    port: 443,
                    h3: true,
                }],
            };
            let signed = identity.sign_descriptor(&descriptor).unwrap();
            let token = [42u8; 32];
            let inbound = Inbound {
                id: "edge".into(),
                path_prefix: Some("/v1/theia-example".into()),
                security_mode: Default::default(),
                reality: None,
                allowed_user_ids: vec!["allowed".into()],
                quic_listen: remote.to_string(),
                h2_listen: remote.to_string(),
                server_name: "localhost".into(),
                tls_cert: "unused".into(),
                tls_key: "unused".into(),
            };
            let users = [User {
                id: "allowed".into(),
                token_sha256: format!("{:x}", Sha256::digest(token)),
                disabled: false,
            }];
            let policy = ServerPolicy {
                routing: None,
                allow_private_ips: true,
                max_connections_per_user: 8,
                max_connections_total: 8,
                connect_timeout_ms: 1500,
            };
            let secret = Arc::new(crate::reality_admission::Secret::generate().unwrap());
            let replay = Arc::new(
                crate::reality_admission::ReplayGuard::new(65536, now.saturating_sub(121)).unwrap(),
            );
            let server = PreparedFixture::new_admitted(
                tcp,
                &identity,
                &signed,
                &inbound,
                &users,
                &policy,
                (secret.clone(), replay),
            )
            .unwrap();
            let mut tasks = JoinSet::new();
            tasks.spawn(server.serve());
            let anchor = Anchor::new(
                identity.scope().clone(),
                identity.public_key(),
                1,
                ClientPolicy {
                    transport: Transport::Auto,
                    xhttp_mode: XhttpMode::StreamOne,
                },
            )
            .unwrap();
            let verified = descriptor::verify(&signed, &anchor).unwrap();
            let client = H3Client::admitted_fixture(
                remote,
                &URL_SAFE_NO_PAD.encode(token),
                &verified,
                secret,
            )
            .unwrap()
            .with_connection_pool();
            let owner = Arc::new(Owner::default());
            let wire = carrier_socket::scope(Some(owner.clone()), client.fetch_routing(None))
                .await
                .unwrap();
            let digest = crate::routing::snapshot::Snapshot::decode(&wire, "edge")
                .unwrap()
                .digest();
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = target.local_addr().unwrap().port();
            let open = || {
                carrier_socket::scope(
                    Some(owner.clone()),
                    client.open(Address::V4([127, 0, 0, 1]), port, digest),
                )
            };
            let anchor = open().await.unwrap();
            let (mut anchor_origin, _) = target.accept().await.unwrap();
            let live = open().await.unwrap();
            assert!(anchor.shares_transport_with(&live));
            let (mut origin, _) = target.accept().await.unwrap();
            let (mut app, local) = tokio::io::duplex(128);
            let mut relays = JoinSet::new();
            relays.spawn(live.relay(local));
            let mut bytes = [0; 6];
            app.write_all(b"before").await.unwrap();
            origin.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"before");
            origin.write_all(b"return").await.unwrap();
            app.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"return");

            let before = owner.tuples.lock().unwrap().clone();
            assert_eq!(before.len(), 1);
            carrier_socket::scope(Some(owner.clone()), anchor.migrate_native())
                .await
                .unwrap();
            let after = owner.tuples.lock().unwrap().clone();
            assert_eq!(after.len(), 1);
            assert_ne!(before, after);
            app.write_all(b"after!").await.unwrap();
            origin.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"after!");
            origin.write_all(b"reply!").await.unwrap();
            app.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"reply!");
            app.shutdown().await.unwrap();
            let mut tail = Vec::new();
            origin.read_to_end(&mut tail).await.unwrap();
            assert!(tail.is_empty());
            origin.shutdown().await.unwrap();
            app.read_to_end(&mut tail).await.unwrap();
            assert!(tail.is_empty());
            assert!(relays.join_next().await.unwrap().unwrap().is_ok());

            let (mut app, local) = tokio::io::duplex(128);
            relays.spawn(anchor.relay(local));
            app.write_all(b"anchor").await.unwrap();
            anchor_origin.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"anchor");
            anchor_origin.write_all(b"return").await.unwrap();
            app.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"return");
            app.shutdown().await.unwrap();
            anchor_origin.read_to_end(&mut tail).await.unwrap();
            assert!(tail.is_empty());
            anchor_origin.shutdown().await.unwrap();
            app.read_to_end(&mut tail).await.unwrap();
            assert!(tail.is_empty());
            assert!(relays.join_next().await.unwrap().unwrap().is_ok());
        })
        .await
        .expect("bounded admitted identity H3 migration fixture");
    }
}
