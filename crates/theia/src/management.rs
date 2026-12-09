//! M4.2d: shared bounded IPC protocol over private Linux socket or Windows SID Named Pipe.
//!
//! Linux-only opt-in endpoint via THEIA_CONTROL_DIR, a private, operator-owned
//! runtime directory. No administrative TCP, token disclosure or TLS/listener mutation.
//! Windows binds only explicit current-user SID DACL, never default pipe permissions.
//! The endpoint exists only while a server process is actually serving.
use std::fmt;

#[cfg(target_os = "linux")]
use std::path::Path;

#[cfg(target_os = "linux")]
use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::PathBuf,
};
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::{sync::Arc, time::Duration};
#[cfg(all(
    feature = "server-runtime",
    any(target_os = "linux", target_os = "windows")
))]
use tokio::sync::{mpsc, oneshot};

#[cfg(any(target_os = "linux", target_os = "windows"))]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(target_os = "linux")]
use tokio::time::timeout;
#[cfg(target_os = "linux")]
use tokio::{
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    task::JoinSet,
};

#[cfg(target_os = "linux")]
const SOCKET_NAME: &str = "theia-server.sock";
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) const CLIENT_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) const MAX_COMMAND_BYTES: usize = 256;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) const MAX_RESPONSE_BYTES: u64 = 1024;
#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) const MAX_CLIENTS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManagementError {
    Unsupported,
    NotConfigured,
    UnsafeDirectory,
    UnsafeEndpoint,
    SocketUnavailable,
    Io,
    TimedOut,
    InvalidReply,
    CandidateRejected,
}

impl fmt::Display for ManagementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unsupported => "local management IPC unsupported on this platform",
            Self::NotConfigured => "THEIA_CONTROL_DIR is not configured",
            Self::UnsafeDirectory => "management runtime directory is unsafe",
            Self::UnsafeEndpoint => "management pipe name or Windows security identity is unsafe",
            Self::SocketUnavailable => "local management socket unavailable",
            Self::Io => "local management I/O failed",
            Self::TimedOut => "local management request timed out",
            Self::InvalidReply => "invalid local management response",
            Self::CandidateRejected => "candidate or expected revision rejected; query status if Apply outcome is uncertain",
        };
        f.write_str(message)
    }
}

impl std::error::Error for ManagementError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusCommand {
    ClientStatus,
    ClientLifecycle,
    ClientDisconnect {
        expected_revision: u64,
        config_sha256: [u8; 32],
        instance: [u8; 32],
    },
    ClientPreview {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
    },
    ClientApply {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
    },
    Health,
    Status,
    /// Explicitly rejected in this read-only slice. Never reload implicitly.
    Reload,
    /// Read-only preflight; does not modify config or runtime.
    CheckReload,
    /// Read-only restart readiness: validates TLS and tests fresh TCP/UDP ports.
    /// Never reserves a port, stops listeners or commits new runtime state.
    CheckRestart,
    /// Advisory last-same-port-identity recovery readiness (no PEM values).
    CheckTlsRollback,
    CheckAuthRollback,
    ApplyAuthRollback {
        expected_revision: u64,
    },
    CheckRestartRollback,
    ApplyRestartRollback {
        expected_revision: u64,
    },
    CheckRestartBound {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
    },
    /// Read-only, exact saved-file bound observation for one inbound/user.
    AccessStatus {
        inbound: [u8; 64],
        user: [u8; 64],
        saved_sha256: [u8; 32],
    },
    RealityStatus {
        id: [u8; 64],
        len: u8,
        manifest: [u8; 32],
    },
    /// Explicit one-shot CAS on the protected native management endpoint.
    ApplyTlsRollback {
        expected_revision: u64,
    },
    /// Read-only validation of a quota-only saved candidate.
    CheckQuota,
    /// Native occupancy-aware quota resize, mandatory revision/SHA CAS.
    ApplyQuotaBound {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
    },
    /// Explicit restart cutover, requires saved TOML SHA-256 and revision CAS.
    /// Only distinct new ports with unchanged quotas/roster are supported.
    ApplyRestartBound {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
        /// Fingerprint of actual CERT + PRIVATE KEY PEM content, not TOML.
        tls_sha256: [u8; 32],
    },
    /// Explicit opt-in CAS auth publication, supported only by Linux server.
    ApplyReload {
        expected_revision: u64,
    },
    /// Confirm exact saved TOML bytes, not an unrelated file on this server.
    ApplyReloadBound {
        expected_revision: u64,
        candidate_sha256: [u8; 32],
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyLifecycle {
    pub revision: u64,
    pub config_sha256: [u8; 32],
    pub instance: [u8; 32],
    /// 0 inactive, 1 preparing, 2 connected, 3 stopping, 4 recovery required.
    pub phase: u8,
    /// Both listeners are bound and admission is open.
    pub listeners_ready: bool,
    /// 0 not applied, 1 verified applied, 2 unknown / conflict.
    pub proxy_applied: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusReply {
    ClientLifecycle(ProxyLifecycle),
    /// Acknowledges admission closure, NOT completed CAS restoration.
    ClientDisconnectAccepted {
        revision: u64,
        instance: [u8; 32],
    },
    ClientRunning {
        revision: u64,
        config_sha256: [u8; 32],
        descriptor_revision: u64,
        transport: u8,
        xhttp: u8,
        fallback: bool,
        routing_revision: u64,
        routing_state: u8,
        routing_totals: Box<[u64; 38]>,
        flow_counts: Option<[u16; 4]>,
        /// 0 inactive, 1 preparing, 2 isolated lab capture, 3 recovery required.
        capture_state: u8,
    },
    ClientReady {
        revision: u64,
    },
    ClientApplied {
        revision: u64,
    },
    Healthy,
    Running {
        inbounds: usize,
    },
    RunningRevision {
        inbounds: usize,
        revision: u64,
    },
    AccessObserved {
        revision: u64,
        /// 0 missing inbound, 1 no grant/user, 2 disabled, 3 authorized for new sessions.
        state: u8,
    },
    Unsupported,
    /// Candidate passes the deliberately narrow compatibility preflight.
    Compatible,
    /// Existing authorization CAS path is sufficient; no restart is needed.
    RestartAuthorizationOnly,
    /// Some active listener bind must be reused: maintenance is required.
    RestartRequiresMaintenance,
    /// Exact existing TCP/UDP ports can rotate fully prevalidated TLS identities.
    RestartSamePortTlsReady,
    /// Valid quota-only candidate, no active connection is revoked.
    QuotaReady,
    QuotaApplied {
        revision: u64,
    },
    /// All NEW candidate ports were temporarily bound, then released.
    RestartFreshPortsBindable,
    RestartApplied {
        revision: u64,
    },
    TlsRollbackReady {
        revision: u64,
        remaining_seconds: u64,
    },
    TlsRollbackApplied {
        revision: u64,
    },
    AuthRollbackReady {
        revision: u64,
        remaining_seconds: u64,
    },
    AuthRollbackApplied {
        revision: u64,
    },
    RestartRollbackReady {
        revision: u64,
        remaining_seconds: u64,
    },
    RestartRollbackApplied {
        revision: u64,
    },
    RestartPreview {
        same_port: bool,
        material_sha256: [u8; 32],
    },
    RealityRunning {
        generation: u64,
        revision: u64,
        health_revision: u64,
        active_reference: u8,
        overlap: bool,
    },
    RealitySuspended,
    Applied {
        revision: u64,
    },
}

impl StatusCommand {
    /// The wire schema stays shared, but a product may only issue commands
    /// owned by its compiled runtime. Exhaustive matching makes a new verb
    /// choose an owner rather than silently inheriting network permission.
    pub(crate) const fn role(self) -> crate::Role {
        match self {
            Self::ClientStatus
            | Self::ClientLifecycle
            | Self::ClientDisconnect { .. }
            | Self::ClientPreview { .. }
            | Self::ClientApply { .. } => crate::Role::Client,
            Self::Health
            | Self::Status
            | Self::Reload
            | Self::CheckReload
            | Self::CheckRestart
            | Self::CheckTlsRollback
            | Self::CheckAuthRollback
            | Self::ApplyAuthRollback { .. }
            | Self::CheckRestartRollback
            | Self::ApplyRestartRollback { .. }
            | Self::CheckRestartBound { .. }
            | Self::AccessStatus { .. }
            | Self::RealityStatus { .. }
            | Self::ApplyTlsRollback { .. }
            | Self::CheckQuota
            | Self::ApplyQuotaBound { .. }
            | Self::ApplyRestartBound { .. }
            | Self::ApplyReload { .. }
            | Self::ApplyReloadBound { .. } => crate::Role::Server,
        }
    }

    pub fn reality_status(id: &str, manifest: [u8; 32]) -> Result<Self, ManagementError> {
        if !crate::config::valid_id(id) || manifest == [0; 32] {
            return Err(ManagementError::InvalidReply);
        }
        let mut bytes = [0; 64];
        bytes[..id.len()].copy_from_slice(id.as_bytes());
        Ok(Self::RealityStatus {
            id: bytes,
            len: id.len() as u8,
            manifest,
        })
    }
}

#[cfg(target_os = "linux")]
fn verify_private_dir(directory: &Path) -> Result<(), ManagementError> {
    let metadata = fs::symlink_metadata(directory).map_err(|_| ManagementError::UnsafeDirectory)?;
    // No symbolic links; private permissions and effective owner are both
    // required, independent of the operator's umask.
    if !directory.is_absolute()
        || !metadata.file_type().is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(ManagementError::UnsafeDirectory);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn endpoint_path(directory: &Path) -> Result<PathBuf, ManagementError> {
    verify_private_dir(directory)?;
    let path = directory.join(SOCKET_NAME);
    use std::os::unix::ffi::OsStrExt;
    if path.as_os_str().as_bytes().len() > 100 {
        return Err(ManagementError::UnsafeDirectory);
    }
    Ok(path)
}

/// Linux binding guard. A preexisting socket, regular file or symlink is NEVER
/// removed as a recovery heuristic. The owning server must cleanly release it.
#[cfg(target_os = "linux")]
pub struct StatusServer {
    listener: UnixListener,
    path: PathBuf,
    device: u64,
    inode: u64,
    #[cfg(feature = "server-runtime")]
    inbounds: usize,
    #[cfg(feature = "server-runtime")]
    preflight: Option<Arc<crate::reload_preflight::ReloadPreflight>>,
    #[cfg(feature = "server-runtime")]
    live: Option<Arc<crate::live_auth::LiveAuthorization>>,
    #[cfg(feature = "server-runtime")]
    runtime: Option<Arc<crate::runtime_generation::State>>,
    #[cfg(feature = "server-runtime")]
    restarts: Option<mpsc::Sender<crate::runtime_generation::RestartRequest>>,
    #[cfg(feature = "client-runtime")]
    client: Option<Arc<crate::local_proxy::ClientRuntime>>,
}

#[cfg(target_os = "linux")]
impl StatusServer {
    /// Caller must supply an existing, private 0700 directory owned by the
    /// effective user. Does not read config, touch external networks or reload.
    pub fn bind_in(directory: &Path, inbounds: usize) -> Result<Self, ManagementError> {
        if inbounds == 0 {
            return Err(ManagementError::InvalidReply);
        }
        let path = endpoint_path(directory)?;
        // bind() refuses a preexisting path instead of deleting it. It may
        // briefly create a world-accessible socket, but its parent is 0700.
        let listener = UnixListener::bind(&path).map_err(|_| ManagementError::SocketUnavailable)?;
        let metadata = fs::symlink_metadata(&path).map_err(|_| ManagementError::Io)?;
        if !metadata.file_type().is_socket() {
            return Err(ManagementError::Io);
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .map_err(|_| ManagementError::Io)?;
        Ok(Self {
            listener,
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
            #[cfg(feature = "server-runtime")]
            inbounds,
            #[cfg(feature = "server-runtime")]
            preflight: None,
            #[cfg(feature = "server-runtime")]
            live: None,
            #[cfg(feature = "server-runtime")]
            runtime: None,
            #[cfg(feature = "server-runtime")]
            restarts: None,
            #[cfg(feature = "client-runtime")]
            client: None,
        })
    }

    #[cfg(feature = "server-runtime")]
    pub(crate) fn with_preflight(
        mut self,
        preflight: Arc<crate::reload_preflight::ReloadPreflight>,
    ) -> Self {
        self.preflight = Some(preflight);
        self
    }

    /// Without both the running authorization controller and exact config
    /// preflight, Apply remains unavailable (including test-only sockets).
    #[cfg(feature = "server-runtime")]
    pub(crate) fn with_live_authorization(
        mut self,
        live: Arc<crate::live_auth::LiveAuthorization>,
    ) -> Self {
        self.live = Some(live);
        self
    }

    #[cfg(feature = "client-runtime")]
    pub(crate) fn with_client(mut self, client: Arc<crate::local_proxy::ClientRuntime>) -> Self {
        self.client = Some(client);
        self
    }
    #[cfg(feature = "server-runtime")]
    pub(crate) fn with_runtime(mut self, state: Arc<crate::runtime_generation::State>) -> Self {
        self.runtime = Some(state);
        self
    }

    #[cfg(feature = "server-runtime")]
    pub(crate) fn with_supervisor(
        mut self,
        state: Arc<crate::runtime_generation::State>,
        requests: mpsc::Sender<crate::runtime_generation::RestartRequest>,
    ) -> Self {
        self.runtime = Some(state);
        self.restarts = Some(requests);
        self
    }

    /// If the operator did not explicitly provision THEIA_CONTROL_DIR, the
    /// existing server continues without management IPC (no secret fallback).
    #[cfg(feature = "server-runtime")]
    pub fn from_environment(inbounds: usize) -> Result<Option<Self>, ManagementError> {
        let Some(directory) = std::env::var_os("THEIA_CONTROL_DIR") else {
            return Ok(None);
        };
        Self::bind_in(Path::new(&directory), inbounds).map(Some)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Owned by the actual server runtime; aborting the task closes the
    /// listener and conditionally cleans only this socket's original inode.
    pub async fn serve(self) -> Result<(), ManagementError> {
        let mut tasks = JoinSet::new();
        let concurrency = Arc::new(Semaphore::new(MAX_CLIENTS));
        loop {
            tokio::select! {
                accepted = self.listener.accept() => {
                    let (stream, _) = accepted.map_err(|_| ManagementError::Io)?;
                    if let Ok(permit) = concurrency.clone().try_acquire_owned() {
                        #[cfg(feature = "server-runtime")]
                        let inbounds = self.inbounds;
                        #[cfg(feature = "server-runtime")]
                        let preflight = self.preflight.clone();
                        #[cfg(feature = "server-runtime")]
                        let live = self.live.clone();
                        #[cfg(feature = "server-runtime")]
                        let runtime = self.runtime.clone();
                        #[cfg(feature = "server-runtime")]
                        let restarts = self.restarts.clone();
                        #[cfg(feature = "client-runtime")]
                        let client=self.client.clone();
                        tasks.spawn(async move {
                            let _permit = permit;
                            // Only the live supervisor owns generation commits.
                            #[cfg(feature = "client-runtime")]
                            if let Some(client)=client{
                                let _=timeout(CLIENT_TIMEOUT,handle_client(stream,client)).await;
                                return;
                            }
                            #[cfg(feature = "server-runtime")]
                            {
                                let _=timeout(IO_TIMEOUT,handle_internal(stream,inbounds,preflight,live,runtime,restarts)).await;
                            }
                            // No server command parser exists in the client-only build.
                            // A transport without a client owner cannot acknowledge a request.
                            #[cfg(not(feature = "server-runtime"))]
                            drop(stream);
                        });
                    }
                    // Over budget: close socket immediately, never build a
                    // queue or expose success for an unavailable service.
                }
                _ = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for StatusServer {
    fn drop(&mut self) {
        // Never unlink another process's replacement socket or regular file.
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_socket() && meta.dev() == self.device && meta.ino() == self.inode
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

#[cfg(all(
    feature = "server-runtime",
    any(target_os = "linux", target_os = "windows")
))]
pub(crate) async fn handle_internal<S>(
    mut stream: S,
    mut inbounds: usize,
    mut preflight: Option<Arc<crate::reload_preflight::ReloadPreflight>>,
    mut live: Option<Arc<crate::live_auth::LiveAuthorization>>,
    runtime: Option<Arc<crate::runtime_generation::State>>,
    restarts: Option<mpsc::Sender<crate::runtime_generation::RestartRequest>>,
) -> Result<(), ManagementError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut command = Vec::with_capacity(16);
    let mut newline = false;
    for _ in 0..MAX_COMMAND_BYTES {
        let mut byte = [0u8];
        match stream.read_exact(&mut byte).await {
            Ok(_) => {
                if byte[0] == b'\n' {
                    newline = true;
                    break;
                }
                command.push(byte[0]);
            }
            Err(_) => break,
        }
    }
    // Resolve exactly one generation snapshot for this request. The CAS
    // publication is separately guarded against a concurrent restart commit.
    let observed = if let Some(runtime) = &runtime {
        let view = runtime.snapshot().map_err(|_| ManagementError::Io)?;
        inbounds = view.inbounds;
        preflight = Some(view.preflight.clone());
        live = Some(view.live.clone());
        Some(view)
    } else {
        None
    };
    let response = if !newline {
        "ERR unsupported\n".to_owned()
    } else {
        match command.as_slice() {
            b"health" => "theia-health-v1 ok\n".to_owned(),
            b"status" => {
                if let Some(live) = &live {
                    match live.revision() {
                        Ok(revision) => {
                            format!(
                                "theia-status-v2 running inbounds={inbounds} revision={revision}\n"
                            )
                        }
                        Err(_) => "ERR unsupported\n".to_owned(),
                    }
                } else {
                    format!("theia-status-v1 running inbounds={inbounds}\n")
                }
            }
            candidate
                if parse_quota_revision(candidate).is_some()
                    && runtime.as_ref().is_some_and(|r| r.has_reality_ledger()) =>
            {
                if let (Some(preflight), Some(runtime), Some(previous)) =
                    (&preflight, &runtime, &observed)
                {
                    let (expected, digest) = parse_quota_revision(candidate).expect("parsed");
                    let preflight = preflight.clone();
                    match tokio::task::spawn_blocking(move || {
                        preflight.load_quota_candidate_bound(digest)
                    })
                    .await
                    {
                        Ok(Ok(document)) => match runtime
                            .apply_reality_quota(previous, expected, &document)
                        {
                            Ok(revision) => format!("theia-quota-v1 applied revision={revision}\n"),
                            Err(_) => "theia-quota-v1 rejected\n".into(),
                        },
                        _ => "theia-quota-v1 rejected\n".into(),
                    }
                } else {
                    "ERR unsupported\n".into()
                }
            }
            candidate
                if parse_restart_revision(candidate).is_some()
                    || parse_quota_revision(candidate).is_some() =>
            {
                if let (Some(preflight), Some(runtime), Some(previous), Some(restarts)) =
                    (&preflight, &runtime, &observed, &restarts)
                {
                    let (expected, sha256, kind, tls_pin) =
                        if let Some((revision, digest)) = parse_quota_revision(candidate) {
                            (
                                revision,
                                digest,
                                crate::runtime_generation::ChangeKind::Quota,
                                None,
                            )
                        } else {
                            let (revision, digest, tls_digest) =
                                parse_restart_revision(candidate).expect("already parsed");
                            (
                                revision,
                                digest,
                                crate::runtime_generation::ChangeKind::Restart,
                                Some(tls_digest),
                            )
                        };
                    let verb = if kind == crate::runtime_generation::ChangeKind::Quota {
                        "theia-quota-v1"
                    } else {
                        "theia-restart-v1"
                    };
                    // A timed-out worker may finish a bounded filesystem read
                    // but can NEVER commit a cancelled management operation.
                    let preflight = Arc::clone(preflight);
                    let candidate = tokio::task::spawn_blocking(move || {
                        if kind == crate::runtime_generation::ChangeKind::Quota {
                            let document = preflight.load_quota_candidate_bound(sha256)?;
                            Ok((document, None))
                        } else {
                            let document = preflight.load_restart_candidate_bound(sha256)?;
                            // Capture and validate each PEM exactly once.
                            // No subsequent supervisor disk reads are allowed.
                            let material =
                                crate::server::CapturedTls::capture(&document).map_err(|_| {
                                    crate::restart_guard::RestartError::InvalidTlsIdentity
                                })?;
                            if !material.matches(&tls_pin.expect("restart must pin PEM")) {
                                return Err(crate::restart_guard::RestartError::InvalidTlsIdentity);
                            }
                            Ok((document, Some(material)))
                        }
                    })
                    .await;
                    match candidate {
                        Ok(Ok((candidate, material)))
                            if runtime.still_current(previous, expected) =>
                        {
                            let (complete, result) = oneshot::channel();
                            let request = crate::runtime_generation::RestartRequest {
                                kind,
                                previous: Arc::clone(previous),
                                expected_revision: expected,
                                candidate,
                                material,
                                complete,
                            };
                            if restarts.try_send(request).is_err() {
                                format!("{verb} rejected\n")
                            } else {
                                match result.await {
                                    Ok(Ok(revision)) => {
                                        format!("{verb} applied revision={revision}\n")
                                    }
                                    _ => format!("{verb} rejected\n"),
                                }
                            }
                        }
                        _ => format!("{verb} rejected\n"),
                    }
                } else {
                    "ERR unsupported\n".to_owned()
                }
            }
            candidate if parse_restart_preview(candidate).is_some() => {
                if let (Some(runtime), Some(previous), Some(preflight)) =
                    (&runtime, &observed, &preflight)
                {
                    let (expected, digest) = parse_restart_preview(candidate).expect("parsed");
                    let preflight = preflight.clone();
                    let result = tokio::task::spawn_blocking(move || {
                        preflight.preview_restart_bound(digest)
                    })
                    .await;
                    match result {
                        Ok(Ok((same_port, material)))
                            if runtime.still_current(previous, expected) =>
                        {
                            let hex = material
                                .iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<String>();
                            let mode = if same_port { "same-port" } else { "fresh" };
                            format!("theia-restart-preview-v1 {mode} sha256={hex}\n")
                        }
                        _ => "theia-restart-preview-v1 rejected\n".into(),
                    }
                } else {
                    "ERR unsupported\n".into()
                }
            }
            b"restart-rollback-check" => {
                match runtime.as_ref().and_then(|r| r.restart_rollback_status()) {
                    Some((revision, seconds)) => format!(
                        "theia-restart-rollback-v1 ready revision={revision} seconds={seconds}\n"
                    ),
                    None => "theia-restart-rollback-v1 unavailable\n".into(),
                }
            }
            candidate if parse_restart_rollback(candidate).is_some() => {
                if let (Some(runtime), Some(previous), Some(restarts)) =
                    (&runtime, &observed, &restarts)
                {
                    let expected = parse_restart_rollback(candidate).expect("parsed");
                    if runtime.still_current(previous, expected)
                        && runtime.restart_rollback_status().map(|(r, _)| r) == Some(expected)
                    {
                        let (complete, response) = oneshot::channel();
                        let request = crate::runtime_generation::RestartRequest {
                            kind: crate::runtime_generation::ChangeKind::StructuralRollback,
                            previous: previous.clone(),
                            expected_revision: expected,
                            candidate: previous.document.as_ref().clone(),
                            material: None,
                            complete,
                        };
                        if restarts.try_send(request).is_ok() {
                            match response.await {
                                Ok(Ok(revision)) => format!(
                                    "theia-restart-rollback-v1 applied revision={revision}\n"
                                ),
                                _ => "theia-restart-rollback-v1 rejected\n".into(),
                            }
                        } else {
                            "theia-restart-rollback-v1 rejected\n".into()
                        }
                    } else {
                        "theia-restart-rollback-v1 rejected\n".into()
                    }
                } else {
                    "ERR unsupported\n".into()
                }
            }
            candidate if parse_access_status(candidate).is_some() => {
                let (inbound, user, digest) = parse_access_status(candidate).expect("parsed");
                if let (Some(preflight), Some(live)) = (&preflight, &live) {
                    let preflight = preflight.clone();
                    match tokio::task::spawn_blocking(move || preflight.matches_saved_bytes(digest))
                        .await
                    {
                        Ok(true) => match live.access_observation(inbound, user) {
                            Ok((revision, state)) => {
                                format!("theia-access-v1 revision={revision} state={state}\n")
                            }
                            Err(_) => "ERR unsupported\n".into(),
                        },
                        _ => "ERR unsupported\n".into(),
                    }
                } else {
                    "ERR unsupported\n".into()
                }
            }
            candidate if parse_reality_status(candidate).is_some() => {
                let (id, manifest) = parse_reality_status(candidate).expect("parsed");
                match runtime
                    .as_ref()
                    .and_then(|state| state.reality_status(id, manifest))
                {
                    Some(Some(s)) => format!(
                        "theia-reality-v1 g={} r={} h={} a={} o={}\n",
                        s.generation,
                        s.revision,
                        s.health_revision,
                        s.active_reference,
                        u8::from(s.overlap)
                    ),
                    Some(None) => "theia-reality-v1 suspended\n".into(),
                    None => "ERR unsupported\n".into(),
                }
            }
            b"auth-rollback-check" => {
                if let Some(runtime) = &runtime {
                    match runtime.auth_rollback_status() {
                        Some((revision, seconds)) => format!(
                            "theia-auth-rollback-v1 ready revision={revision} seconds={seconds}\n"
                        ),
                        None => "theia-auth-rollback-v1 unavailable\n".to_owned(),
                    }
                } else {
                    "ERR unsupported\n".to_owned()
                }
            }
            candidate if parse_auth_rollback_revision(candidate).is_some() => {
                if let (Some(runtime), Some(previous)) = (&runtime, &observed) {
                    let expected = parse_auth_rollback_revision(candidate).expect("parsed");
                    if let Some(document) = runtime.auth_rollback_candidate(previous, expected) {
                        let preflight = previous.preflight.clone();
                        let checked = document.clone();
                        let managed = runtime.has_reality_ledger();
                        let valid = tokio::task::spawn_blocking(move || {
                            if managed {
                                preflight.validate_managed_candidate(checked.as_ref().clone())
                            } else {
                                preflight.validate_candidate(checked.as_ref().clone())
                            }
                        })
                        .await;
                        if matches!(valid, Ok(Ok(_))) {
                            match runtime.rollback_auth(previous, &document, expected) {
                                Ok(revision) => {
                                    format!("theia-auth-rollback-v1 applied revision={revision}\n")
                                }
                                Err(_) => "theia-auth-rollback-v1 rejected\n".to_owned(),
                            }
                        } else {
                            "theia-auth-rollback-v1 rejected\n".to_owned()
                        }
                    } else {
                        "theia-auth-rollback-v1 rejected\n".to_owned()
                    }
                } else {
                    "ERR unsupported\n".to_owned()
                }
            }
            b"tls-rollback-check" => {
                if let Some(runtime) = &runtime {
                    match runtime.rollback_status() {
                        Some((revision, seconds)) => format!(
                            "theia-tls-rollback-v1 ready revision={revision} seconds={seconds}\n"
                        ),
                        None => "theia-tls-rollback-v1 unavailable\n".to_owned(),
                    }
                } else {
                    "ERR unsupported\n".to_owned()
                }
            }
            candidate if parse_tls_rollback_revision(candidate).is_some() => {
                if let (Some(runtime), Some(previous), Some(restarts)) =
                    (&runtime, &observed, &restarts)
                {
                    let expected = parse_tls_rollback_revision(candidate)
                        .expect("validated rollback revision");
                    if runtime.still_current(previous, expected)
                        && runtime.rollback_status().map(|(revision, _)| revision) == Some(expected)
                    {
                        let (complete, response) = oneshot::channel();
                        let request = crate::runtime_generation::RestartRequest {
                            kind: crate::runtime_generation::ChangeKind::Rollback,
                            previous: Arc::clone(previous),
                            expected_revision: expected,
                            candidate: previous.document.as_ref().clone(),
                            material: None,
                            complete,
                        };
                        if restarts.try_send(request).is_err() {
                            "theia-tls-rollback-v1 rejected\n".to_owned()
                        } else {
                            match response.await {
                                Ok(Ok(revision)) => {
                                    format!("theia-tls-rollback-v1 applied revision={revision}\n")
                                }
                                _ => "theia-tls-rollback-v1 rejected\n".to_owned(),
                            }
                        }
                    } else {
                        "theia-tls-rollback-v1 rejected\n".to_owned()
                    }
                } else {
                    "ERR unsupported\n".to_owned()
                }
            }
            b"check-quota" => {
                if let Some(preflight) = preflight {
                    match tokio::task::spawn_blocking(move || preflight.check_quota_file()).await {
                        Ok(Ok(())) => "theia-quota-v1 ready\n".to_owned(),
                        _ => "theia-quota-v1 rejected\n".to_owned(),
                    }
                } else {
                    "ERR unsupported\n".to_owned()
                }
            }
            b"check-restart" => {
                if let Some(preflight) = preflight {
                    // Blocking disk/PEM verification and transient native
                    // binds are read-only with respect to the running server.
                    // A worker completing AFTER IPC timeout still cannot
                    // swap the runtime, publish authorization or terminate it.
                    match tokio::task::spawn_blocking(move || preflight.check_restart_file()).await
                    {
                        Ok(Ok(crate::restart_guard::RestartVerdict::AuthorizationOnly)) => {
                            "theia-restart-v1 auth-only\n".to_owned()
                        }
                        Ok(Ok(crate::restart_guard::RestartVerdict::SamePortTlsReady)) => {
                            "theia-restart-v1 same-port-tls\n".to_owned()
                        }
                        Ok(Ok(crate::restart_guard::RestartVerdict::RequiresMaintenance)) => {
                            "theia-restart-v1 maintenance\n".to_owned()
                        }
                        Ok(Ok(crate::restart_guard::RestartVerdict::FreshPortsBindable)) => {
                            "theia-restart-v1 ports-bindable\n".to_owned()
                        }
                        _ => "theia-restart-v1 rejected\n".to_owned(),
                    }
                } else {
                    "ERR unsupported\n".to_owned()
                }
            }
            b"check-reload" => {
                if let Some(preflight) = preflight {
                    // 1 MiB bounded config + PEM reads belong on a worker.
                    // A timed-out worker can NEVER apply, only return a verdict.
                    let managed = runtime.as_ref().is_some_and(|r| r.has_reality_ledger());
                    match tokio::task::spawn_blocking(move || {
                        if managed {
                            preflight.check_managed_file()
                        } else {
                            preflight.check_file()
                        }
                    })
                    .await
                    {
                        Ok(Ok(())) => "theia-check-v1 compatible\n".to_owned(),
                        _ => "theia-check-v1 rejected\n".to_owned(),
                    }
                } else {
                    "ERR unsupported\n".to_owned()
                }
            }
            candidate if parse_bound_revision(candidate).is_some() => {
                if let (Some(preflight), Some(live)) = (preflight, live) {
                    let (expected, sha256) =
                        parse_bound_revision(candidate).expect("already parsed");
                    // Worker is read-only even after IPC cancellation.
                    // The exact same validated bytes are committed only from
                    // the live async task under CAS, never by the worker.
                    let managed = runtime.as_ref().is_some_and(|r| r.has_reality_ledger());
                    match tokio::task::spawn_blocking(move || {
                        if managed {
                            preflight.load_managed_candidate_bound(sha256)
                        } else {
                            preflight.load_candidate_bound(sha256)
                        }
                    })
                    .await
                    {
                        Ok(Ok(candidate)) => {
                            let result =
                                if let (Some(runtime), Some(previous)) = (&runtime, &observed) {
                                    runtime.apply_auth(previous, &candidate, expected)
                                } else {
                                    live.stage(&candidate, expected)
                                        .and_then(|stage| live.publish(stage))
                                };
                            match result {
                                Ok(revision) => {
                                    format!("theia-apply-v1 applied revision={revision}\n")
                                }
                                Err(_) => "theia-apply-v1 rejected\n".to_owned(),
                            }
                        }
                        _ => "theia-apply-v1 rejected\n".to_owned(),
                    }
                } else {
                    "ERR unsupported\n".to_owned()
                }
            }
            candidate if parse_apply_revision(candidate).is_some() => {
                if observed.as_ref().is_some_and(|view| {
                    view.document
                        .server
                        .inbounds
                        .iter()
                        .any(|i| i.reality.is_some())
                }) {
                    "theia-apply-v1 rejected\n".to_owned()
                } else if let (Some(preflight), Some(live)) = (preflight, live) {
                    let expected = parse_apply_revision(candidate).expect("already parsed");
                    // The blocking worker can finish after a timeout, but it
                    // NEVER commits. Only this still-live task may stage/CAS
                    // publish the exact document that was just validated.
                    match tokio::task::spawn_blocking(move || preflight.load_candidate()).await {
                        Ok(Ok(candidate)) => {
                            let result =
                                if let (Some(runtime), Some(previous)) = (&runtime, &observed) {
                                    runtime.apply_auth(previous, &candidate, expected)
                                } else {
                                    live.stage(&candidate, expected)
                                        .and_then(|stage| live.publish(stage))
                                };
                            match result {
                                Ok(revision) => {
                                    format!("theia-apply-v1 applied revision={revision}\n")
                                }
                                Err(_) => "theia-apply-v1 rejected\n".to_owned(),
                            }
                        }
                        _ => "theia-apply-v1 rejected\n".to_owned(),
                    }
                } else {
                    "ERR unsupported\n".to_owned()
                }
            }
            _ => "ERR unsupported\n".to_owned(),
        }
    };
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(|_| ManagementError::Io)?;
    stream.shutdown().await.map_err(|_| ManagementError::Io)
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn positive_decimal(value: &str) -> Option<u64> {
    if value.is_empty()
        || value.starts_with('0')
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn parse_apply_revision(command: &[u8]) -> Option<u64> {
    let raw = command.strip_prefix(b"apply-reload rev=")?;
    positive_decimal(std::str::from_utf8(raw).ok()?)
}

/// Canonical lowercase hex only; no ambiguity or relaxed delimiters.
#[cfg(any(target_os = "linux", target_os = "windows"))]
fn decode_digest(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut digest = [0u8; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&raw[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(digest)
}

#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn parse_bound_revision(command: &[u8]) -> Option<(u64, [u8; 32])> {
    parse_bound_command(command, b"apply-reload rev=")
}

#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn parse_restart_revision(command: &[u8]) -> Option<(u64, [u8; 32], [u8; 32])> {
    let raw = std::str::from_utf8(command.strip_prefix(b"restart-apply rev=")?).ok()?;
    let (revision, hashes) = raw.split_once(" sha256=")?;
    let (document, tls) = hashes.split_once(" tls-sha256=")?;
    Some((
        positive_decimal(revision)?,
        decode_digest(document)?,
        decode_digest(tls)?,
    ))
}

#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn parse_restart_preview(command: &[u8]) -> Option<(u64, [u8; 32])> {
    parse_bound_command(command, b"restart-preview rev=")
}
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn parse_restart_rollback(command: &[u8]) -> Option<u64> {
    positive_decimal(
        std::str::from_utf8(command.strip_prefix(b"restart-rollback-apply rev=")?).ok()?,
    )
}
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn parse_access_status(command: &[u8]) -> Option<(&str, &str, [u8; 32])> {
    let raw = std::str::from_utf8(command.strip_prefix(b"access-status inbound=")?).ok()?;
    let (inbound, tail) = raw.split_once(" user=")?;
    let (user, digest) = tail.split_once(" sha256=")?;
    if !crate::config::valid_id(inbound) || !crate::config::valid_id(user) {
        return None;
    }
    Some((inbound, user, decode_digest(digest)?))
}

#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn access_id(bytes: &[u8; 64]) -> Option<&str> {
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    if bytes[len..].iter().any(|&b| b != 0) {
        return None;
    }
    let id = std::str::from_utf8(&bytes[..len]).ok()?;
    crate::config::valid_id(id).then_some(id)
}

#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn parse_reality_status(command: &[u8]) -> Option<(&str, [u8; 32])> {
    let raw = std::str::from_utf8(command.strip_prefix(b"reality-status id=")?).ok()?;
    let (id, digest) = raw.split_once(" manifest=")?;
    if !crate::config::valid_id(id) {
        return None;
    }
    Some((id, decode_digest(digest)?))
}

#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn parse_auth_rollback_revision(command: &[u8]) -> Option<u64> {
    positive_decimal(std::str::from_utf8(command.strip_prefix(b"auth-rollback-apply rev=")?).ok()?)
}

#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn parse_tls_rollback_revision(command: &[u8]) -> Option<u64> {
    let raw = std::str::from_utf8(command.strip_prefix(b"tls-rollback-apply rev=")?).ok()?;
    positive_decimal(raw)
}

#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn parse_quota_revision(command: &[u8]) -> Option<(u64, [u8; 32])> {
    parse_bound_command(command, b"quota-apply rev=")
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn parse_bound_command(command: &[u8], prefix: &[u8]) -> Option<(u64, [u8; 32])> {
    let rest = std::str::from_utf8(command.strip_prefix(prefix)?).ok()?;
    let (revision, digest) = rest.split_once(" sha256=")?;
    Some((positive_decimal(revision)?, decode_digest(digest)?))
}

#[cfg(all(
    any(feature = "client-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn encode_client_hex(value: [u8; 32]) -> String {
    value.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(any(
    all(windows, feature = "client-runtime"),
    all(test, any(windows, target_os = "linux"))
))]
fn parse_disconnect(command: &[u8]) -> Option<(u64, [u8; 32], [u8; 32])> {
    let line = std::str::from_utf8(command.strip_prefix(b"client-disconnect rev=")?).ok()?;
    let (revision, tail) = line.split_once(" sha256=")?;
    let (digest, instance) = tail.split_once(" instance=")?;
    Some((
        positive_decimal(revision)?,
        decode_digest(digest)?,
        decode_digest(instance)?,
    ))
}

#[cfg(all(
    feature = "client-runtime",
    any(target_os = "linux", target_os = "windows")
))]
pub(crate) async fn handle_client<S>(
    mut stream: S,
    client: Arc<crate::local_proxy::ClientRuntime>,
) -> Result<(), ManagementError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut command = Vec::new();
    let mut newline = false;
    for _ in 0..MAX_COMMAND_BYTES {
        let mut byte = [0u8; 1];
        if stream.read_exact(&mut byte).await.is_err() {
            break;
        }
        if byte[0] == b'\n' {
            newline = true;
            break;
        }
        command.push(byte[0]);
    }
    #[cfg(windows)]
    let mut disconnect_accepted = false;
    let response = if !newline {
        "ERR unsupported\n".into()
    } else if command == b"client-status" {
        let (
            revision,
            digest,
            descriptor,
            transport,
            xhttp,
            fallback,
            (routing_revision, routing_state),
            totals,
            flow_counts,
            capture_state,
        ) = client.status().await;
        let flows = flow_counts.map_or_else(
            || "unknown".to_owned(),
            |counts| counts.map(|n| n.to_string()).join(","),
        );
        let totals = totals
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let hex = digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        format!(
            "theia-client-v1 r={revision} sha256={hex} d={descriptor} t={transport} x={xhttp} f={} rr={routing_revision} rs={routing_state} rt={totals} fs={flows} cap={capture_state}\n",
            u8::from(fallback)
        )
    } else if command == b"client-lifecycle" {
        #[cfg(windows)]
        {
            match client.proxy_lifecycle() {
                Some(view) => format!(
                    "theia-client-v1 lifecycle r={} sha256={} instance={} phase={} listeners={} applied={}\n",
                    view.revision, encode_client_hex(view.config_sha256), encode_client_hex(view.instance),
                    view.phase, u8::from(view.listeners_ready), view.proxy_applied
                ),
                None => "ERR unsupported\n".into(),
            }
        }
        #[cfg(not(windows))]
        {
            "ERR unsupported\n".into()
        }
    } else if command.starts_with(b"client-disconnect ") {
        #[cfg(windows)]
        {
            match parse_disconnect(&command) {
                Some((revision, digest, instance))
                    if client
                        .request_disconnect_bound(revision, digest, instance)
                        .is_ok() =>
                {
                    disconnect_accepted = true;
                    format!(
                        "theia-client-v1 disconnect-accepted r={revision} instance={}\n",
                        encode_client_hex(instance)
                    )
                }
                _ => "theia-client-v1 rejected\n".into(),
            }
        }
        #[cfg(not(windows))]
        {
            "ERR unsupported\n".into()
        }
    } else {
        let candidate = parse_bound_command(&command, b"client-preview rev=")
            .map(|(r, d)| (r, d, false))
            .or_else(|| {
                parse_bound_command(&command, b"client-apply rev=").map(|(r, d)| (r, d, true))
            });
        match candidate {
            Some((r, d, apply)) => match client.change(r, d, apply).await {
                Ok(revision) => format!(
                    "theia-client-v1 {} r={revision}\n",
                    if apply { "applied" } else { "ready" }
                ),
                Err(_) => "theia-client-v1 rejected\n".into(),
            },
            None => "ERR unsupported\n".into(),
        }
    };
    let written = async {
        stream
            .write_all(response.as_bytes())
            .await
            .map_err(|_| ManagementError::Io)?;
        stream.shutdown().await.map_err(|_| ManagementError::Io)
    }
    .await;
    #[cfg(windows)]
    if disconnect_accepted {
        client.mark_disconnect_reply_done();
    }
    written
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
pub(crate) async fn exchange<S>(
    stream: S,
    command: StatusCommand,
) -> Result<StatusReply, ManagementError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !command.role().compiled() {
        return Err(ManagementError::Unsupported);
    }
    exchange_wire(stream, command).await
}

// The common transport only owns bounded I/O. Role codecs are compiled
// independently; test builds retain both for the independent wire fixtures.
#[cfg(any(target_os = "linux", target_os = "windows"))]
async fn exchange_wire<S>(
    mut stream: S,
    command: StatusCommand,
) -> Result<StatusReply, ManagementError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = match command.role() {
        #[cfg(any(feature = "client-runtime", test))]
        crate::Role::Client => encode_client_request(command)?,
        #[cfg(any(feature = "server-runtime", test))]
        crate::Role::Server => encode_server_request(command)?,
        #[cfg(not(any(feature = "client-runtime", test)))]
        crate::Role::Client => return Err(ManagementError::Unsupported),
        #[cfg(not(any(feature = "server-runtime", test)))]
        crate::Role::Server => return Err(ManagementError::Unsupported),
    };
    stream
        .write_all(&request)
        .await
        .map_err(|_| ManagementError::Io)?;
    let mut reply = Vec::new();
    stream
        .take(MAX_RESPONSE_BYTES + 1)
        .read_to_end(&mut reply)
        .await
        .map_err(|_| ManagementError::Io)?;
    if reply.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(ManagementError::InvalidReply);
    }
    match command.role() {
        #[cfg(any(feature = "client-runtime", test))]
        crate::Role::Client => decode_client_reply(command, &reply),
        #[cfg(any(feature = "server-runtime", test))]
        crate::Role::Server => decode_server_reply(command, &reply),
        #[cfg(not(any(feature = "client-runtime", test)))]
        crate::Role::Client => Err(ManagementError::Unsupported),
        #[cfg(not(any(feature = "server-runtime", test)))]
        crate::Role::Server => Err(ManagementError::Unsupported),
    }
}

#[cfg(all(
    any(feature = "client-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn encode_client_request(command: StatusCommand) -> Result<Vec<u8>, ManagementError> {
    Ok(match command {
        StatusCommand::ClientStatus => b"client-status\n".to_vec(),
        StatusCommand::ClientLifecycle => b"client-lifecycle\n".to_vec(),
        StatusCommand::ClientDisconnect {
            expected_revision,
            config_sha256,
            instance,
        } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            format!(
                "client-disconnect rev={expected_revision} sha256={} instance={}\n",
                encode_client_hex(config_sha256),
                encode_client_hex(instance)
            )
            .into_bytes()
        }
        StatusCommand::ClientPreview {
            expected_revision,
            candidate_sha256,
        }
        | StatusCommand::ClientApply {
            expected_revision,
            candidate_sha256,
        } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            let action = if matches!(command, StatusCommand::ClientApply { .. }) {
                "apply"
            } else {
                "preview"
            };
            let hex = candidate_sha256
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            format!("client-{action} rev={expected_revision} sha256={hex}\n").into_bytes()
        }
        _ => return Err(ManagementError::Unsupported),
    })
}

#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn encode_server_request(command: StatusCommand) -> Result<Vec<u8>, ManagementError> {
    Ok(match command {
        StatusCommand::Health => b"health\n".to_vec(),
        StatusCommand::Status => b"status\n".to_vec(),
        StatusCommand::Reload => b"reload\n".to_vec(),
        StatusCommand::CheckReload => b"check-reload\n".to_vec(),
        StatusCommand::CheckRestart => b"check-restart\n".to_vec(),
        StatusCommand::CheckRestartBound {
            expected_revision,
            candidate_sha256,
        } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            let digest = candidate_sha256
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            format!("restart-preview rev={expected_revision} sha256={digest}\n").into_bytes()
        }
        StatusCommand::CheckRestartRollback => b"restart-rollback-check\n".to_vec(),
        StatusCommand::ApplyRestartRollback { expected_revision } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            format!("restart-rollback-apply rev={expected_revision}\n").into_bytes()
        }
        StatusCommand::AccessStatus {
            inbound,
            user,
            saved_sha256,
        } => {
            let inbound = access_id(&inbound).ok_or(ManagementError::InvalidReply)?;
            let user = access_id(&user).ok_or(ManagementError::InvalidReply)?;
            let digest: String = saved_sha256.iter().map(|b| format!("{b:02x}")).collect();
            format!("access-status inbound={inbound} user={user} sha256={digest}\n").into_bytes()
        }
        StatusCommand::RealityStatus { id, len, manifest } => {
            let raw = id
                .get(..usize::from(len))
                .ok_or(ManagementError::InvalidReply)?;
            let name = std::str::from_utf8(raw).map_err(|_| ManagementError::InvalidReply)?;
            if !crate::config::valid_id(name) {
                return Err(ManagementError::InvalidReply);
            }
            let digest = manifest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            format!("reality-status id={name} manifest={digest}\n").into_bytes()
        }
        StatusCommand::CheckAuthRollback => b"auth-rollback-check\n".to_vec(),
        StatusCommand::ApplyAuthRollback { expected_revision } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            format!("auth-rollback-apply rev={expected_revision}\n").into_bytes()
        }
        StatusCommand::CheckTlsRollback => b"tls-rollback-check\n".to_vec(),
        StatusCommand::ApplyTlsRollback { expected_revision } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            format!("tls-rollback-apply rev={expected_revision}\n").into_bytes()
        }
        StatusCommand::CheckQuota => b"check-quota\n".to_vec(),
        StatusCommand::ApplyQuotaBound {
            expected_revision,
            candidate_sha256,
        } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            let digest = candidate_sha256
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            format!("quota-apply rev={expected_revision} sha256={digest}\n").into_bytes()
        }
        StatusCommand::ApplyRestartBound {
            expected_revision,
            candidate_sha256,
            tls_sha256,
        } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            let digest = candidate_sha256
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            let tls = tls_sha256
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            format!("restart-apply rev={expected_revision} sha256={digest} tls-sha256={tls}\n")
                .into_bytes()
        }
        StatusCommand::ApplyReload { expected_revision } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            format!("apply-reload rev={expected_revision}\n").into_bytes()
        }
        StatusCommand::ApplyReloadBound {
            expected_revision,
            candidate_sha256,
        } => {
            if expected_revision == 0 {
                return Err(ManagementError::InvalidReply);
            }
            let digest = candidate_sha256
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            format!("apply-reload rev={expected_revision} sha256={digest}\n").into_bytes()
        }
        _ => return Err(ManagementError::Unsupported),
    })
}

#[cfg(all(
    any(feature = "client-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn decode_client_reply(
    command: StatusCommand,
    reply: &[u8],
) -> Result<StatusReply, ManagementError> {
    let raw = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
    if raw == "ERR unsupported\n" {
        return Err(ManagementError::Unsupported);
    }
    if raw == "theia-client-v1 rejected\n" {
        return Err(ManagementError::CandidateRejected);
    }
    let line = raw
        .strip_prefix("theia-client-v1 ")
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or(ManagementError::InvalidReply)?;
    let parsed = (|| match command {
        StatusCommand::ClientLifecycle => {
            let mut fields = line.strip_prefix("lifecycle r=")?.split(' ');
            let revision = positive_decimal(fields.next()?)?;
            let config_sha256 = decode_digest(fields.next()?.strip_prefix("sha256=")?)?;
            let instance = decode_digest(fields.next()?.strip_prefix("instance=")?)?;
            let phase = match fields.next()?.strip_prefix("phase=")? {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                "3" => 3,
                "4" => 4,
                _ => return None,
            };
            let listeners_ready = match fields.next()?.strip_prefix("listeners=")? {
                "0" => false,
                "1" => true,
                _ => return None,
            };
            let proxy_applied = match fields.next()?.strip_prefix("applied=")? {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                _ => return None,
            };
            if fields.next().is_some()
                || (phase == 2 && (!listeners_ready || proxy_applied != 1))
                || (phase != 2 && listeners_ready)
            {
                return None;
            }
            Some(StatusReply::ClientLifecycle(ProxyLifecycle {
                revision,
                config_sha256,
                instance,
                phase,
                listeners_ready,
                proxy_applied,
            }))
        }
        StatusCommand::ClientDisconnect {
            expected_revision,
            instance,
            ..
        } => {
            let (revision, nonce) = line
                .strip_prefix("disconnect-accepted r=")?
                .split_once(" instance=")?;
            let revision = positive_decimal(revision)?;
            let nonce = decode_digest(nonce)?;
            (revision == expected_revision && nonce == instance)
                .then_some(StatusReply::ClientDisconnectAccepted { revision, instance })
        }
        StatusCommand::ClientStatus => {
            let mut fields = line.split(' ');
            let revision = positive_decimal(fields.next()?.strip_prefix("r=")?)?;
            let config_sha256 = decode_digest(fields.next()?.strip_prefix("sha256=")?)?;
            let d = fields.next()?.strip_prefix("d=")?;
            let descriptor_revision = if d == "0" { 0 } else { positive_decimal(d)? };
            let transport = match fields.next()?.strip_prefix("t=")? {
                "0" => 0,
                "2" => 2,
                "3" => 3,
                _ => return None,
            };
            let xhttp = match fields.next()?.strip_prefix("x=")? {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                _ => return None,
            };
            let fallback = match fields.next()?.strip_prefix("f=")? {
                "0" => false,
                "1" => true,
                _ => return None,
            };
            let unsigned = |raw: &str| {
                if raw == "0" {
                    Some(0)
                } else {
                    positive_decimal(raw)
                }
            };
            let routing_revision = unsigned(fields.next()?.strip_prefix("rr=")?)?;
            let routing_state = match fields.next()?.strip_prefix("rs=")? {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                "3" => 3,
                _ => return None,
            };
            if (routing_state == 1 || routing_state == 2) != (routing_revision != 0) {
                return None;
            }
            let mut counters = fields.next()?.strip_prefix("rt=")?.split(',');
            let mut routing_totals = [0; 38];
            for counter in &mut routing_totals {
                *counter = unsigned(counters.next()?)?;
            }
            let raw_flows = fields.next()?.strip_prefix("fs=")?;
            let flow_counts = if raw_flows == "unknown" {
                None
            } else {
                let mut parts = raw_flows.split(',');
                let mut counts = [0u16; 4];
                for count in &mut counts {
                    *count = u16::try_from(unsigned(parts.next()?)?).ok()?;
                }
                if parts.next().is_some()
                    || counts.iter().map(|n| usize::from(*n)).sum::<usize>()
                        > crate::routing::MAX_CLIENT_FLOWS
                {
                    return None;
                }
                Some(counts)
            };
            let capture_state = match fields.next()?.strip_prefix("cap=")? {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                "3" => 3,
                _ => return None,
            };
            if counters.next().is_some()
                || fields.next().is_some()
                || ((transport == 0) != (xhttp == 0))
            {
                return None;
            }
            Some(StatusReply::ClientRunning {
                revision,
                config_sha256,
                descriptor_revision,
                transport,
                xhttp,
                fallback,
                routing_revision,
                routing_state,
                routing_totals: Box::new(routing_totals),
                flow_counts,
                capture_state,
            })
        }
        StatusCommand::ClientPreview {
            expected_revision, ..
        } => {
            let revision = positive_decimal(line.strip_prefix("ready r=")?)?;
            (revision == expected_revision).then_some(StatusReply::ClientReady { revision })
        }
        StatusCommand::ClientApply {
            expected_revision, ..
        } => {
            let revision = positive_decimal(line.strip_prefix("applied r=")?)?;
            (Some(revision) == expected_revision.checked_add(1))
                .then_some(StatusReply::ClientApplied { revision })
        }
        _ => None,
    })();
    parsed.ok_or(ManagementError::InvalidReply)
}

#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
fn decode_server_reply(
    command: StatusCommand,
    reply: &[u8],
) -> Result<StatusReply, ManagementError> {
    if reply == b"theia-health-v1 ok\n" && command == StatusCommand::Health {
        return Ok(StatusReply::Healthy);
    }
    if reply == b"ERR unsupported\n" && command == StatusCommand::Reload {
        return Ok(StatusReply::Unsupported);
    }
    if matches!(command, StatusCommand::CheckRestartBound { .. }) {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        if let Some((mode, digest)) = text
            .strip_prefix("theia-restart-preview-v1 ")
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(|s| s.split_once(" sha256="))
        {
            let same_port = match mode {
                "same-port" => true,
                "fresh" => false,
                _ => return Err(ManagementError::InvalidReply),
            };
            return Ok(StatusReply::RestartPreview {
                same_port,
                material_sha256: decode_digest(digest).ok_or(ManagementError::InvalidReply)?,
            });
        }
        return match text {
            "theia-restart-preview-v1 rejected\n" => Err(ManagementError::CandidateRejected),
            "ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if command == StatusCommand::CheckRestartRollback {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        if let Some((revision, seconds)) = text
            .strip_prefix("theia-restart-rollback-v1 ready revision=")
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(|s| s.split_once(" seconds="))
        {
            if let (Some(revision), Some(remaining_seconds)) =
                (positive_decimal(revision), positive_decimal(seconds))
            {
                if remaining_seconds <= 300 {
                    return Ok(StatusReply::RestartRollbackReady {
                        revision,
                        remaining_seconds,
                    });
                }
            }
        }
        return match text {
            "theia-restart-rollback-v1 unavailable\n" => Err(ManagementError::CandidateRejected),
            "ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if let StatusCommand::ApplyRestartRollback { expected_revision } = command {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let applied = text
            .strip_prefix("theia-restart-rollback-v1 applied revision=")
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(positive_decimal);
        return match applied {
            Some(revision) if Some(revision) == expected_revision.checked_add(1) => {
                Ok(StatusReply::RestartRollbackApplied { revision })
            }
            _ if text == "theia-restart-rollback-v1 rejected\n" => {
                Err(ManagementError::CandidateRejected)
            }
            _ if text == "ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if matches!(command, StatusCommand::RealityStatus { .. }) {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        if text == "theia-reality-v1 suspended\n" {
            return Ok(StatusReply::RealitySuspended);
        }
        if text == "ERR unsupported\n" {
            return Err(ManagementError::Unsupported);
        }
        let parsed = (|| {
            let mut fields = text
                .strip_prefix("theia-reality-v1 ")?
                .strip_suffix('\n')?
                .split(' ');
            let generation = positive_decimal(fields.next()?.strip_prefix("g=")?)?;
            let revision = positive_decimal(fields.next()?.strip_prefix("r=")?)?;
            let health_revision = positive_decimal(fields.next()?.strip_prefix("h=")?)?;
            let active_reference = match fields.next()?.strip_prefix("a=")? {
                "0" => 0,
                "1" => 1,
                "2" => 2,
                _ => return None,
            };
            let overlap = match fields.next()?.strip_prefix("o=")? {
                "0" => false,
                "1" => true,
                _ => return None,
            };
            if fields.next().is_some() {
                return None;
            }
            Some(StatusReply::RealityRunning {
                generation,
                revision,
                health_revision,
                active_reference,
                overlap,
            })
        })();
        return parsed.ok_or(ManagementError::InvalidReply);
    }
    if command == StatusCommand::CheckAuthRollback {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        if let Some((revision, seconds)) = text
            .strip_prefix("theia-auth-rollback-v1 ready revision=")
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(|s| s.split_once(" seconds="))
        {
            if let (Some(revision), Some(remaining_seconds)) =
                (positive_decimal(revision), positive_decimal(seconds))
            {
                if remaining_seconds <= 300 {
                    return Ok(StatusReply::AuthRollbackReady {
                        revision,
                        remaining_seconds,
                    });
                }
            }
        }
        return match text {
            "theia-auth-rollback-v1 unavailable\n" => Err(ManagementError::CandidateRejected),
            "ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if let StatusCommand::ApplyAuthRollback { expected_revision } = command {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let applied = text
            .strip_prefix("theia-auth-rollback-v1 applied revision=")
            .and_then(|s| s.strip_suffix('\n'))
            .and_then(positive_decimal);
        return match applied {
            Some(revision) if Some(revision) == expected_revision.checked_add(1) => {
                Ok(StatusReply::AuthRollbackApplied { revision })
            }
            _ if text == "theia-auth-rollback-v1 rejected\n" => {
                Err(ManagementError::CandidateRejected)
            }
            _ if text == "ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if command == StatusCommand::CheckTlsRollback {
        let reply = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let info = reply
            .strip_prefix("theia-tls-rollback-v1 ready revision=")
            .and_then(|value| value.strip_suffix('\n'))
            .and_then(|value| value.split_once(" seconds="));
        if let Some((revision, seconds)) = info {
            let revision = positive_decimal(revision);
            let remaining_seconds = positive_decimal(seconds);
            if let (Some(revision), Some(remaining_seconds)) = (revision, remaining_seconds) {
                if remaining_seconds <= 300 {
                    return Ok(StatusReply::TlsRollbackReady {
                        revision,
                        remaining_seconds,
                    });
                }
            }
        }
        return match reply {
            "theia-tls-rollback-v1 unavailable\n" => Err(ManagementError::CandidateRejected),
            "ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if let StatusCommand::ApplyTlsRollback { expected_revision } = command {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let applied = text
            .strip_prefix("theia-tls-rollback-v1 applied revision=")
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(positive_decimal);
        return match applied {
            Some(revision) if Some(revision) == expected_revision.checked_add(1) => {
                Ok(StatusReply::TlsRollbackApplied { revision })
            }
            _ if reply == b"theia-tls-rollback-v1 rejected\n" => {
                Err(ManagementError::CandidateRejected)
            }
            _ if reply == b"ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if command == StatusCommand::CheckQuota {
        return match reply {
            b"theia-quota-v1 ready\n" => Ok(StatusReply::QuotaReady),
            b"theia-quota-v1 rejected\n" => Err(ManagementError::CandidateRejected),
            b"ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if let StatusCommand::ApplyQuotaBound {
        expected_revision, ..
    } = command
    {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let applied = text
            .strip_prefix("theia-quota-v1 applied revision=")
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(positive_decimal);
        return match applied {
            Some(revision) if Some(revision) == expected_revision.checked_add(1) => {
                Ok(StatusReply::QuotaApplied { revision })
            }
            _ if reply == b"theia-quota-v1 rejected\n" => Err(ManagementError::CandidateRejected),
            _ if reply == b"ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if let StatusCommand::ApplyRestartBound {
        expected_revision, ..
    } = command
    {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let applied = text
            .strip_prefix("theia-restart-v1 applied revision=")
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(positive_decimal);
        return match applied {
            Some(revision) if Some(revision) == expected_revision.checked_add(1) => {
                Ok(StatusReply::RestartApplied { revision })
            }
            _ if reply == b"theia-restart-v1 rejected\n" => Err(ManagementError::CandidateRejected),
            _ if reply == b"ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if command == StatusCommand::CheckRestart {
        return match reply {
            b"theia-restart-v1 auth-only\n" => Ok(StatusReply::RestartAuthorizationOnly),
            b"theia-restart-v1 maintenance\n" => Ok(StatusReply::RestartRequiresMaintenance),
            b"theia-restart-v1 same-port-tls\n" => Ok(StatusReply::RestartSamePortTlsReady),
            b"theia-restart-v1 ports-bindable\n" => Ok(StatusReply::RestartFreshPortsBindable),
            b"theia-restart-v1 rejected\n" => Err(ManagementError::CandidateRejected),
            b"ERR unsupported\n" => Err(ManagementError::Unsupported),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if command == StatusCommand::CheckReload {
        return match reply {
            b"theia-check-v1 compatible\n" => Ok(StatusReply::Compatible),
            b"theia-check-v1 rejected\n" => Err(ManagementError::CandidateRejected),
            _ => Err(ManagementError::InvalidReply),
        };
    }
    if let StatusCommand::ApplyReload { expected_revision }
    | StatusCommand::ApplyReloadBound {
        expected_revision, ..
    } = command
    {
        let text = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        if let Some(revision) = text
            .strip_prefix("theia-apply-v1 applied revision=")
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(positive_decimal)
        {
            if Some(revision) == expected_revision.checked_add(1) {
                return Ok(StatusReply::Applied { revision });
            }
        }
        return if reply == b"theia-apply-v1 rejected\n" {
            Err(ManagementError::CandidateRejected)
        } else if reply == b"ERR unsupported\n" {
            Err(ManagementError::Unsupported)
        } else {
            Err(ManagementError::InvalidReply)
        };
    }
    if matches!(command, StatusCommand::AccessStatus { .. }) {
        if reply == b"ERR unsupported\n" {
            return Err(ManagementError::Unsupported);
        }
        let raw = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        let (revision, state) = raw
            .strip_prefix("theia-access-v1 revision=")
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(|line| line.split_once(" state="))
            .ok_or(ManagementError::InvalidReply)?;
        let revision = positive_decimal(revision).ok_or(ManagementError::InvalidReply)?;
        let state = match state {
            "0" => 0,
            "1" => 1,
            "2" => 2,
            "3" => 3,
            _ => return Err(ManagementError::InvalidReply),
        };
        return Ok(StatusReply::AccessObserved { revision, state });
    }
    if command == StatusCommand::Status {
        let reply = std::str::from_utf8(reply).map_err(|_| ManagementError::InvalidReply)?;
        if let Some((count, revision)) = reply
            .strip_prefix("theia-status-v2 running inbounds=")
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(|line| line.split_once(" revision="))
        {
            let inbounds = positive_decimal(count).filter(|_| count.len() <= 7);
            let revision = positive_decimal(revision);
            if let (Some(inbounds), Some(revision)) = (inbounds, revision) {
                if let Ok(inbounds) = usize::try_from(inbounds) {
                    return Ok(StatusReply::RunningRevision { inbounds, revision });
                }
            }
        }
        if let Some(number) = reply
            .strip_prefix("theia-status-v1 running inbounds=")
            .and_then(|line| line.strip_suffix('\n'))
        {
            if !number.starts_with('0')
                && number.bytes().all(|byte| byte.is_ascii_digit())
                && number.len() <= 7
            {
                if let Ok(inbounds) = number.parse::<usize>() {
                    return Ok(StatusReply::Running { inbounds });
                }
            }
        }
    }
    Err(ManagementError::InvalidReply)
}

#[cfg(target_os = "linux")]
pub async fn query_in(
    directory: &Path,
    command: StatusCommand,
) -> Result<StatusReply, ManagementError> {
    if !command.role().compiled() {
        return Err(ManagementError::Unsupported);
    }
    let path = endpoint_path(directory)?;
    timeout(IO_TIMEOUT, async {
        let stream = UnixStream::connect(&path)
            .await
            .map_err(|_| ManagementError::SocketUnavailable)?;
        exchange(stream, command).await
    })
    .await
    .map_err(|_| ManagementError::TimedOut)?
}

#[cfg(all(feature = "client-runtime", target_os = "linux"))]
pub(crate) fn client_server(
    client: Arc<crate::local_proxy::ClientRuntime>,
) -> Result<Option<StatusServer>, ManagementError> {
    let Some(directory) = std::env::var_os("THEIA_CLIENT_CONTROL_DIR") else {
        return Ok(None);
    };
    StatusServer::bind_in(Path::new(&directory), 1).map(|s| Some(s.with_client(client)))
}
#[cfg(all(feature = "client-runtime", target_os = "windows"))]
pub(crate) fn client_server(
    client: Arc<crate::local_proxy::ClientRuntime>,
) -> Result<Option<crate::windows_control::WindowsServer>, ManagementError> {
    let Some(id) = std::env::var_os("THEIA_CLIENT_CONTROL_PIPE") else {
        return Ok(None);
    };
    let id = id
        .into_string()
        .map_err(|_| ManagementError::UnsafeEndpoint)?;
    crate::windows_control::WindowsServer::bind(&id, 1).map(|s| Some(s.with_client(client)))
}

pub async fn query_client_environment(
    command: StatusCommand,
) -> Result<StatusReply, ManagementError> {
    if command.role() != crate::Role::Client || !crate::Role::Client.compiled() {
        return Err(ManagementError::Unsupported);
    }
    #[cfg(target_os = "linux")]
    {
        let directory =
            std::env::var_os("THEIA_CLIENT_CONTROL_DIR").ok_or(ManagementError::NotConfigured)?;
        let path = endpoint_path(Path::new(&directory))?;
        return timeout(CLIENT_TIMEOUT, async {
            let stream = UnixStream::connect(path)
                .await
                .map_err(|_| ManagementError::SocketUnavailable)?;
            exchange(stream, command).await
        })
        .await
        .map_err(|_| ManagementError::TimedOut)?;
    }
    #[cfg(target_os = "windows")]
    {
        let id = std::env::var_os("THEIA_CLIENT_CONTROL_PIPE")
            .ok_or(ManagementError::NotConfigured)?
            .into_string()
            .map_err(|_| ManagementError::UnsafeEndpoint)?;
        return crate::windows_control::query_client_pipe(&id, command).await;
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    Err(ManagementError::Unsupported)
}

pub async fn query_environment(command: StatusCommand) -> Result<StatusReply, ManagementError> {
    if !crate::Role::Server.compiled() {
        return Err(ManagementError::Unsupported);
    }
    let kind = match command {
        StatusCommand::ClientStatus
        | StatusCommand::ClientLifecycle
        | StatusCommand::ClientDisconnect { .. }
        | StatusCommand::ClientPreview { .. }
        | StatusCommand::ClientApply { .. } => return Err(ManagementError::Unsupported),
        StatusCommand::Health => "health",
        StatusCommand::Status => "status",
        StatusCommand::Reload => "reload_rejected",
        StatusCommand::CheckReload => "check_reload",
        StatusCommand::CheckRestart => "check_restart",
        StatusCommand::CheckRestartBound { .. } => "restart_preview",
        StatusCommand::CheckRestartRollback => "restart_rollback_check",
        StatusCommand::ApplyRestartRollback { .. } => "restart_rollback_apply",
        StatusCommand::AccessStatus { .. } => "access_status",
        StatusCommand::RealityStatus { .. } => "reality_status",
        StatusCommand::CheckAuthRollback => "check_auth_rollback",
        StatusCommand::ApplyAuthRollback { .. } => "apply_auth_rollback",
        StatusCommand::CheckTlsRollback => "check_tls_rollback",
        StatusCommand::ApplyTlsRollback { .. } => "apply_tls_rollback",
        StatusCommand::CheckQuota => "check_quota",
        StatusCommand::ApplyQuotaBound { .. } => "apply_quota",
        StatusCommand::ApplyRestartBound { .. } => "apply_restart",
        StatusCommand::ApplyReload { .. } => "apply_reload",
        StatusCommand::ApplyReloadBound { .. } => "apply_reload_bound",
    };
    crate::diag!(
        Info,
        "management",
        "ipc_query_begin",
        "command" = crate::diagnostics::Value::Label(kind)
    );
    let result = {
        #[cfg(target_os = "linux")]
        {
            let directory =
                std::env::var_os("THEIA_CONTROL_DIR").ok_or(ManagementError::NotConfigured)?;
            query_in(Path::new(&directory), command).await
        }
        #[cfg(target_os = "windows")]
        {
            crate::windows_control::query_environment(command).await
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        {
            Err(ManagementError::Unsupported)
        }
    };
    crate::diag!(
        Info,
        "management",
        "ipc_query_result",
        "command" = crate::diagnostics::Value::Label(kind),
        "success" = crate::diagnostics::Value::Flag(result.is_ok())
    );
    result
}

#[cfg(all(test, any(target_os = "linux", target_os = "windows")))]
mod tls_rollback_protocol_tests {
    use super::*;

    #[test]
    fn rollback_wire_requires_exact_positive_revision() {
        assert_eq!(
            parse_tls_rollback_revision(b"tls-rollback-apply rev=7"),
            Some(7)
        );
        for invalid in [
            "tls-rollback-apply rev=0",
            "tls-rollback-apply rev=07",
            "tls-rollback-apply rev=-1",
            "tls-rollback-apply rev=+1",
            "tls-rollback-apply rev=7x",
            "tls-rollback-apply rev=7 --force",
            "tls-rollback-apply rev=18446744073709551616",
            "tls-rollback-apply rev=7\n",
        ] {
            assert_eq!(parse_tls_rollback_revision(invalid.as_bytes()), None);
        }
    }

    #[cfg(feature = "server-runtime")]
    #[tokio::test]
    async fn standalone_native_ipc_never_exposes_rollback_or_acknowledges_apply() {
        for command in [
            StatusCommand::CheckTlsRollback,
            StatusCommand::ApplyTlsRollback {
                expected_revision: 1,
            },
        ] {
            let (client, server) = tokio::io::duplex(512);
            let handler = tokio::spawn(handle_internal(server, 1, None, None, None, None));
            assert_eq!(
                exchange(client, command).await,
                Err(ManagementError::Unsupported)
            );
            handler.await.unwrap().unwrap();
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "windows")))]
mod tls_restart_pin_tests {
    use super::*;

    #[test]
    fn restart_native_ipc_fails_closed_without_two_exact_hex_digests() {
        let doc = "ab".repeat(32);
        let material = "cd".repeat(32);
        let valid = format!("restart-apply rev=7 sha256={doc} tls-sha256={material}");
        assert_eq!(
            parse_restart_revision(valid.as_bytes()),
            Some((7, [0xab; 32], [0xcd; 32]))
        );
        assert!(valid.len() < MAX_COMMAND_BYTES);
        for invalid in [
            format!("restart-apply rev=7 sha256={doc}"),
            format!("restart-apply rev=0 sha256={doc} tls-sha256={material}"),
            format!("restart-apply rev=07 sha256={doc} tls-sha256={material}"),
            format!(
                "restart-apply rev=7 sha256={doc} tls-sha256={}",
                "CD".repeat(32)
            ),
            format!(
                "restart-apply rev=7 sha256={} tls-sha256={material}",
                "AB".repeat(32)
            ),
            format!("restart-apply rev=7 sha256={doc} tls-sha256={} ", material),
            format!("restart-apply rev=7 sha256={doc} tls-sha256={}0", material),
            format!(
                "restart-apply rev=7 sha256={doc} tls-sha256={}",
                "cd".repeat(31)
            ),
            format!("restart-apply rev=7 sha256={doc} TLS-SHA256={material}"),
        ] {
            assert_eq!(parse_restart_revision(invalid.as_bytes()), None);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod bound_command_tests {
    use super::*;

    #[test]
    fn canonical_sha256_binding_is_required_before_any_apply_side_effect() {
        let valid = format!("apply-reload rev=7 sha256={}", "ab".repeat(32));
        assert_eq!(
            parse_bound_revision(valid.as_bytes()),
            Some((7, [0xabu8; 32]))
        );
        for invalid in [
            format!("apply-reload rev=0 sha256={}", "ab".repeat(32)),
            format!("apply-reload rev=07 sha256={}", "ab".repeat(32)),
            format!("apply-reload rev=7 sha256={}", "AB".repeat(32)),
            format!("apply-reload rev=7 sha256={}", "ab".repeat(31)),
            format!("apply-reload rev=7 sha256={}0", "ab".repeat(32)),
            format!("apply-reload rev=7 sha256={} ", "ab".repeat(32)),
            format!("apply-reload rev=7 sha256={}", "gg".repeat(32)),
            format!("apply-reload rev=7 SHA256={}", "ab".repeat(32)),
            format!(
                "apply-reload rev=18446744073709551616 sha256={}",
                "ab".repeat(32)
            ),
        ] {
            assert_eq!(parse_bound_revision(invalid.as_bytes()), None);
        }
    }
}

#[cfg(all(test, not(any(target_os = "linux", target_os = "windows"))))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unsupported_platform_fails_closed_without_creating_a_listener() {
        assert_eq!(
            query_environment(StatusCommand::Status).await,
            Err(ManagementError::Unsupported)
        );
        assert_eq!(
            query_environment(StatusCommand::ApplyReload {
                expected_revision: 1,
            })
            .await,
            Err(ManagementError::Unsupported),
            "Windows cannot silently emulate Unix IPC Apply without Named Pipe DACL"
        );
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "windows")))]
mod strict_wire_matrix_tests {
    use super::*;

    // Keep the entire wire matrix in isolated test builds. Compiled roles
    // use the production entry; the other codec is exercised test-only.
    async fn fixture_exchange<S>(
        stream: S,
        command: StatusCommand,
    ) -> Result<StatusReply, ManagementError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if command.role().compiled() {
            exchange(stream, command).await
        } else {
            exchange_wire(stream, command).await
        }
    }

    // Independent peer verifies the actual request bytes before sending
    // deliberately valid or invalid wire replies. No native endpoint or
    // filesystem side effects are needed for parser boundary tests.
    async fn peer(
        command: StatusCommand,
        request: &str,
        reply: &[u8],
    ) -> Result<StatusReply, ManagementError> {
        let (client, mut server) = tokio::io::duplex(1024);
        let send = async {
            let mut received = vec![0; request.len()];
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(received, request.as_bytes());
            server.write_all(reply).await.unwrap();
            server.shutdown().await.unwrap();
        };
        let (actual, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(fixture_exchange(client, command), send)
        })
        .await
        .unwrap();
        actual
    }

    #[tokio::test]
    async fn lifecycle_ipc_requires_canonical_instance_and_never_treats_ack_as_restore() {
        let digest = "ab".repeat(32);
        let nonce = "cd".repeat(32);
        let lifecycle = format!("theia-client-v1 lifecycle r=1 sha256={digest} instance={nonce} phase=2 listeners=1 applied=1\n");
        assert_eq!(
            peer(
                StatusCommand::ClientLifecycle,
                "client-lifecycle\n",
                lifecycle.as_bytes()
            )
            .await,
            Ok(StatusReply::ClientLifecycle(ProxyLifecycle {
                revision: 1,
                config_sha256: [0xab; 32],
                instance: [0xcd; 32],
                phase: 2,
                listeners_ready: true,
                proxy_applied: 1
            }))
        );
        let command = StatusCommand::ClientDisconnect {
            expected_revision: 1,
            config_sha256: [0xab; 32],
            instance: [0xcd; 32],
        };
        let request = format!("client-disconnect rev=1 sha256={digest} instance={nonce}\n");
        assert_eq!(
            parse_disconnect(request.trim_end().as_bytes()),
            Some((1, [0xab; 32], [0xcd; 32]))
        );
        assert!(parse_disconnect(
            format!("client-disconnect rev=01 sha256={digest} instance={nonce}").as_bytes()
        )
        .is_none());
        let reply = format!("theia-client-v1 disconnect-accepted r=1 instance={nonce}\n");
        assert_eq!(
            peer(command, &request, reply.as_bytes()).await,
            Ok(StatusReply::ClientDisconnectAccepted {
                revision: 1,
                instance: [0xcd; 32]
            })
        );
        let bad = format!("theia-client-v1 disconnect-accepted r=1 instance={digest}\n");
        assert_eq!(
            peer(command, &request, bad.as_bytes()).await,
            Err(ManagementError::InvalidReply)
        );
        let bad = lifecycle.replace("phase=2", "phase=5");
        assert_eq!(
            peer(
                StatusCommand::ClientLifecycle,
                "client-lifecycle\n",
                bad.as_bytes()
            )
            .await,
            Err(ManagementError::InvalidReply)
        );
    }

    #[tokio::test]
    async fn client_status_requires_canonical_fields_and_exact_revision_cas() {
        let hex = "ab".repeat(32);
        let status = StatusCommand::ClientStatus;
        for (d, t, x, f) in [
            (0, 0, 0, false),
            (0, 2, 1, true),
            (0, 3, 2, false),
            (3, 2, 2, true),
            (4, 3, 1, false),
        ] {
            let response = format!(
                "theia-client-v1 r=7 sha256={hex} d={d} t={t} x={x} f={} rr=2 rs=1 rt=10,20,30,40,5,1,2,6,7,8,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38 fs=1,2,3,4 cap=2\n",
                u8::from(f)
            );
            assert_eq!(
                peer(status, "client-status\n", response.as_bytes()).await,
                Ok(StatusReply::ClientRunning {
                    revision: 7,
                    config_sha256: [0xab; 32],
                    descriptor_revision: d,
                    transport: t,
                    xhttp: x,
                    fallback: f,
                    routing_revision: 2,
                    routing_state: 1,
                    routing_totals: Box::new([
                        10, 20, 30, 40, 5, 1, 2, 6, 7, 8, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
                        21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38
                    ]),
                    flow_counts: Some([1, 2, 3, 4]),
                    capture_state: 2,
                })
            );
        }
        // Maximal counters still fit the fixed response budget.
        let max_counters = [u64::MAX; 38]
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let max_response = format!(
            "theia-client-v1 r={} sha256={hex} d={} t=3 x=2 f=0 rr={} rs=1 rt={max_counters} fs=1024,1024,1024,1024 cap=3\n",
            u64::MAX,
            u64::MAX,
            u64::MAX
        );
        assert!(max_response.len() as u64 <= MAX_RESPONSE_BYTES);
        assert!(
            matches!(peer(status, "client-status\n", max_response.as_bytes()).await,
            Ok(StatusReply::ClientRunning { routing_totals, .. }) if *routing_totals == [u64::MAX; 38])
        );
        let zeros = ["0"; 38].join(",");
        let noncanonical = format!("{},01", ["0"; 37].join(","));
        for response in [
            format!("theia-client-v1 r=7 sha256={hex} d=0 t=0 x=0 f=0 rr=2 rs=1 rt={zeros}\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=0 t=0 x=0 f=0 rr=2 rs=1 rt={zeros} fs=4096,1,0,0 cap=0\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=0 t=0 x=0 f=0 rr=2 rs=1 rt={zeros} fs=0,0,01,0 cap=0\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=0 t=0 x=0 f=0 rr=2 rs=1 rt={zeros} fs=0,0,0,0 cap=4\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=0 t=0 x=0 f=0 rr=2 rs=1 rt={zeros} fs=0,0,0,0\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=0 t=0 x=0 f=0 rr=0 rs=1 rt={zeros}\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=0 t=0 x=0 f=0 rr=2 rs=1 rt={noncanonical}\n"),
            format!(
                "theia-client-v1 r=7 sha256={hex} d=0 t=0 x=0 f=0 rr=0 rs=1 rt=0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"
            ),
            format!("theia-client-v1 r=7 sha256={hex} d=0 t=0 x=0 f=0 rr=2 rs=1 rt=0,0,0,0,0,0,0,0,0,0\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=0 t=0 x=0 f=0 rr=2 rs=1 rt=0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=0 t=0 x=0 f=0 rr=2 rs=1 rt=0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0\n"),
            format!(
                "theia-client-v1 r=7 sha256={hex} d=0 t=0 x=0 f=0 rr=2 rs=1 rt=0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,01\n"
            ),
            format!("theia-client-v1 r=07 sha256={hex} d=0 t=0 x=0 f=0\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=0 t=3 x=0 f=0\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=0 t=0 x=1 f=1\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=1 t=1 x=1 f=0\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=1 t=2 x=1 f=2\n"),
            format!("theia-client-v1 r=7 sha256={hex} d=1 t=2 x=2 f=0 extra\n"),
            format!(
                "theia-client-v1 r=7 sha256={} d=1 t=2 x=1 f=0\n",
                hex.to_uppercase()
            ),
        ] {
            assert_eq!(
                peer(status, "client-status\n", response.as_bytes()).await,
                Err(ManagementError::InvalidReply)
            );
        }
        for (command, action, good, expected) in [
            (
                StatusCommand::ClientPreview {
                    expected_revision: 7,
                    candidate_sha256: [0xab; 32],
                },
                "preview",
                "ready r=7",
                StatusReply::ClientReady { revision: 7 },
            ),
            (
                StatusCommand::ClientApply {
                    expected_revision: 7,
                    candidate_sha256: [0xab; 32],
                },
                "apply",
                "applied r=8",
                StatusReply::ClientApplied { revision: 8 },
            ),
        ] {
            let request = format!("client-{action} rev=7 sha256={hex}\n");
            let reply = format!("theia-client-v1 {good}\n");
            assert_eq!(
                peer(command, &request, reply.as_bytes()).await,
                Ok(expected)
            );
            for (reply, error) in [
                (
                    "theia-client-v1 rejected\n",
                    ManagementError::CandidateRejected,
                ),
                ("ERR unsupported\n", ManagementError::Unsupported),
                ("theia-client-v1 ready r=9\n", ManagementError::InvalidReply),
                (
                    "theia-client-v1 applied r=9\n",
                    ManagementError::InvalidReply,
                ),
                (
                    "theia-client-v1 applied r=8 extra\n",
                    ManagementError::InvalidReply,
                ),
            ] {
                assert_eq!(peer(command, &request, reply.as_bytes()).await, Err(error));
            }
        }
    }

    #[tokio::test]
    async fn reality_status_is_bound_to_manifest_and_strictly_parsed() {
        assert!(StatusCommand::reality_status("invalid id", [1; 32]).is_err());
        assert!(StatusCommand::reality_status("edge", [0; 32]).is_err());
        let command = StatusCommand::reality_status("edge", [0xab; 32]).unwrap();
        let request = format!("reality-status id=edge manifest={}\n", "ab".repeat(32));
        for (a, o) in [(0, false), (1, true), (2, false)] {
            let reply = format!("theia-reality-v1 g=4 r=7 h=9 a={a} o={}\n", u8::from(o));
            assert_eq!(
                peer(command, &request, reply.as_bytes()).await,
                Ok(StatusReply::RealityRunning {
                    generation: 4,
                    revision: 7,
                    health_revision: 9,
                    active_reference: a,
                    overlap: o
                })
            );
        }
        assert_eq!(
            peer(command, &request, b"theia-reality-v1 suspended\n").await,
            Ok(StatusReply::RealitySuspended)
        );
        assert_eq!(
            peer(command, &request, b"ERR unsupported\n").await,
            Err(ManagementError::Unsupported)
        );
        for reply in [
            "theia-reality-v1 g=0 r=7 h=9 a=0 o=0\n",
            "theia-reality-v1 g=4 r=7 h=9 a=3 o=0\n",
            "theia-reality-v1 g=4 r=7 h=9 a=0 o=2\n",
            "theia-reality-v1 g=4 r=7 h=9 a=0 o=0 extra\n",
        ] {
            assert_eq!(
                peer(command, &request, reply.as_bytes()).await,
                Err(ManagementError::InvalidReply)
            );
        }
        assert_eq!(
            parse_reality_status(request.trim_end().as_bytes()),
            Some(("edge", [0xab; 32]))
        );
        for invalid in [
            "reality-status id=bad/id manifest=",
            "reality-status id=edge manifest=",
        ] {
            assert!(parse_reality_status(invalid.as_bytes()).is_none());
        }
    }

    #[tokio::test]
    async fn access_status_is_bounded_read_only_and_strictly_parsed() {
        let mut inbound = [0; 64];
        inbound[..4].copy_from_slice(b"edge");
        let mut user = [0; 64];
        user[..5].copy_from_slice(b"alice");
        let command = StatusCommand::AccessStatus {
            inbound,
            user,
            saved_sha256: [0xab; 32],
        };
        let request = format!(
            "access-status inbound=edge user=alice sha256={}\n",
            "ab".repeat(32)
        );
        assert!(request.len() < MAX_COMMAND_BYTES);
        assert_eq!(
            parse_access_status(request.trim_end().as_bytes()),
            Some(("edge", "alice", [0xab; 32]))
        );
        assert_eq!(
            peer(command, &request, b"theia-access-v1 revision=7 state=3\n").await,
            Ok(StatusReply::AccessObserved {
                revision: 7,
                state: 3
            })
        );
        for invalid in [
            b"theia-access-v1 revision=0 state=3\n".as_slice(),
            b"theia-access-v1 revision=7 state=4\n",
            b"theia-access-v1 revision=7 state=3 extra\n",
        ] {
            assert_eq!(
                peer(command, &request, invalid).await,
                Err(ManagementError::InvalidReply)
            );
        }
        assert_eq!(
            peer(command, &request, b"ERR unsupported\n").await,
            Err(ManagementError::Unsupported)
        );
    }

    #[tokio::test]
    async fn rollback_and_preview_receipts_cannot_claim_an_unapproved_revision() {
        for (check, apply, verb, check_reply, apply_reply) in [
            (
                StatusCommand::CheckRestartRollback,
                StatusCommand::ApplyRestartRollback {
                    expected_revision: 7,
                },
                "restart",
                StatusReply::RestartRollbackReady {
                    revision: 7,
                    remaining_seconds: 300,
                },
                StatusReply::RestartRollbackApplied { revision: 8 },
            ),
            (
                StatusCommand::CheckAuthRollback,
                StatusCommand::ApplyAuthRollback {
                    expected_revision: 7,
                },
                "auth",
                StatusReply::AuthRollbackReady {
                    revision: 7,
                    remaining_seconds: 300,
                },
                StatusReply::AuthRollbackApplied { revision: 8 },
            ),
            (
                StatusCommand::CheckTlsRollback,
                StatusCommand::ApplyTlsRollback {
                    expected_revision: 7,
                },
                "tls",
                StatusReply::TlsRollbackReady {
                    revision: 7,
                    remaining_seconds: 300,
                },
                StatusReply::TlsRollbackApplied { revision: 8 },
            ),
        ] {
            let check_request = format!("{verb}-rollback-check\n");
            let apply_request = format!("{verb}-rollback-apply rev=7\n");
            let prefix = format!("theia-{verb}-rollback-v1");
            for (suffix, result) in [
                ("ready revision=7 seconds=300", Ok(check_reply)),
                (
                    "ready revision=7 seconds=301",
                    Err(ManagementError::InvalidReply),
                ),
                (
                    "ready revision=07 seconds=1",
                    Err(ManagementError::InvalidReply),
                ),
                ("unavailable", Err(ManagementError::CandidateRejected)),
            ] {
                assert_eq!(
                    peer(
                        check,
                        &check_request,
                        format!("{prefix} {suffix}\n").as_bytes()
                    )
                    .await,
                    result
                );
            }
            for (suffix, result) in [
                ("applied revision=8", Ok(apply_reply)),
                ("applied revision=7", Err(ManagementError::InvalidReply)),
                ("applied revision=9", Err(ManagementError::InvalidReply)),
                ("rejected", Err(ManagementError::CandidateRejected)),
            ] {
                assert_eq!(
                    peer(
                        apply,
                        &apply_request,
                        format!("{prefix} {suffix}\n").as_bytes()
                    )
                    .await,
                    result
                );
            }
            assert_eq!(
                peer(check, &check_request, b"ERR unsupported\n").await,
                Err(ManagementError::Unsupported)
            );
            assert_eq!(
                peer(apply, &apply_request, b"ERR unsupported\n").await,
                Err(ManagementError::Unsupported)
            );
        }
        let command = StatusCommand::CheckRestartBound {
            expected_revision: 7,
            candidate_sha256: [0xab; 32],
        };
        let request = format!("restart-preview rev=7 sha256={}\n", "ab".repeat(32));
        for (mode, same_port) in [("fresh", false), ("same-port", true)] {
            let reply = format!(
                "theia-restart-preview-v1 {mode} sha256={}\n",
                "cd".repeat(32)
            );
            assert_eq!(
                peer(command, &request, reply.as_bytes()).await,
                Ok(StatusReply::RestartPreview {
                    same_port,
                    material_sha256: [0xcd; 32]
                })
            );
        }
        for (reply, error) in [
            (
                "theia-restart-preview-v1 rejected\n",
                ManagementError::CandidateRejected,
            ),
            ("ERR unsupported\n", ManagementError::Unsupported),
            (
                "theia-restart-preview-v1 invalid sha256=00\n",
                ManagementError::InvalidReply,
            ),
            (
                "theia-restart-preview-v1 fresh sha256=00\n",
                ManagementError::InvalidReply,
            ),
        ] {
            assert_eq!(peer(command, &request, reply.as_bytes()).await, Err(error));
        }
    }

    #[cfg(feature = "server-runtime")]
    #[tokio::test]
    async fn standalone_server_refuses_mutation_and_unknown_reality_scope() {
        for (command, expected) in [
            (
                StatusCommand::CheckAuthRollback,
                Err(ManagementError::Unsupported),
            ),
            (
                StatusCommand::ApplyAuthRollback {
                    expected_revision: 1,
                },
                Err(ManagementError::Unsupported),
            ),
            (
                StatusCommand::CheckRestartRollback,
                Err(ManagementError::CandidateRejected),
            ),
            (
                StatusCommand::ApplyRestartRollback {
                    expected_revision: 1,
                },
                Err(ManagementError::Unsupported),
            ),
            (
                StatusCommand::CheckRestartBound {
                    expected_revision: 1,
                    candidate_sha256: [1; 32],
                },
                Err(ManagementError::Unsupported),
            ),
            (
                StatusCommand::reality_status("edge", [1; 32]).unwrap(),
                Err(ManagementError::Unsupported),
            ),
            (StatusCommand::CheckQuota, Err(ManagementError::Unsupported)),
            (
                StatusCommand::ApplyQuotaBound {
                    expected_revision: 1,
                    candidate_sha256: [1; 32],
                },
                Err(ManagementError::Unsupported),
            ),
            (
                StatusCommand::ApplyRestartBound {
                    expected_revision: 1,
                    candidate_sha256: [1; 32],
                    tls_sha256: [2; 32],
                },
                Err(ManagementError::Unsupported),
            ),
            (
                StatusCommand::ApplyReloadBound {
                    expected_revision: 1,
                    candidate_sha256: [1; 32],
                },
                Err(ManagementError::Unsupported),
            ),
        ] {
            let (client, server) = tokio::io::duplex(1024);
            let handle = tokio::spawn(handle_internal(server, 1, None, None, None, None));
            assert_eq!(fixture_exchange(client, command).await, expected);
            handle.await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn invalid_cas_and_scope_are_rejected_before_any_wire_write() {
        use StatusCommand as C;
        for command in [
            C::ClientPreview {
                expected_revision: 0,
                candidate_sha256: [1; 32],
            },
            C::ClientApply {
                expected_revision: 0,
                candidate_sha256: [1; 32],
            },
            C::CheckRestartBound {
                expected_revision: 0,
                candidate_sha256: [1; 32],
            },
            C::ApplyRestartRollback {
                expected_revision: 0,
            },
            C::ApplyAuthRollback {
                expected_revision: 0,
            },
            C::ApplyTlsRollback {
                expected_revision: 0,
            },
            C::ApplyQuotaBound {
                expected_revision: 0,
                candidate_sha256: [1; 32],
            },
            C::ApplyRestartBound {
                expected_revision: 0,
                candidate_sha256: [1; 32],
                tls_sha256: [2; 32],
            },
            C::ApplyReload {
                expected_revision: 0,
            },
            C::ApplyReloadBound {
                expected_revision: 0,
                candidate_sha256: [1; 32],
            },
            C::RealityStatus {
                id: [b'a'; 64],
                len: 65,
                manifest: [1; 32],
            },
            C::RealityStatus {
                id: [255; 64],
                len: 1,
                manifest: [1; 32],
            },
            C::RealityStatus {
                id: [b'/'; 64],
                len: 1,
                manifest: [1; 32],
            },
        ] {
            let (client, mut server) = tokio::io::duplex(1024);
            assert_eq!(
                fixture_exchange(client, command).await,
                Err(ManagementError::InvalidReply)
            );
            let mut bytes = Vec::new();
            server.read_to_end(&mut bytes).await.unwrap();
            assert!(
                bytes.is_empty(),
                "invalid command must not reach peer: {command:?}"
            );
        }
    }

    #[tokio::test]
    async fn mutation_receipts_reject_wrong_revision_overflow_and_corrupt_wire() {
        use StatusCommand as C;
        use StatusReply as R;
        let digest = "ab".repeat(32);
        let tls = "cd".repeat(32);
        for (command, request, prefix, success) in [
            (
                C::ApplyQuotaBound {
                    expected_revision: 7,
                    candidate_sha256: [0xab; 32],
                },
                format!("quota-apply rev=7 sha256={digest}\n"),
                "theia-quota-v1",
                R::QuotaApplied { revision: 8 },
            ),
            (
                C::ApplyRestartBound {
                    expected_revision: 7,
                    candidate_sha256: [0xab; 32],
                    tls_sha256: [0xcd; 32],
                },
                format!("restart-apply rev=7 sha256={digest} tls-sha256={tls}\n"),
                "theia-restart-v1",
                R::RestartApplied { revision: 8 },
            ),
            (
                C::ApplyReload {
                    expected_revision: 7,
                },
                "apply-reload rev=7\n".into(),
                "theia-apply-v1",
                R::Applied { revision: 8 },
            ),
        ] {
            assert_eq!(
                peer(
                    command,
                    &request,
                    format!("{prefix} applied revision=8\n").as_bytes()
                )
                .await,
                Ok(success)
            );
            assert_eq!(
                peer(command, &request, format!("{prefix} rejected\n").as_bytes()).await,
                Err(ManagementError::CandidateRejected)
            );
            assert_eq!(
                peer(command, &request, b"ERR unsupported\n").await,
                Err(ManagementError::Unsupported)
            );
            for suffix in [
                "applied revision=7\n",
                "applied revision=9\n",
                "applied revision=08\n",
                "applied revision=8",
                "applied revision=8 extra\n",
            ] {
                assert_eq!(
                    peer(command, &request, format!("{prefix} {suffix}").as_bytes()).await,
                    Err(ManagementError::InvalidReply)
                );
            }
            assert_eq!(
                peer(command, &request, &[255]).await,
                Err(ManagementError::InvalidReply)
            );
        }
        let max = u64::MAX;
        assert_eq!(
            peer(
                C::ApplyReload {
                    expected_revision: max
                },
                &format!("apply-reload rev={max}\n"),
                b"theia-apply-v1 applied revision=1\n"
            )
            .await,
            Err(ManagementError::InvalidReply)
        );
        for (reply, expected) in [
            (b"theia-quota-v1 ready\n".as_slice(), Ok(R::QuotaReady)),
            (
                b"theia-quota-v1 rejected\n".as_slice(),
                Err(ManagementError::CandidateRejected),
            ),
            (
                b"ERR unsupported\n".as_slice(),
                Err(ManagementError::Unsupported),
            ),
            (
                b"theia-quota-v1 ready extra\n".as_slice(),
                Err(ManagementError::InvalidReply),
            ),
        ] {
            assert_eq!(peer(C::CheckQuota, "check-quota\n", reply).await, expected);
        }
        assert_eq!(
            peer(C::Health, "health\n", &[b'x'; 257]).await,
            Err(ManagementError::InvalidReply)
        );
        let (client, server) = tokio::io::duplex(1024);
        drop(server);
        assert_eq!(
            fixture_exchange(client, C::Health).await,
            Err(ManagementError::Io)
        );
    }
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "client-runtime",
    not(feature = "server-runtime")
))]
mod client_profile_ipc_tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[tokio::test]
    async fn ownerless_client_transport_cannot_report_server_health() {
        let directory = std::env::temp_dir()
            .join(crate::tui_editor::generated_id("theia-client-ipc-profile").unwrap());
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let transport = StatusServer::bind_in(&directory, 1).unwrap();
        let task = tokio::spawn(transport.serve());
        let stream = UnixStream::connect(endpoint_path(&directory).unwrap())
            .await
            .unwrap();
        let reply = tokio::time::timeout(IO_TIMEOUT, exchange_wire(stream, StatusCommand::Health))
            .await
            .expect("ownerless transport must close without acknowledging");
        assert!(reply.is_err());
        task.abort();
        let _ = task.await;
    }
}

#[cfg(test)]
mod product_command_tests {
    use super::*;
    use crate::Role;

    #[test]
    fn management_wire_commands_have_explicit_owners() {
        assert_eq!(StatusCommand::ClientStatus.role(), Role::Client);
        assert_eq!(StatusCommand::ClientLifecycle.role(), Role::Client);
        assert_eq!(
            StatusCommand::ClientApply {
                expected_revision: 1,
                candidate_sha256: [1; 32],
            }
            .role(),
            Role::Client
        );
        assert_eq!(StatusCommand::Health.role(), Role::Server);
        assert_eq!(
            StatusCommand::ApplyReload {
                expected_revision: 1,
            }
            .role(),
            Role::Server
        );
        assert_eq!(StatusCommand::CheckTlsRollback.role(), Role::Server);
    }

    #[cfg(any(target_os = "linux", target_os = "windows"))]
    #[tokio::test]
    async fn unavailable_role_cannot_write_even_to_an_already_connected_peer() {
        for command in [
            StatusCommand::ClientStatus,
            StatusCommand::ClientLifecycle,
            StatusCommand::ClientDisconnect {
                expected_revision: 1,
                config_sha256: [1; 32],
                instance: [2; 32],
            },
            StatusCommand::ClientPreview {
                expected_revision: 1,
                candidate_sha256: [1; 32],
            },
            StatusCommand::ClientApply {
                expected_revision: 1,
                candidate_sha256: [1; 32],
            },
            StatusCommand::Health,
            StatusCommand::Status,
            StatusCommand::ApplyReload {
                expected_revision: 1,
            },
        ] {
            if !command.role().compiled() {
                let (stream, mut peer) = tokio::io::duplex(1024);
                assert_eq!(
                    exchange(stream, command).await,
                    Err(ManagementError::Unsupported)
                );
                let mut bytes = Vec::new();
                peer.read_to_end(&mut bytes).await.unwrap();
                assert!(bytes.is_empty(), "foreign IPC command reached the peer");
            }
        }
    }

    #[tokio::test]
    async fn role_queries_reject_foreign_commands_before_endpoint_lookup() {
        assert_eq!(
            query_client_environment(StatusCommand::Health).await,
            Err(ManagementError::Unsupported)
        );
        assert_eq!(
            query_environment(StatusCommand::ClientStatus).await,
            Err(ManagementError::Unsupported)
        );
        if !Role::Server.compiled() {
            assert_eq!(
                query_environment(StatusCommand::Health).await,
                Err(ManagementError::Unsupported)
            );
        }
        if !Role::Client.compiled() {
            assert_eq!(
                query_client_environment(StatusCommand::ClientStatus).await,
                Err(ManagementError::Unsupported)
            );
        }
        #[cfg(target_os = "linux")]
        for (role, command) in [
            (Role::Server, StatusCommand::Health),
            (Role::Client, StatusCommand::ClientStatus),
        ] {
            if !role.compiled() {
                assert_eq!(
                    query_in(Path::new("not-an-endpoint"), command).await,
                    Err(ManagementError::Unsupported)
                );
            }
        }
        #[cfg(windows)]
        for (role, command) in [
            (Role::Server, StatusCommand::Health),
            (Role::Client, StatusCommand::ClientStatus),
        ] {
            if !role.compiled() {
                assert_eq!(
                    crate::windows_control::query_pipe("invalid/id", command).await,
                    Err(ManagementError::Unsupported)
                );
            }
        }
    }
}
