//! M4.2d: shared bounded IPC protocol over private Linux socket or Windows SID Named Pipe.
//!
//! Linux-only opt-in endpoint via THEIA_CONTROL_DIR, a private, operator-owned
//! runtime directory. No administrative TCP, token disclosure or TLS/listener mutation.
//! Windows binds only explicit current-user SID DACL, never default pipe permissions.
//! The endpoint exists only while a server process is actually serving.
pub use theia_control::management::{ManagementError, ProxyLifecycle, StatusCommand, StatusReply};

#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::parse_apply_revision;
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::parse_bound_revision;
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::parse_restart_revision;
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::parse_restart_preview;
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::parse_restart_rollback;
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::parse_access_status;
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::parse_reality_status;
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::parse_auth_rollback_revision;
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::parse_tls_rollback_revision;
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::parse_quota_revision;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use theia_control::management::parse_bound_command;
#[cfg(all(
    any(feature = "client-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::encode_client_hex;
#[cfg(any(
    all(windows, feature = "client-runtime"),
    all(test, any(windows, target_os = "linux"))
))]
use theia_control::management::parse_disconnect;
#[cfg(all(
    any(feature = "client-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::encode_client_request;
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::encode_server_request;
#[cfg(all(
    any(feature = "client-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::decode_client_reply;
#[cfg(all(
    any(feature = "server-runtime", test),
    any(target_os = "linux", target_os = "windows")
))]
use theia_control::management::decode_server_reply;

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
