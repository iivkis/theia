//! Local admin/SYSTEM-only machine control. The only mutating command
//! releases the exact live scope after a separate digest confirmation.
use super::super::identity::MACHINE_CONTROL_PIPE;
use super::{denied, digest, hex, installation::ServiceHandle};
use crate::anti_dpi::session::{Binding, Control, Phase, TunCounters};
use sha2::{Digest, Sha256};
use std::{
    io,
    os::windows::io::AsRawHandle,
    ptr,
    sync::{mpsc, Arc},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions},
    time::timeout,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
    System::{
        Pipes::GetNamedPipeServerProcessId,
        Services::{SERVICE_RUNNING, SERVICE_STOPPED},
    },
};

const LIMIT: usize = 512;
const TIMEOUT: Duration = Duration::from_secs(3);

pub(super) fn confirm(binding: Binding) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"theia/anti-dpi/live-scope-release/v1\0");
    h.update(binding.instance);
    h.update(binding.revision.to_be_bytes());
    h.update(binding.digest);
    h.finalize().into()
}
pub(super) fn parse_binding(instance: &str, revision: &str, policy: &str) -> Option<Binding> {
    if revision.starts_with('0')
        || revision.is_empty()
        || !revision.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(Binding {
        instance: digest(instance)?,
        revision: revision.parse().ok()?,
        digest: digest(policy)?,
    })
}
pub(super) fn create_named(name: &str, first: bool) -> io::Result<NamedPipeServer> {
    let sddl: Vec<u16> = "O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)"
        .encode_utf16()
        .chain([0])
        .collect();
    let mut sd = ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut sd,
            ptr::null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        return Err(denied());
    }
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .max_instances(2)
        .reject_remote_clients(true);
    let result = unsafe {
        options.create_with_security_attributes_raw(
            name,
            (&mut attrs as *mut SECURITY_ATTRIBUTES).cast(),
        )
    };
    unsafe {
        LocalFree(sd);
    }
    result
}
async fn read_line(stream: &mut (impl AsyncRead + Unpin)) -> io::Result<String> {
    let mut bytes = Vec::new();
    while bytes.len() < LIMIT {
        let b = stream.read_u8().await?;
        if b == b'\n' {
            return String::from_utf8(bytes).map_err(|_| denied());
        }
        if !(0x20..=0x7e).contains(&b) {
            return Err(denied());
        }
        bytes.push(b);
    }
    Err(denied())
}
async fn write_line(stream: &mut (impl AsyncWrite + Unpin), line: &str) -> io::Result<()> {
    stream.write_all(line.as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await
}

pub(super) struct Server {
    current: NamedPipeServer,
    control: Arc<Control>,
}
impl Server {
    pub(super) fn bind(control: Arc<Control>) -> io::Result<Self> {
        Ok(Self {
            current: create_named(MACHINE_CONTROL_PIPE, true)?,
            control,
        })
    }
    pub(super) async fn serve(mut self) -> io::Result<()> {
        loop {
            self.current.connect().await?;
            let fresh = create_named(MACHINE_CONTROL_PIPE, false)?;
            let stream = std::mem::replace(&mut self.current, fresh);
            let _ = timeout(TIMEOUT, handle(stream, &self.control)).await;
        }
    }
}
async fn handle<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    control: &Control,
) -> io::Result<()> {
    let line = read_line(&mut stream).await?;
    let fields = line.split(' ').collect::<Vec<_>>();
    match fields.as_slice() {
        ["status"] => {
            let state = control.status();
            let phase = match state.phase {
                Phase::Starting => "starting",
                Phase::Connected => "connected",
                Phase::Stopping => "stopping",
                Phase::Stopped => "stopped",
                Phase::Failed => "failed",
            };
            write_line(
                &mut stream,
                &format!(
                    "theia-anti-dpi-machine-v1 status {} {} {} {} {}",
                    hex(state.binding.instance),
                    state.binding.revision,
                    hex(state.binding.digest),
                    phase,
                    u8::from(state.admitting)
                ),
            )
            .await
        }
        ["metrics", instance, revision, policy] => {
            let binding = parse_binding(instance, revision, policy).ok_or_else(denied)?;
            let counters = control.tun_counters(binding).ok_or_else(denied)?;
            write_line(
                &mut stream,
                &format!(
                    "theia-anti-dpi-machine-v1 metrics {} {} {} {}",
                    hex(binding.instance),
                    binding.revision,
                    hex(binding.digest),
                    counters.wire()
                ),
            )
            .await
        }
        ["release", instance, revision, policy, pin] => {
            let binding = parse_binding(instance, revision, policy).ok_or_else(denied)?;
            if digest(pin) != Some(confirm(binding)) || !control.matches(binding) {
                return Err(denied());
            }
            let (reply, ack) = control.disconnect_bound(binding).map_err(|_| denied())?;
            loop {
                match reply.try_recv() {
                    Ok(Ok(())) => break,
                    Ok(Err(_)) | Err(mpsc::TryRecvError::Disconnected) => return Err(denied()),
                    Err(mpsc::TryRecvError::Empty) => {
                        tokio::time::sleep(Duration::from_millis(10)).await
                    }
                }
            }
            write_line(
                &mut stream,
                &format!(
                    "theia-anti-dpi-machine-v1 release-accepted {}",
                    hex(binding.instance)
                ),
            )
            .await?;
            let _ = ack.send(());
            Ok(())
        }
        _ => Err(denied()),
    }
}

pub(super) fn verified_client(
    service: &ServiceHandle,
    name: &str,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    let before = service.status()?;
    if before.dwCurrentState != SERVICE_RUNNING || before.dwProcessId == 0 {
        return Err(denied());
    }
    let client = ClientOptions::new().open(name)?;
    let mut server_pid = 0;
    if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut server_pid) } == 0
        || server_pid != before.dwProcessId
    {
        return Err(denied());
    }
    let after = service.status()?;
    if after.dwProcessId != server_pid || after.dwCurrentState != SERVICE_RUNNING {
        return Err(denied());
    }
    Ok(client)
}

pub(super) async fn query(service: &ServiceHandle, request: &str) -> io::Result<String> {
    let mut client = verified_client(service, MACHINE_CONTROL_PIPE)?;
    timeout(TIMEOUT, async {
        write_line(&mut client, request).await?;
        read_line(&mut client).await
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}
pub(super) fn parse_metrics(response: &str, expected: Binding) -> Option<TunCounters> {
    let mut fields = response.splitn(6, ' ');
    if fields.next()? != "theia-anti-dpi-machine-v1" || fields.next()? != "metrics" {
        return None;
    }
    if parse_binding(fields.next()?, fields.next()?, fields.next()?)? != expected {
        return None;
    }
    TunCounters::parse(fields.next()?)
}
pub(super) fn connected_binding(response: &str) -> Option<Binding> {
    let fields = response.split(' ').collect::<Vec<_>>();
    let ["theia-anti-dpi-machine-v1", "status", instance, revision, policy, "connected", "1"] =
        fields.as_slice()
    else {
        return None;
    };
    parse_binding(instance, revision, policy)
}
pub(super) async fn disconnect(
    service: &ServiceHandle,
    expected: Option<[u8; 32]>,
) -> io::Result<String> {
    let status = query(service, "status").await?;
    let binding = connected_binding(&status).ok_or_else(denied)?;
    let confirmation = confirm(binding);
    let Some(expected) = expected else {
        return Ok(format!("TUN scope release will restore owned network settings and remove Guard. Subsequent OS traffic is not protected.\nConfirm with: theia anti-dpi tun-disconnect --confirm {}", hex(confirmation)));
    };
    if expected != confirmation {
        return Err(denied());
    }
    let response = query(
        service,
        &format!(
            "release {} {} {} {}",
            hex(binding.instance),
            binding.revision,
            hex(binding.digest),
            hex(confirmation)
        ),
    )
    .await?;
    if response
        != format!(
            "theia-anti-dpi-machine-v1 release-accepted {}",
            hex(binding.instance)
        )
    {
        return Err(denied());
    }
    // A reply only acknowledges admission closure. Confirm actual service
    // completion and absence of durable intent before claiming release.
    for _ in 0..150 {
        let state = service.status()?;
        if state.dwCurrentState == SERVICE_STOPPED {
            return if state.dwWin32ExitCode == 0 && !crate::windows_mode::recovery_pending()? {
                Ok("TUN stopped; exact owned capture restored and Guard released.".into())
            } else {
                Err(denied())
            };
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(io::ErrorKind::TimedOut.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anti_dpi::session::Command;

    // Real local Windows named pipe with a unique name. No production pipe,
    // service install, WFP commit, adapter or packet mutation on the runner.
    async fn exchange(control: &Control, line: &str) -> (io::Result<()>, io::Result<String>) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            r"\\.\pipe\theia-tun-control-ipc-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let server = create_named(&name, true).unwrap();
        let mut client = ClientOptions::new().open(&name).unwrap();
        let mut pid = 0;
        assert_ne!(
            unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut pid) },
            0
        );
        assert_eq!(pid, std::process::id());
        let server = async {
            server.connect().await?;
            handle(server, control).await
        };
        let client = async {
            write_line(&mut client, line).await?;
            read_line(&mut client).await
        };
        timeout(TIMEOUT, async { tokio::join!(server, client) })
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn native_metrics_query_is_read_only_and_exact_owner_bound() {
        let (control, mut commands) = Control::channel().unwrap();
        control.set_phase(Phase::Connected);
        control.publication(7, [2; 32], true);
        let binding = control.status().binding;
        let counters = TunCounters {
            active: 1,
            created: 3,
            rejected: 2,
            received_packets: 5,
            received_bytes: 320,
            injected_packets: 3,
            injected_bytes: 192,
            strategy_prepared: [0, 0, 1, 0, 0, 0],
        };
        control.note_tcp_prepared(crate::routing::dpi::Strategy::Balanced);
        control.publish_tun_counters(counters);
        let request = format!(
            "metrics {} {} {}",
            hex(binding.instance),
            binding.revision,
            hex(binding.digest)
        );
        let (server, response) = exchange(&control, &request).await;
        server.unwrap();
        let response = response.unwrap();
        assert_eq!(parse_metrics(&response, binding), Some(counters));
        // Even saturated cumulative counters fit the existing bounded
        // response, with no truncation or expansion of the IPC limit.
        let maximum = TunCounters {
            active: 4096,
            created: u64::MAX,
            rejected: u64::MAX,
            received_packets: u64::MAX,
            received_bytes: u64::MAX,
            injected_packets: u64::MAX,
            injected_bytes: u64::MAX,
            strategy_prepared: [u64::MAX; 6],
        };
        let largest = format!(
            "theia-anti-dpi-machine-v1 metrics {} {} {} {}",
            hex(binding.instance),
            u64::MAX,
            hex(binding.digest),
            maximum.wire()
        );
        assert!(largest.len() < LIMIT);
        assert_eq!(
            parse_metrics(
                &largest,
                Binding {
                    revision: u64::MAX,
                    ..binding
                }
            ),
            Some(maximum)
        );
        assert_eq!(
            parse_metrics(
                &response,
                Binding {
                    revision: 8,
                    ..binding
                }
            ),
            None
        );
        assert!(commands.try_recv().is_err());
        control.publication(8, [2; 32], true);
        let (server, _) = exchange(&control, &request).await;
        assert!(server.is_err());
    }

    #[tokio::test]
    async fn native_pipe_rejects_stale_release_and_acks_exact_owner() {
        let (control, mut commands) = Control::channel().unwrap();
        // An installed service or a published profile alone is not readiness.
        for (phase, admitting) in [
            (Phase::Starting, false),
            (Phase::Starting, true),
            (Phase::Connected, false),
        ] {
            control.set_phase(phase);
            control.publication(7, [2; 32], admitting);
            let (server, response) = exchange(&control, "status").await;
            server.unwrap();
            assert!(connected_binding(&response.unwrap()).is_none());
            assert!(commands.try_recv().is_err());
        }
        control.set_phase(Phase::Connected);
        control.publication(7, [2; 32], true);
        let binding = control.status().binding;
        let (server, response) = exchange(&control, "status").await;
        server.unwrap();
        assert_eq!(connected_binding(&response.unwrap()), Some(binding));
        for wrong in [
            format!(
                "release {} 8 {} {}",
                hex(binding.instance),
                hex(binding.digest),
                hex(confirm(binding))
            ),
            format!(
                "release {} 7 {} {}",
                hex(binding.instance),
                hex(binding.digest),
                hex([3; 32])
            ),
            format!(
                "release {} 7 {} {} extra",
                hex(binding.instance),
                hex(binding.digest),
                hex(confirm(binding))
            ),
            "dial 1.1.1.1:443".to_owned(),
        ] {
            let (server, client) = exchange(&control, &wrong).await;
            assert!(server.is_err());
            assert!(client.is_err());
            assert!(commands.try_recv().is_err());
            assert!(control.ready());
        }
        let line = format!(
            "release {} 7 {} {}",
            hex(binding.instance),
            hex(binding.digest),
            hex(confirm(binding))
        );
        let accept = async {
            match commands.recv().await.unwrap() {
                Command::Disconnect { prior, reply, ack } => {
                    assert_eq!(prior, binding);
                    control.disconnect();
                    reply.send(Ok(())).unwrap();
                    ack.await.unwrap();
                }
                _ => panic!("unexpected privileged command"),
            }
        };
        let ((server, reply), ()) = tokio::join!(exchange(&control, &line), accept);
        server.unwrap();
        assert_eq!(
            reply.unwrap(),
            format!(
                "theia-anti-dpi-machine-v1 release-accepted {}",
                hex(binding.instance)
            )
        );
        assert!(!control.ready());
        let (server, _) = exchange(&control, &line).await;
        assert!(server.is_err());
        for phase in [Phase::Stopping, Phase::Stopped] {
            control.set_phase(phase);
            let (server, response) = exchange(&control, "status").await;
            server.unwrap();
            assert!(connected_binding(&response.unwrap()).is_none());
        }
        // A reconnect is a fresh owner even with the same saved profile.
        let (next, mut next_commands) = Control::channel().unwrap();
        next.publication(7, [2; 32], true);
        next.set_phase(Phase::Connected);
        let (server, response) = exchange(&next, "status").await;
        server.unwrap();
        let replacement = connected_binding(&response.unwrap()).unwrap();
        assert_ne!(replacement.instance, binding.instance);
        assert_eq!(replacement.digest, binding.digest);
        let (server, client) = exchange(&next, &line).await;
        assert!(server.is_err());
        assert!(client.is_err());
        assert!(next_commands.try_recv().is_err());
        assert!(next.ready());
    }

    #[test]
    fn release_is_bound_to_exact_instance_revision_and_policy() {
        let b = Binding {
            instance: [1; 32],
            revision: 1,
            digest: [2; 32],
        };
        assert_ne!(confirm(b), confirm(Binding { revision: 2, ..b }));
        assert_ne!(
            confirm(b),
            confirm(Binding {
                instance: [3; 32],
                ..b
            })
        );
        assert_ne!(
            confirm(b),
            confirm(Binding {
                digest: [3; 32],
                ..b
            })
        );
        assert!(parse_binding(&hex(b.instance), "01", &hex(b.digest)).is_none());
    }
}
