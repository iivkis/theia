use crate as theia;
#[cfg(feature = "client-runtime")]
use crate::local_proxy;
#[cfg(feature = "server-runtime")]
use crate::server;
use crate::{diagnostics, management, tui, CliError, Command};
use std::path::Path;

pub fn main(product: theia::product::Product) {
    #[cfg(all(feature = "client-runtime", windows, target_arch = "x86_64"))]
    {
        let args: Vec<_> = std::env::args_os().skip(1).collect();
        if product == theia::product::Product::Client
            && args.first().is_some_and(|arg| arg == "anti-dpi")
            && args.get(1).is_some_and(|arg| {
                arg == "tun-setup"
                    || arg == "tun-setup-repair"
                    || arg == "tun-setup-open"
                    || arg == "tun-setup-scm-security"
                    || arg == "tun-ui-session"
                    || arg == "tun-maintenance-preview"
                    || arg == "tun-maintenance-commit"
            })
        {
            let args = args
                .into_iter()
                .skip(1)
                .map(|arg| arg.into_string())
                .collect::<Result<Vec<_>, _>>();
            let code = args.map_or(10, |args| {
                theia::routing::windows_guard::service::setup::dispatch(&args)
            });
            std::process::exit(code as i32);
        }
    }
    #[cfg(all(feature = "client-runtime", windows, target_arch = "x86_64"))]
    if product == theia::product::Product::Client
        && std::env::args_os()
            .skip(1)
            .eq(["anti-dpi", "tun-owner-service"]
                .into_iter()
                .map(std::ffi::OsString::from))
    {
        theia::routing::windows_guard::service::init_diagnostics();
        theia::diag!(Info, "tun_owner", "service_dispatch_started");
        let result = theia::routing::windows_guard::service::dispatch();
        if result.is_err() {
            theia::diag!(Error, "tun_owner", "service_dispatch_failed");
            diagnostics::flush();
            std::process::exit(2);
        }
        theia::diag!(Info, "tun_owner", "service_dispatch_finished");
        diagnostics::flush();
        return;
    }
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| CliError::NonUtf8Argument))
        .collect::<Result<Vec<_>, _>>();
    let foreign = args.as_ref().is_ok_and(|args| product.foreign_prefix(args));
    let command = args.and_then(|args| product.parse(&args));
    // Reject foreign product commands before diagnostics, config reads or runtime setup.
    if let (true, Err(error)) = (foreign, &command) {
        eprintln!("{}: {error}; run {} --help", product.name(), product.name());
        std::process::exit(error.clone().exit_code());
    }
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.enable_all();
    // Debug and instrumented async carrier call chains need bounded stack
    // headroom on both platforms. Reserve 8 MiB per worker.
    runtime.thread_stack_size(8 * 1024 * 1024);
    runtime
        .build()
        .expect("create Theia runtime")
        .block_on(Box::pin(run(product, command)));
}

async fn run(product: theia::product::Product, command: Result<Command, CliError>) {
    #[cfg(all(feature = "client-runtime", windows, target_arch = "x86_64"))]
    let installed = product == theia::product::Product::Client
        && theia::routing::windows_guard::service::init_installed_diagnostics();
    #[cfg(not(all(feature = "client-runtime", windows, target_arch = "x86_64")))]
    let installed = false;
    if !installed {
        diagnostics::init();
    }
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        if let Some(location) = panic.location() {
            diagnostics::emit(
                diagnostics::Level::Error,
                "process",
                "panic",
                &[(
                    "line",
                    diagnostics::Value::Count(u64::from(location.line())),
                )],
                location.file(),
                location.line(),
            );
        } else {
            theia::diag!(Error, "process", "panic_without_location");
        }
        diagnostics::flush();
        previous_hook(panic);
    }));
    theia::diag!(
        Info,
        "process",
        "started",
        "argv_count" =
            diagnostics::Value::Count(std::env::args_os().len().saturating_sub(1) as u64)
    );
    let result: Result<String, CliError> = match command {
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiStatus { config }) => {
            #[cfg(windows)]
            {
                #[cfg(target_arch = "x86_64")]
                if theia::anti_dpi::Document::read(Path::new(&config))
                    .is_ok_and(|doc| doc.anti_dpi.ingress_mode == theia::config::IngressMode::Tun) {
                    theia::routing::windows_guard::service::status().await.map_err(|_| CliError::TunRecovery)
                } else {
                    theia::anti_dpi::ipc::status(Path::new(&config)).await.map_err(CliError::Management)
                }
                #[cfg(not(target_arch = "x86_64"))]
                { theia::anti_dpi::ipc::status(Path::new(&config)).await.map_err(CliError::Management) }
            }
            #[cfg(not(windows))]
            { let _ = config; Err(CliError::NotImplemented("standalone Windows IPC")) }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiChange { config, instance, revision, policy, candidate }) => {
            #[cfg(windows)]
            { theia::anti_dpi::ipc::change(Path::new(&config), instance, revision, policy, candidate).await.map_err(CliError::Management) }
            #[cfg(not(windows))]
            { let _ = (config, instance, revision, policy, candidate); Err(CliError::NotImplemented("standalone Windows IPC")) }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiTui { config }) => tui::run_anti_dpi(config.as_deref().map(Path::new))
            .map(|_| "standalone tui closed".to_owned())
            .map_err(|error| CliError::Tui(error.message())),
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiApply { config, confirm, enroll }) => {
            use theia::anti_dpi::authority::Candidate;
            match Candidate::read(Path::new(&config)) {
                Err(error) => Err(CliError::Config(error)),
                Ok(candidate) => match confirm {
                    None => Ok(candidate.preview()),
                    Some(digest) if candidate.document().anti_dpi.ingress_mode == theia::config::IngressMode::Tun => {
                        #[cfg(all(windows, target_arch = "x86_64"))]
                        { theia::routing::windows_guard::service::publish(candidate, digest, enroll).await.map_err(|_| CliError::TunRecovery) }
                        #[cfg(not(all(windows, target_arch = "x86_64")))]
                        { let _ = (candidate, digest, enroll); Err(CliError::NotImplemented("Windows TUN policy publication")) }
                    }
                    Some(digest) => {
                        let applied = if enroll { candidate.enroll(digest) } else { candidate.apply(digest) };
                        applied.map(|_| "standalone policy floor published; no network or OS proxy changes".to_owned()).map_err(CliError::Config)
                    }
                }
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiTunService) => Err(CliError::NotImplemented("SCM-only owner entry")),
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiTunDisconnect { confirm }) => {
            #[cfg(all(windows, target_arch = "x86_64"))]
            { theia::routing::windows_guard::service::disconnect(confirm).await.map_err(|_| CliError::TunRecovery) }
            #[cfg(not(all(windows, target_arch = "x86_64")))]
            { let _ = confirm; Err(CliError::NotImplemented("Windows TUN disconnect")) }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiTunRecover { confirm }) => {
            #[cfg(all(windows, target_arch = "x86_64"))]
            { theia::routing::windows_guard::recovery::review_or_release(confirm)
                .map_err(|_| CliError::TunRecovery) }
            #[cfg(not(all(windows, target_arch = "x86_64")))]
            { let _ = confirm; Err(CliError::NotImplemented("Windows TUN offline recovery")) }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiConnect { config, confirm }) => {
            use theia::anti_dpi::authority::Candidate;
            match Candidate::read(Path::new(&config)) {
                Err(error) => Err(CliError::Config(error)),
                Ok(candidate) => match confirm {
                    None => Ok(candidate.connect_preview()),
                    Some(digest) if candidate.document().anti_dpi.ingress_mode == theia::config::IngressMode::Tun => {
                        #[cfg(all(windows, target_arch = "x86_64"))]
                        { theia::routing::windows_guard::service::connect(candidate, digest).await.map_err(CliError::tun_connect) }
                        #[cfg(not(all(windows, target_arch = "x86_64")))]
                        { let _ = (candidate, digest); Err(CliError::NotImplemented("Windows TUN")) }
                    }
                    Some(digest) => {
                        #[cfg(windows)]
                        {
                            local_proxy::run_standalone(candidate, digest).await
                                .map(|_| "standalone stopped; conditional proxy restore completed".to_owned())
                                .map_err(CliError::Client)
                        }
                        #[cfg(not(windows))]
                        {
                            let _ = (candidate, digest);
                            Err(CliError::NotImplemented("standalone Windows System Proxy"))
                        }
                    }
                }
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiCatalog { overlay }) => {
            use theia::anti_dpi::catalog::{Catalog, Overlay};
            let overlay = match overlay {
                Some(path) => Overlay::read(Path::new(&path)),
                None => Ok(Overlay::default()),
            };
            overlay.and_then(|overlay| Catalog::build(&overlay))
                .map(|catalog| catalog.render())
                .map_err(CliError::Config)
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiDiagnostic { config, overlay, domains, confirm, anonymous, owned: true }) => {
            let _ = overlay;
            #[cfg(windows)]
            { theia::anti_dpi::ipc::diagnose_owned(Path::new(&config), &domains, confirm, anonymous).await.map_err(CliError::Management) }
            #[cfg(not(windows))]
            { let _ = (config, domains, confirm, anonymous); Err(CliError::NotImplemented("standalone Windows IPC")) }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiDiagnostic { config, overlay, domains, confirm, anonymous, owned: false }) => {
            use std::sync::atomic::{AtomicBool, Ordering};
            use theia::anti_dpi::diagnostic::Plan;
            match Plan::prepare(Path::new(&config), overlay.as_deref().map(Path::new), &domains) {
                Ok(plan) => match confirm {
                    None => Ok(plan.preview()),
                    Some(confirmation) => {
                        let cancel = AtomicBool::new(false);
                        let run = plan.run(confirmation, &cancel);
                        tokio::pin!(run);
                        let report = tokio::select! {
                            result = &mut run => result,
                            _ = tokio::signal::ctrl_c() => {
                                cancel.store(true, Ordering::Release);
                                run.await
                            }
                        };
                        report.map(|report| {
                            if anonymous { report.anonymous_summary() } else { report.render() }
                        }).map_err(CliError::Config)
                    }
                },
                Err(error) => Err(CliError::Config(error)),
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiValidate { config }) => theia::anti_dpi::Document::read(Path::new(&config))
            .map(|_| "standalone configuration structurally valid; no network or OS settings changed".to_owned())
            .map_err(|error| {
                // Only the static validator reason is safe; the field may be user-derived.
                theia::diag!(Error, "anti_dpi", "validation_failed",
                    "reason" = diagnostics::Value::Label(error.reason));
                CliError::Config(error)
            }),
        #[cfg(feature = "client-runtime")]
        Ok(Command::AntiDpiPreflight { config }) => theia::anti_dpi::Document::read(Path::new(&config))
            .and_then(|document| document.prepare().map(|_| ()))
            .map(|_| "standalone policy compiled against pinned GeoData; runtime readiness not checked".to_owned())
            .map_err(CliError::Config),
        Ok(Command::Tui { role }) => tui::run_product(Some(product), role, None)
            .map(|_| "tui closed".to_owned())
            .map_err(|error| CliError::Tui(error.message())),
        Ok(Command::TuiEdit { role, config }) => tui::run_product(Some(product), Some(role), Some(Path::new(&config)))
            .map(|_| "tui closed".to_owned())
            .map_err(|error| CliError::Tui(error.message())),
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerRun { config }) => Box::pin(server::run_file(Path::new(&config)))
            .await
            .map(|_| "server stopped".to_owned())
            .map_err(CliError::Server),
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientRun { config }) => Box::pin(local_proxy::run_file(Path::new(&config)))
            .await
            .map(|_| "client stopped".to_owned())
            .map_err(CliError::Client),
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientRunSystemProxy { config }) => {
            #[cfg(windows)]
            {
                Box::pin(local_proxy::run_file_with_system_proxy(Path::new(&config)))
                    .await
                    .map(|_| "client stopped; conditional WinINet proxy restore completed".to_owned())
                    .map_err(CliError::Client)
            }
            #[cfg(not(windows))]
            {
                let _ = config;
                Err(CliError::NotImplemented("Windows user proxy"))
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientLinuxHostLab{config,port})=>{
            #[cfg(all(feature = "native-ingress-lab", target_os = "linux"))]
            {
                tokio::task::spawn_blocking(move || {
                    let host=std::fs::File::open("/proc/1/ns/net").map_err(|_|theia::client::ClientError::Configuration)?;
                    let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build()
                        .map_err(|_|theia::client::ClientError::Io)?;
                    runtime.block_on(Box::pin(local_proxy::NativeIngress::run_linux_host_lab(
                        Path::new(&config),host,port,tokio::signal::ctrl_c())))
                }).await.map_err(|_|CliError::Client(theia::client::ClientError::Io))
                    .and_then(|result|result.map_err(CliError::Client))
                    .map(|_|"Linux disposable host lab stopped; owned rules and routes restored".to_owned())
            }
            #[cfg(not(all(feature = "native-ingress-lab", target_os = "linux")))]
            {let _=(config,port);Err(CliError::NotImplemented("Linux disposable host lab"))}
        }
        #[cfg(feature = "client-runtime")]
        Ok(command @ (Command::ClientLinuxHostRearm|Command::ClientLinuxHostRecover))=>{
            #[cfg(all(feature = "native-ingress-lab", target_os = "linux"))]
            {
                tokio::task::spawn_blocking(move || {
                    let host=std::fs::File::open("/proc/1/ns/net")?;
                    match command {
                        Command::ClientLinuxHostRearm=>theia::routing::linux_rules::rearm_host_guard(&host),
                        _=>theia::routing::linux_rules::recover_host_guard(&host),
                    }
                }).await.map_err(|_|CliError::Client(theia::client::ClientError::Io))
                    .and_then(|result|result.map_err(|_|CliError::Client(theia::client::ClientError::Io)))
                    .map(|_|"Linux host guard transaction complete; no physical enforcement or production readiness asserted".to_owned())
            }
            #[cfg(not(all(feature = "native-ingress-lab", target_os = "linux")))]
            {let _=command;Err(CliError::NotImplemented("Linux host guard"))}
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientLinuxRedirectLab{config,journal,port})=>{
            #[cfg(all(feature = "native-ingress-lab", target_os = "linux"))]
            {
                // Inherit the explicitly selected network namespace
                // from the caller (e.g. ip netns exec). Compare against
                // PID 1's namespace, not a user-selected arbitrary FD.
                tokio::task::spawn_blocking(move || {
                    let host=std::fs::File::open("/proc/1/ns/net").map_err(|_|theia::client::ClientError::Configuration)?;
                    let runtime=tokio::runtime::Builder::new_current_thread().enable_all().build()
                        .map_err(|_|theia::client::ClientError::Io)?;
                    runtime.block_on(Box::pin(local_proxy::NativeIngress::run_linux_redirect_lab(
                        Path::new(&config),host,Path::new(&journal),port,tokio::signal::ctrl_c())))
                }).await.map_err(|_|CliError::Client(theia::client::ClientError::Io))
                    .and_then(|result|result.map_err(CliError::Client))
                    .map(|_|"Linux isolated redirect stopped; owned nftables table and policy routes restored".to_owned())
            }
            #[cfg(not(all(feature = "native-ingress-lab", target_os = "linux")))]
            {let _=(config,journal,port);Err(CliError::NotImplemented("Linux isolated redirect"))}
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientLinuxRecoverLab{journal})=>{
            #[cfg(all(feature = "native-ingress-lab", target_os = "linux"))]
            {
                tokio::task::spawn_blocking(move || {
                    let host=std::fs::File::open("/proc/1/ns/net")?;
                    theia::routing::linux_rules::recover(&host,Path::new(&journal))
                }).await.map_err(|_|CliError::Client(theia::client::ClientError::Io))
                    .and_then(|result|result.map_err(|_|CliError::Client(theia::client::ClientError::Io)))
                    .map(|_|"Linux isolated guard recovered; owned policy route objects restored".to_owned())
            }
            #[cfg(not(all(feature = "native-ingress-lab", target_os = "linux")))]
            {let _=journal;Err(CliError::NotImplemented("Linux isolated guard recovery"))}
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::WinDivertGuardHolder) => {
            #[cfg(feature = "native-ingress-lab")]
            {
                // The parent duplicates exactly one already-open lab handle
                // into this bounded fixture. No driver or network access here.
                tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                Ok("WinDivert handle holder exited".to_owned())
            }
            #[cfg(not(feature = "native-ingress-lab"))]
            { Err(CliError::NotImplemented("native ingress laboratory")) }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientWinDivertScopeDropLab { directory,dll_sha256,sys_sha256,interface,seconds }) => {
            #[cfg(all(feature = "native-ingress-lab", windows, target_arch = "x86_64"))]
            {
                theia::routing::windivert::scope_drop_acceptance(directory.into(),dll_sha256,sys_sha256,interface,seconds).await
                    .map(|s|format!("WinDivert scope drop lab finished; observed={} tcp4={} tcp6={} udp4={} udp6={} unsupported_or_malformed={} distinct_tuples={}; all captured packets discarded; no persistent protection or application identity asserted",s.observed(),s.tcp_v4,s.tcp_v6,s.udp_v4,s.udp_v6,s.unsupported_or_malformed,s.distinct_tuples))
                    .map_err(|_|CliError::Client(theia::client::ClientError::Io))
            }
            #[cfg(not(all(feature = "native-ingress-lab", windows, target_arch = "x86_64")))]
            {
                let _=(directory,dll_sha256,sys_sha256,interface,seconds);
                Err(CliError::NotImplemented("WinDivert x64 Windows backend"))
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientWinDivertInterfaceRedirectLab{config,directory,dll_sha256,sys_sha256,capture,carrier,seconds})=>{
            #[cfg(all(feature = "native-ingress-lab", windows, target_arch = "x86_64"))]
            {
                local_proxy::NativeIngress::run_windows_interface_redirect_lab(Path::new(&config),directory.into(),dll_sha256,sys_sha256,capture,carrier,seconds).await
                    .map(|_|"WinDivert isolated interface redirect ended; outside interface never protected; no production readiness asserted".to_owned())
                    .map_err(CliError::Client)
            }
            #[cfg(not(all(feature = "native-ingress-lab", windows, target_arch = "x86_64")))]
            {let _=(config,directory,dll_sha256,sys_sha256,capture,carrier,seconds);Err(CliError::NotImplemented("WinDivert x64 interface redirect"))}
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientWinDivertRedirectLab { config,directory,dll_sha256,sys_sha256,targets,seconds }) => {
            #[cfg(all(feature = "native-ingress-lab", windows, target_arch = "x86_64"))]
            {
                local_proxy::NativeIngress::run_windows_redirect_lab(Path::new(&config),directory.into(),dll_sha256,sys_sha256,targets,seconds).await
                    .map(|_|"WinDivert scoped TCP/UDP redirect laboratory ended; capture inactive; no production readiness or successful application exchange asserted".to_owned())
                    .map_err(CliError::Client)
            }
            #[cfg(not(all(feature = "native-ingress-lab", windows, target_arch = "x86_64")))]
            {
                let _=(config,directory,dll_sha256,sys_sha256,targets,seconds);
                Err(CliError::NotImplemented("WinDivert x64 Windows backend"))
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientWinDivertTcpRelayLab { config,directory,dll_sha256,sys_sha256,target }) => {
            #[cfg(all(feature = "native-ingress-lab", windows, target_arch = "x86_64"))]
            {
                local_proxy::NativeIngress::run_windows_tcp_relay_lab(Path::new(&config),directory.into(),dll_sha256,sys_sha256,target).await
                    .map(|_|"WinDivert authorized TCP echo through the configured authenticated carrier verified; capture inactive".to_owned())
                    .map_err(CliError::Client)
            }
            #[cfg(not(all(feature = "native-ingress-lab", windows, target_arch = "x86_64")))]
            {
                let _=(config,directory,dll_sha256,sys_sha256,target);
                Err(CliError::NotImplemented("WinDivert x64 Windows backend"))
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientWinDivertUdpRelayLab { config,directory,dll_sha256,sys_sha256,target,flows }) => {
            #[cfg(all(feature = "native-ingress-lab", windows, target_arch = "x86_64"))]
            {
                local_proxy::NativeIngress::run_windows_udp_relay_lab(Path::new(&config),directory.into(),dll_sha256,sys_sha256,target,flows).await
                    .map(|_|"WinDivert authorized UDP echo through the configured authenticated carrier verified; capture inactive".to_owned())
                    .map_err(CliError::Client)
            }
            #[cfg(not(all(feature = "native-ingress-lab", windows, target_arch = "x86_64")))]
            {
                let _=(config,directory,dll_sha256,sys_sha256,target,flows);
                Err(CliError::NotImplemented("WinDivert x64 Windows backend"))
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientWinDivertLoopback { directory, dll_sha256, sys_sha256 }) => {
            #[cfg(all(feature = "native-ingress-lab", windows, target_arch = "x86_64"))]
            {
                theia::routing::windivert::loopback_acceptance(directory.into(),dll_sha256,sys_sha256).await
                    .map(|_| "WinDivert isolated IPv4/IPv6 TCP redirect, UDP receive/send/reverse socket lifecycle and scoped crash guard verified; capture inactive".to_owned())
                    .map_err(|_| CliError::Client(theia::client::ClientError::Io))
            }
            #[cfg(not(all(feature = "native-ingress-lab", windows, target_arch = "x86_64")))]
            {
                let _ = (directory,dll_sha256,sys_sha256);
                Err(CliError::NotImplemented("WinDivert x64 Windows backend"))
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientWinDivertCheck { directory, dll_sha256, sys_sha256, install_lab }) => {
            #[cfg(all(feature = "native-ingress-lab", windows, target_arch = "x86_64"))]
            {
                theia::routing::windivert::probe(Path::new(&directory), dll_sha256, sys_sha256, install_lab)
                    .map(|_| "WinDivert 2.2 API available; capture inactive; loaded driver hash not attested".to_owned())
                    .map_err(|_| CliError::Client(theia::client::ClientError::Io))
            }
            #[cfg(not(all(feature = "native-ingress-lab", windows, target_arch = "x86_64")))]
            {
                let _ = (directory, dll_sha256, sys_sha256, install_lab);
                Err(CliError::NotImplemented("WinDivert x64 Windows backend"))
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientStatus)=>{
            match management::query_client_environment(management::StatusCommand::ClientStatus).await{
                Ok(management::StatusReply::ClientRunning{revision,config_sha256,descriptor_revision,transport,xhttp,fallback,routing_revision,routing_state,routing_totals,flow_counts,capture_state})=>{
                    let digest=config_sha256.iter().map(|b|format!("{b:02x}")).collect::<String>();
                    let capture = match capture_state { 0=>"inactive", 1=>"preparing", 2=>"isolated_lab", _=>"recovery_required" };
                    Ok(format!("client running; revision={revision}; config_sha256={digest}; descriptor_revision={descriptor_revision}; last_open_transport={transport}; last_open_xhttp={xhttp}; h3_negative_cache={fallback}; routing_revision={routing_revision}; routing_state={routing_state}; routing_totals={routing_totals:?}; flow_counts={flow_counts:?}; packet_interception={capture}"))
                }
                Ok(_)=>Err(CliError::Management(management::ManagementError::InvalidReply)),
                Err(error)=>Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientLifecycle) => {
            match management::query_client_environment(management::StatusCommand::ClientLifecycle).await {
                Ok(management::StatusReply::ClientLifecycle(view)) => {
                    let digest = view.config_sha256.iter().map(|b| format!("{b:02x}")).collect::<String>();
                    let instance = view.instance.iter().map(|b| format!("{b:02x}")).collect::<String>();
                    let lifecycle = match view.phase { 0=>"inactive", 1=>"preparing", 2=>"connected", 3=>"stopping", _=>"recovery_required" };
                    let actual = if view.phase == 2 { "system_proxy" } else { "none" };
                    let applied = match view.proxy_applied { 0=>"no", 1=>"yes", _=>"unknown" };
                    Ok(format!("configured_mode=system_proxy; actual_mode={actual}; lifecycle={lifecycle}; scope=proxy_requests; guard=not_applicable; listeners_ready={}; proxy_settings_applied={applied}; revision={}; config_sha256={digest}; instance={instance}", view.listeners_ready, view.revision))
                }
                Ok(_) => Err(CliError::Management(management::ManagementError::InvalidReply)),
                Err(error) => Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientDisconnect { expected_revision, config_sha256, instance }) => {
            match management::query_client_environment(management::StatusCommand::ClientDisconnect { expected_revision, config_sha256, instance }).await {
                Ok(management::StatusReply::ClientDisconnectAccepted { revision, .. }) =>
                    Ok(format!("disconnect accepted; revision={revision}; restoration not yet confirmed; inspect client proxy --status")),
                Ok(_) => Err(CliError::Management(management::ManagementError::InvalidReply)),
                Err(error) => Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientApply{expected_revision,candidate_sha256,apply})=>{
            let command=if apply{management::StatusCommand::ClientApply{expected_revision,candidate_sha256}}
                else{management::StatusCommand::ClientPreview{expected_revision,candidate_sha256}};
            match management::query_client_environment(command).await{
                Ok(management::StatusReply::ClientReady{revision})=>Ok(format!("client candidate ready; revision={revision}; nothing applied")),
                Ok(management::StatusReply::ClientApplied{revision})=>Ok(format!("client carrier applied; revision={revision}; previous routing generation retired")),
                Ok(_)=>Err(CliError::Management(management::ManagementError::InvalidReply)),
                Err(error)=>Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientProxyStatus) => {
            #[cfg(windows)]
            {
                theia::windows_system_proxy::status()
                    .map(|state| format!("Windows user proxy recovery status: {state:?}; no changes"))
                    .map_err(CliError::SystemProxy)
            }
            #[cfg(not(windows))]
            {
                Err(CliError::NotImplemented("Windows user proxy"))
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::ClientProxyRecover) => {
            #[cfg(windows)]
            {
                theia::windows_system_proxy::recover_explicit()
                    .map(|state| format!("Windows user proxy recovery: {state:?}; no foreign edits overwritten"))
                    .map_err(CliError::SystemProxy)
            }
            #[cfg(not(windows))]
            {
                Err(CliError::NotImplemented("Windows user proxy"))
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerStatus) => {
            match management::query_environment(management::StatusCommand::Status).await {
                Ok(management::StatusReply::Running { inbounds }) => Ok(format!(
                    "server running; {inbounds} inbounds; reload not available"
                )),
                Ok(management::StatusReply::RunningRevision { inbounds, revision }) => Ok(format!(
                    "server running; {inbounds} inbounds; authorization revision={revision}"
                )),
                Ok(_) => Err(CliError::Management(
                    management::ManagementError::InvalidReply,
                )),
                Err(error) => Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerApplyReloadBound{expected_revision,candidate_sha256})=>{
            match management::query_environment(management::StatusCommand::ApplyReloadBound{expected_revision,candidate_sha256}).await{
                Ok(management::StatusReply::Applied{revision})=>Ok(format!("authorization applied; revision={revision}; existing tunnels retained")),
                Ok(_)=>Err(CliError::Management(management::ManagementError::InvalidReply)),
                Err(error)=>Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerRestartRollbackCheck)=>{
            match management::query_environment(management::StatusCommand::CheckRestartRollback).await{
                Ok(management::StatusReply::RestartRollbackReady{revision,remaining_seconds})=>Ok(format!("structural rollback ready; revision={revision}; remaining_seconds={remaining_seconds}; no change applied")),
                Ok(_)=>Err(CliError::Management(management::ManagementError::InvalidReply)),Err(error)=>Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerRestartRollbackApply{expected_revision})=>{
            match management::query_environment(management::StatusCommand::ApplyRestartRollback{expected_revision}).await{
                Ok(management::StatusReply::RestartRollbackApplied{revision})=>Ok(format!("structural rollback applied; revision={revision}; saved TOML unchanged; latest rooted identity retained")),
                Ok(_)=>Err(CliError::Management(management::ManagementError::InvalidReply)),Err(error)=>Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerAuthRollbackCheck)=>{
            match management::query_environment(management::StatusCommand::CheckAuthRollback).await{
                Ok(management::StatusReply::AuthRollbackReady{revision,remaining_seconds})=>Ok(format!("authorization rollback ready; revision={revision}; remaining_seconds={remaining_seconds}; no change applied")),
                Ok(_)=>Err(CliError::Management(management::ManagementError::InvalidReply)),
                Err(error)=>Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerAuthRollbackApply{expected_revision})=>{
            match management::query_environment(management::StatusCommand::ApplyAuthRollback{expected_revision}).await{
                Ok(management::StatusReply::AuthRollbackApplied{revision})=>Ok(format!("authorization rollback applied; revision={revision}; slot consumed; saved TOML unchanged")),
                Ok(_)=>Err(CliError::Management(management::ManagementError::InvalidReply)),
                Err(error)=>Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerApplyReload { expected_revision }) => {
            match management::query_environment(management::StatusCommand::ApplyReload {
                expected_revision,
            })
            .await
            {
                Ok(management::StatusReply::Applied { revision }) => Ok(format!(
                    "authorization applied; revision={revision}; existing tunnels retained"
                )),
                Ok(_) => Err(CliError::Management(
                    management::ManagementError::InvalidReply,
                )),
                Err(error) => Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerCheckQuota) => {
            match management::query_environment(management::StatusCommand::CheckQuota).await {
                Ok(management::StatusReply::QuotaReady) => Ok(
                    "quota-only candidate ready: live session/connection limits may change under CAS; existing tunnels UNCHANGED; nothing applied".to_owned(),
                ),
                Ok(_) => Err(CliError::Management(
                    management::ManagementError::InvalidReply,
                )),
                Err(error) => Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerApplyQuota {
            expected_revision,
            candidate_sha256,
        }) => {
            match management::query_environment(
                management::StatusCommand::ApplyQuotaBound {
                    expected_revision,
                    candidate_sha256,
                },
            )
            .await
            {
                Ok(management::StatusReply::QuotaApplied { revision }) => Ok(format!(
                    "quota caps applied live; revision={revision}; old tunnels retained; cap contraction blocks new admission until occupancy drops"
                )),
                Ok(_) => Err(CliError::Management(
                    management::ManagementError::InvalidReply,
                )),
                Err(error) => Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerTlsRollbackCheck) => {
            match management::query_environment(management::StatusCommand::CheckTlsRollback).await {
                Ok(management::StatusReply::TlsRollbackReady {
                    revision,
                    remaining_seconds,
                }) => Ok(format!(
                    "last same-port TLS identity rollback ready; revision={revision}; remaining_seconds={remaining_seconds}; no change applied"
                )),
                Ok(_) => Err(CliError::Management(management::ManagementError::InvalidReply)),
                Err(error) => Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerTlsRollbackApply { expected_revision }) => {
            match management::query_environment(management::StatusCommand::ApplyTlsRollback {
                expected_revision,
            }).await {
                Ok(management::StatusReply::TlsRollbackApplied { revision }) => Ok(format!(
                    "previous same-port H2/H3 TLS identity restored from memory; revision={revision}; current tunnels and auth retained; rollback slot consumed"
                )),
                Ok(_) => Err(CliError::Management(management::ManagementError::InvalidReply)),
                Err(error) => Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerTlsFingerprint { config }) => {
            match server::tls_fingerprint_file(Path::new(&config)) {
                Ok(digest) => Ok(format!(
                    "theia-tls-pem-v1 sha256={}",
                    digest
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                )),
                Err(error) => Err(CliError::Server(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerApplyRestart {
            expected_revision,
            candidate_sha256,
            tls_sha256,
        }) => {
            match management::query_environment(
                management::StatusCommand::ApplyRestartBound {
                    expected_revision,
                    candidate_sha256,
                    tls_sha256,
                },
            )
            .await
            {
                Ok(management::StatusReply::RestartApplied { revision }) => Ok(format!(
                    "supervised H2/H3 restart applied; revision={revision}; same-port TLS keeps old tunnels, fresh-port cutover drains old up to 20s; no automatic rollback"
                )),
                Ok(_) => Err(CliError::Management(
                    management::ManagementError::InvalidReply,
                )),
                Err(error) => Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerCheckRestart) => {
            match management::query_environment(management::StatusCommand::CheckRestart).await {
                Ok(management::StatusReply::RestartAuthorizationOnly) => Ok(
                    "restart not needed for compatible authorization changes; use CAS auth Apply; runtime UNCHANGED".to_owned(),
                ),
                Ok(management::StatusReply::RestartSamePortTlsReady) => Ok(
                    "same-port TLS rotation ready: original H2/H3 bind addresses retained; explicit --apply --expected-revision N --sha256 HEX --confirm required; runtime UNCHANGED".to_owned(),
                ),
                Ok(management::StatusReply::RestartRequiresMaintenance) => Ok(
                    "restart requires controlled maintenance: active listener addresses overlap; runtime UNCHANGED".to_owned(),
                ),
                Ok(management::StatusReply::RestartFreshPortsBindable) => Ok(
                    "restart readiness probe passed: new TCP/UDP ports temporarily bound then released; runtime UNCHANGED; NOT reserved or applied".to_owned(),
                ),
                Ok(_) => Err(CliError::Management(
                    management::ManagementError::InvalidReply,
                )),
                Err(error) => Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "server-runtime")]
        Ok(Command::ServerCheckReload) => {
            match management::query_environment(management::StatusCommand::CheckReload).await {
                Ok(management::StatusReply::Compatible) => {
                    Ok("candidate compatible with running listener; runtime UNCHANGED".to_owned())
                }
                Ok(_) => Err(CliError::Management(
                    management::ManagementError::InvalidReply,
                )),
                Err(error) => Err(CliError::Management(error)),
            }
        }
        #[cfg(feature = "client-runtime")]
        Ok(Command::Trust(command)) => theia::descriptor_cli::run(command).map_err(CliError::Trust),
        #[cfg(feature = "server-runtime")]
        Ok(Command::Reference(command)) => theia::reference_cli::run(command)
            .await
            .map_err(CliError::Reference),
        Ok(Command::Reality(command)) => theia::reality_cli::run_product(command, Some(product.role())).map_err(CliError::Reality),
        Ok(Command::Help(topic)) => product.help(topic),
        Ok(Command::Version) => Ok(format!("{} {}", product.name(), env!("CARGO_PKG_VERSION"))),
        Ok(Command::ConfigValidate { config }) => {
            product.validate(Path::new(&config)).map(str::to_owned)
        }
        #[cfg(not(all(feature = "client-runtime", feature = "server-runtime")))]
        Ok(_) => Err(CliError::InvalidArguments),
        Err(error) => Err(error),
    };
    match result {
        Ok(message) => {
            theia::diag!(Info, "process", "completed");
            println!("{message}");
        }
        Err(error) => {
            let class = match &error {
                CliError::InvalidArguments => "invalid_arguments",
                CliError::InvalidRole => "invalid_role",
                CliError::InvalidConfigPath => "invalid_config_path",
                CliError::NonUtf8Argument => "non_utf8_argument",
                CliError::NotImplemented(_) => "not_implemented",
                CliError::Config(_) => "config",
                CliError::Trust(_) => "offline_trust",
                CliError::Reference(_) => "reference_health",
                CliError::Reality(_) => "reality_provisioning",
                CliError::Server(_) => "server",
                CliError::Management(_) => "management",
                CliError::Client(_) => "client",
                #[cfg(all(windows, any(feature = "client-runtime", test)))]
                CliError::SystemProxy(_) => "system_proxy",
                CliError::Tui(_) => "tui",
                CliError::TunRecovery => "tun_recovery",
                #[cfg(all(feature = "client-runtime", windows, target_arch = "x86_64"))]
                CliError::TunConnect(_) => "tun_connect",
            };
            theia::diag!(
                Error,
                "process",
                "failed",
                "error_class" = diagnostics::Value::Label(class)
            );
            eprintln!("{}: {error}", product.name());
            diagnostics::flush();
            std::process::exit(error.exit_code());
        }
    }
    diagnostics::flush();
}
