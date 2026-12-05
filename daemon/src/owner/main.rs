//! Resident owner entry. Native agent behavior is supplied by agent executors.
#[cfg(test)]
#[path = "../owner_client.rs"]
mod owner_client;
#[cfg(test)]
use io as owner_io;
mod cli;
mod client;
mod cluster;
#[cfg(test)]
mod composition;
mod config;
mod generation_catalog;
#[path = "../generation_layout.rs"]
#[allow(dead_code)]
mod generation_layout;
mod initial_seeding;
mod io;
mod log;
#[path = "../log_archive.rs"]
mod log_archive;
#[path = "../log_export.rs"]
mod log_export;
mod logs;
pub mod native;
#[cfg(not(test))]
pub use voboost_contract::native_agent as native_api;
#[cfg(test)]
#[path = "../../../contract/native_agent.rs"]
pub mod native_api;
#[cfg(target_os = "android")]
const _: () = assert!(
    !native::CODECS.is_empty(),
    "Android daemon requires a native registry"
);
#[path = "signature.rs"]
mod native_binary;
mod peer;
#[path = "../pidfile.rs"]
mod pidfile;
mod qnx_log;
mod server;
mod startup;
mod state;
mod state_outage;
mod state_outage_auth;
#[path = "../strict_json.rs"]
mod strict_json;
use native_executable_signature::NativeExecutableRole;
use std::collections::BTreeMap;
use std::io::{self as stdio, Read};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use voboost_contract::runtime_owner::{Outcome, Reply, Request, SCHEMA};
use voboost_shared::{native_executable_signature, secure_fs};
static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}
fn main() {
    if let Err(error) = run() {
        voboost_shared::diagnostic_log::stderr(
            voboost_shared::diagnostic_log::Service::Daemon,
            voboost_shared::diagnostic_log::Level::Error,
            "daemon",
            "resident owner unavailable",
            &[("reason", &error.to_string())],
        );
        std::process::exit(1);
    }
}
fn run() -> stdio::Result<()> {
    let started = Instant::now();
    let started_boot = startup::boot_ms();
    let mode = cli::parse(&std::env::args_os().skip(1).collect::<Vec<_>>())?;
    if unsafe { libc::geteuid() } != 0 || unsafe { libc::getegid() } != 0 {
        return Err(stdio::Error::new(
            stdio::ErrorKind::PermissionDenied,
            "resident owner requires its init service",
        ));
    }
    native_binary::verify_current_role(NativeExecutableRole::Daemon).map_err(|_| {
        stdio::Error::new(
            stdio::ErrorKind::PermissionDenied,
            "resident executable signature rejected",
        )
    })?;
    match mode {
        cli::Mode::Logs => {
            return logs::write(Path::new(config::ROOT_ZONE), &mut stdio::stdout().lock())
        }
        cli::Mode::Startup(startup) => {
            return cli::save_startup(
                Path::new(config::ROOT_ZONE),
                startup,
                &mut stdio::stdout().lock(),
            )
        }
        cli::Mode::NativeCan(cursor) => {
            return cli::native_can(
                Path::new(config::ROOT_ZONE),
                cursor,
                &mut stdio::stdout().lock(),
            )
        }
        cli::Mode::InjectionAdmission(paused) => {
            return cli::save_injection_admission(
                Path::new(config::ROOT_ZONE),
                paused,
                &mut stdio::stdout().lock(),
            )
        }
        cli::Mode::Resident => (),
    }
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    if !startup::wait_data(|| STOP.load(Ordering::Relaxed))? {
        return Ok(());
    }
    pidfile::acquire_process_lock()?;
    let boot = voboost_contract::operation::current_boot_id().map_err(stdio::Error::other)?;
    let mut random = [0; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    let session = hex::encode(random);
    let root = secure_fs::Directory::open(Path::new(config::ROOT_ZONE))?;
    root.validate_owner_mode(0, 0, 0o755)?;
    root.open_or_create_private_child("logs")?;
    let logger = log::Log::create(Path::new(config::LOG_DIR), &boot, &session)?;
    let logger = std::sync::Arc::new(std::sync::Mutex::new(logger));
    // If evidence initialization fails, disarm it before serving any state
    // request so a later owner cannot claim to have observed the first read.
    match initial_seeding::initialize(
        Path::new(config::ROOT_ZONE),
        &boot,
        &session,
        logger.clone(),
    ) {
        Ok(()) => (),
        Err(error)
            if matches!(
                error.kind(),
                stdio::ErrorKind::NotFound
                    | stdio::ErrorKind::AlreadyExists
                    | stdio::ErrorKind::WouldBlock
            ) => {}
        Err(_) => {
            initial_seeding::disarm(Path::new(config::ROOT_ZONE))?;
            root.sync_all()?;
        }
    }
    let path = Path::new(config::RUN_DIR).join("owner.sock");
    if let Ok(meta) = std::fs::symlink_metadata(&path) {
        if !meta.file_type().is_socket()
            || meta.uid() != 0
            || meta.gid() != 0
            || meta.mode() & 0o7777 != 0o600
        {
            return Err(stdio::Error::new(
                stdio::ErrorKind::PermissionDenied,
                "owner socket metadata rejected",
            ));
        }
        match io::connect(&path, Instant::now() + Duration::from_millis(500)) {
            Err(e) if e.kind() == stdio::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(&path)?
            }
            _ => {
                return Err(stdio::Error::new(
                    stdio::ErrorKind::AddrInUse,
                    "owner socket is active",
                ))
            }
        }
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    logger
        .lock()
        .map_err(|_| stdio::Error::other("logging lock poisoned"))?
        .append(
            log::Level::Debug,
            log::Source::daemon(),
            "native",
            "native codecs loaded",
            BTreeMap::from([("count".into(), native::CODECS.len().to_string())]),
        )?;
    let mut store = server::Store::new(Path::new(config::ROOT_ZONE), &session)?
        .with_shared_logger(logger.clone())?;
    let mut maintenance_at = Instant::now() + Duration::from_secs(60);
    let mut maintenance_failed = false;
    let mut native = native::Runtime::default();
    if let Err(error) = store.initialize_native(&boot) {
        let _ = store.write_log(
            log::Source::daemon(),
            voboost_contract::runtime_log::Record {
                level: log::Level::Error,
                component: "native".into(),
                message: "Native configuration unavailable".into(),
                fields: std::collections::HashMap::from([("reason".into(), error.to_string())]),
            },
        );
    }
    let mut timing = BTreeMap::from([(
        "startupDurationMs".into(),
        started.elapsed().as_millis().to_string(),
    )]);
    match (started_boot, startup::boot_ms()) {
        (Ok(start), Ok(ready)) if ready >= start => {
            timing.insert("processStartedBootMs".into(), start.to_string());
            timing.insert("endpointReadyBootMs".into(), ready.to_string());
        }
        (Err(error), _) | (_, Err(error)) => {
            timing.insert("bootClockUnavailable".into(), error.to_string());
        }
        _ => {
            timing.insert(
                "bootClockUnavailable".into(),
                "kernel boot clock regressed".into(),
            );
        }
    }
    store.write_log(
        log::Source::daemon(),
        voboost_contract::runtime_log::Record {
            level: log::Level::Debug,
            component: "owner".into(),
            message: "storage endpoint available".into(),
            fields: timing.into_iter().collect(),
        },
    )?;
    qnx_log::start(Path::new(config::ROOT_ZONE), &boot, logger);
    while !STOP.load(Ordering::Relaxed) {
        // A producer that died before confirming must not leave a source admitted.
        store.expire_withdrawals();
        native.configure(store.native_configured());
        if store.take_pw_drain() {
            native.begin_pw_readback();
        }
        let mut events = native.poll();
        events.extend(native.step(&mut store));
        store.observe_pw(native.pw_source_epoch(), native.pw_sample());
        for event in events {
            if let native::Event::Datagram {
                capture,
                sequence,
                epoch,
            } = event
            {
                let _ = store.write_native_can_log(capture.records(sequence, epoch));
                continue;
            }
            write_native_event(&mut store, event);
        }
        if Instant::now() >= maintenance_at {
            let result = store.maintain_logs();
            if result.is_err() && !maintenance_failed {
                let _ = store.write_log(
                    log::Source::daemon(),
                    voboost_contract::runtime_log::Record {
                        level: log::Level::Error,
                        component: "logs".into(),
                        message: "Log retention is unavailable".into(),
                        fields: Default::default(),
                    },
                );
            }
            maintenance_failed = result.is_err();
            maintenance_at = Instant::now() + Duration::from_secs(60);
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                // A rejected client exchange used to be dropped silently, so
                // the closed client only ever saw "owner frame ended". The
                // refusing stage is logged once per connection; each CLI
                // connection is bounded, so the record stays bounded too.
                if let Err(error) = serve(&mut stream, &mut store, &mut native) {
                    let _ = store.write_log(
                        log::Source::daemon(),
                        voboost_contract::runtime_log::Record {
                            level: log::Level::Error,
                            component: "owner".into(),
                            message: "client exchange rejected".into(),
                            fields: std::collections::HashMap::from([(
                                "reason".into(),
                                error.to_string(),
                            )]),
                        },
                    );
                }
            }
            Err(e) if e.kind() == stdio::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(e) if e.kind() == stdio::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    store.write_log(
        log::Source::daemon(),
        voboost_contract::runtime_log::Record {
            level: log::Level::Debug,
            component: "owner".into(),
            message: "storage endpoint stopped".into(),
            fields: Default::default(),
        },
    )?;
    Ok(())
}

/// One canonical record per native event. One-time facts are Info so they survive
/// an incomplete debug collection; rate-limited detail stays Debug.
fn write_native_event(store: &mut server::Store, event: native::Event) {
    use native::Event;
    let level = match &event {
        Event::Controller { result: Err(_), .. }
        | Event::InputsUnavailable {
            expected: false, ..
        }
        | Event::TransmitterUnavailable {
            expected: false, ..
        }
        | Event::CapabilityUnavailable { .. }
        | Event::ReceiverUnavailable {
            expected: false, ..
        }
        | Event::ScanFailed { .. } => log::Level::Error,
        Event::Controller { .. }
        | Event::PowerFrame { edge: true, .. }
        | Event::PowerObserved { .. }
        | Event::Late { .. }
        | Event::ServiceSeen { .. }
        | Event::TransmitterOpened { .. } => log::Level::Info,
        _ => log::Level::Debug,
    };
    // Nanoseconds resolve the first observations only; existing records keep milliseconds.
    let nanoseconds = matches!(
        &event,
        Event::PowerFrame { .. } | Event::Late { .. } | Event::ServiceSeen { .. }
    );
    let (message, mut fields) = match event {
        Event::Datagram { .. } => unreachable!("raw receive handled by the loop"),
        Event::InputsUnavailable { reason, .. } => (
            "native OEM inputs unavailable",
            BTreeMap::from([("reason".into(), reason)]),
        ),
        Event::TransmitterUnavailable { reason, .. } => (
            "native CAN transmitter unavailable",
            BTreeMap::from([("reason".into(), reason)]),
        ),
        Event::CapabilityUnavailable { source, reason } => (
            "native agent capability unavailable",
            BTreeMap::from([("agent".into(), source.into()), ("reason".into(), reason)]),
        ),

        Event::Controller {
            source,
            result,
            epoch,
            power,
            late,
            transport,
        } => (
            "native controller state changed",
            BTreeMap::from([
                ("agent".into(), source.into()),
                ("result".into(), format!("{result:?}")),
                (
                    "epoch".into(),
                    epoch.map_or("none".into(), |epoch| epoch.to_string()),
                ),
                (
                    "power".into(),
                    power.map_or("unknown".into(), |on| on.to_string()),
                ),
                ("late".into(), late.to_string()),
                ("transport".into(), transport.to_string()),
            ]),
        ),
        Event::ReceiverSubscribed => ("native CAN receiver subscribed", BTreeMap::new()),
        Event::ReceiverAvailable => ("native CAN receiver available", BTreeMap::new()),
        Event::ReceiverUnavailable { reason, .. } => (
            "native CAN receiver unavailable",
            BTreeMap::from([("reason".into(), reason)]),
        ),
        Event::Sample { source, key, value } => (
            "native CAN sample received",
            BTreeMap::from([
                ("agent".into(), source.into()),
                ("signal".into(), key.into()),
                ("value".into(), value.to_string()),
            ]),
        ),
        Event::PowerFrame {
            edge,
            on,
            activated,
            frame_hex,
            receive_boot_ms,
        } => (
            "native CAN power frame",
            BTreeMap::from([
                ("edge".into(), edge.to_string()),
                ("on".into(), on.to_string()),
                ("activated".into(), activated.to_string()),
                ("frameHex".into(), frame_hex),
                (
                    "receiveBootMs".into(),
                    receive_boot_ms.map_or("unavailable".into(), |ms| ms.to_string()),
                ),
            ]),
        ),
        Event::PowerObserved {
            acc,
            sampled_boot_ms,
            activated,
        } => (
            "native OEM power observed",
            BTreeMap::from([
                ("source".into(), "oem-observation".into()),
                ("acc".into(), acc.to_string()),
                ("sampledBootMs".into(), sampled_boot_ms.to_string()),
                ("activated".into(), activated.to_string()),
            ]),
        ),
        Event::Late {
            reason,
            activated,
            power_observed,
            inputs_ready,
            sender_ready,
        } => (
            "native bootstrap retired",
            BTreeMap::from([
                ("reason".into(), reason.into()),
                ("activated".into(), activated.to_string()),
                ("powerObserved".into(), power_observed.to_string()),
                ("inputsReady".into(), inputs_ready.to_string()),
                ("senderReady".into(), sender_ready.to_string()),
            ]),
        ),
        Event::ScanFailed {
            stage,
            errno,
            scans,
        } => (
            "native OEM service scan failed",
            BTreeMap::from([
                ("stage".into(), stage.into()),
                (
                    "errno".into(),
                    errno.map_or("none".into(), |errno| errno.to_string()),
                ),
                ("scans".into(), scans.to_string()),
            ]),
        ),
        Event::ServiceSeen {
            pid,
            scan_ms,
            scans,
        } => (
            "native OEM CAN service seen",
            BTreeMap::from([
                (
                    "pid".into(),
                    pid.map_or("unknown".into(), |pid| pid.to_string()),
                ),
                (
                    "scanMs".into(),
                    scan_ms.map_or("unknown".into(), |ms| ms.to_string()),
                ),
                ("scans".into(), scans.to_string()),
            ]),
        ),
        Event::SettingsObserved {
            facts,
            sampled_boot_ms,
        } => (
            "native OEM settings observed",
            facts
                .record()
                .into_iter()
                .chain([(
                    "sampledBootMs",
                    sampled_boot_ms.map_or("unavailable".into(), |ms| ms.to_string()),
                )])
                .map(|(key, value)| (key.to_string(), value))
                .collect(),
        ),
        Event::TransmitterOpened {
            ok,
            reason,
            open_ms,
        } => (
            "native CAN transmitter opened",
            BTreeMap::from([
                ("ok".into(), ok.to_string()),
                ("reason".into(), reason.unwrap_or_else(|| "none".into())),
                ("openMs".into(), open_ms.to_string()),
            ]),
        ),
    };
    match startup::boot_ms() {
        Ok(observed) => {
            fields.insert("observedBootMs".into(), observed.to_string());
        }
        Err(error) => {
            fields.insert("observationClockUnavailable".into(), error.to_string());
        }
    }
    if nanoseconds {
        if let Ok(nanos) = startup::boot_ns() {
            fields.insert("bootNs".into(), nanos.to_string());
        }
    }
    let _ = store.write_log(
        log::Source::daemon(),
        voboost_contract::runtime_log::Record {
            level,
            component: "native".into(),
            message: message.into(),
            fields: fields.into_iter().collect(),
        },
    );
}
fn serve(
    stream: &mut UnixStream,
    store: &mut server::Store,
    native: &mut native::Runtime,
) -> stdio::Result<()> {
    let producer = match peer::process_identity(stream) {
        Ok(value) => Some(value),
        // The bounded-su kernel (free-09-chinese 6.0.3) denies the owner's
        // /proc/<pid>/stat read of an adb-spawned CLI peer even as root —
        // the same restriction resident_inject_status already documents for
        // task hooks and the exe link. The producer incarnation then cannot
        // be observed, but the peer is still SO_PEERCRED-bound to pid:0:0
        // and the role check below verifies the exact installed executable
        // signature. Those CLI exchanges are the fixed adb administration
        // surface (--inspect-installed and siblings) of the same signed
        // binary the resident runs; admit them with an unverified-incarnation
        // producer so its api journal records the limitation instead of
        // dropping the only diagnostic channel available on that kernel.
        Err(error)
            if error.kind() == stdio::ErrorKind::PermissionDenied
                && error.to_string().starts_with("peer stat:") =>
        {
            None
        }
        Err(error) => return Err(error),
    };
    let role = peer::verify_roles(
        stream,
        &[NativeExecutableRole::Daemon, NativeExecutableRole::Inject],
    )?;
    if let Some(bound) = producer {
        if bound != peer::process_identity(stream)? {
            return Err(stdio::Error::new(
                stdio::ErrorKind::PermissionDenied,
                "owner peer incarnation changed",
            ));
        }
    }
    // A missing incarnation is never substituted with a synthetic one: the
    // producer identity is authoritative input for the commands that bind a
    // user choice, and Input::bound() rejects a placeholder. The unverified
    // path is therefore admitted only for the read-only administration
    // surface, and any producer-bound command is refused with a named stage.
    serve_admitted_with_producer(stream, store, role, producer, Some(native))
}

/// Commands whose durable result binds the producing process incarnation.
fn producer_required(command: &voboost_contract::runtime_owner::Command) -> bool {
    use voboost_contract::runtime_owner::Command;
    matches!(
        command,
        Command::ElectricClick { .. }
            | Command::SaveDesired { .. }
            | Command::SaveLauncherDesired { .. }
            | Command::ConfirmAgentWithdrawn { .. }
            | Command::SaveStartupRecovery { .. }
            | Command::SetStartup { .. }
            | Command::BeginNativeStateOutage { .. }
            | Command::SnapshotNativeStateOutage { .. }
            | Command::ReleaseNativeStateOutage { .. }
            | Command::CloseNativeStateOutage { .. }
    )
}

#[cfg(test)]
fn serve_admitted(
    stream: &mut UnixStream,
    store: &mut server::Store,
    role: NativeExecutableRole,
) -> stdio::Result<()> {
    serve_admitted_with_producer(stream, store, role, Some((42, 100)), None)
}

fn serve_admitted_with_producer(
    stream: &mut UnixStream,
    store: &mut server::Store,
    role: NativeExecutableRole,
    producer: Option<(i32, u64)>,
    native: Option<&mut native::Runtime>,
) -> stdio::Result<()> {
    let deadline = Instant::now() + Duration::from_millis(1000);
    let greeting = Reply {
        schema_version: SCHEMA,
        session: store.session().into(),
        request_id: 0,
        outcome: Outcome::Ready {},
    };
    io::write(
        stream,
        &serde_json::to_vec(&greeting).map_err(stdio::Error::other)?,
        deadline,
    )?;
    let bytes = io::read(stream, deadline)?;
    let request = Request::decode(&bytes).map_err(stdio::Error::other)?;
    if !client_command_allowed(role, &request.command) {
        return Err(stdio::Error::new(
            stdio::ErrorKind::PermissionDenied,
            "owner client command rejected",
        ));
    }
    let producer = match (producer, producer_required(&request.command)) {
        (Some(producer), _) => producer,
        (None, false) => (0, 0),
        (None, true) => {
            return Err(stdio::Error::new(
                stdio::ErrorKind::PermissionDenied,
                "owner peer incarnation unavailable for a producer-bound command",
            ))
        }
    };
    let reply = match (&request.command, native) {
        (voboost_contract::runtime_owner::Command::ReadNativeCan { cursor }, Some(native)) => {
            native.touch_rx();
            Reply {
                schema_version: SCHEMA,
                session: store.session().into(),
                request_id: request.request_id,
                outcome: Outcome::NativeCan {
                    value: native.rx_snapshot(*cursor, store.native_boot(), store.session()),
                },
            }
        }
        (
            voboost_contract::runtime_owner::Command::ElectricClick {
                input,
                poll,
                cancel,
            },
            Some(native),
        ) => {
            let mut input = input.clone();
            input.injector_pid = producer.0;
            input.injector_starttime = producer.1;
            let status = if request.session == store.session()
                && store.native_boot() == input.boot_id.as_str()
            {
                native.electric_click_request(store, input, *poll, *cancel)
            } else {
                voboost_contract::runtime_owner::ElectricClickStatus::Unknown
            };
            Reply {
                schema_version: SCHEMA,
                session: store.session().into(),
                request_id: request.request_id,
                outcome: Outcome::ElectricClick { result: status },
            }
        }
        _ => store.dispatch_from(request, producer),
    };
    io::write(
        stream,
        &serde_json::to_vec(&reply).map_err(stdio::Error::other)?,
        deadline,
    )
}
fn client_command_allowed(
    role: NativeExecutableRole,
    command: &voboost_contract::runtime_owner::Command,
) -> bool {
    match role {
        // The injection host never writes the operator-owned startup intent or
        // admission record, not even through its management CLI.
        NativeExecutableRole::Inject => !matches!(
            command,
            voboost_contract::runtime_owner::Command::SetStartup { .. }
                | voboost_contract::runtime_owner::Command::SetInjectionAdmission { .. }
        ),
        NativeExecutableRole::Daemon => matches!(
            command,
            voboost_contract::runtime_owner::Command::ReadLogSession {}
                | voboost_contract::runtime_owner::Command::ReadNativeCan { .. }
                | voboost_contract::runtime_owner::Command::SetStartup { .. }
                | voboost_contract::runtime_owner::Command::SetInjectionAdmission { .. }
        ),
        _ => false,
    }
}

#[cfg(test)]
mod client_authorization_tests {
    use super::*;
    use voboost_contract::runtime_owner::Command;
    #[test]
    fn native_can_read_uses_the_authenticated_owner_exchange() {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut store =
            server::Store::new(root.path(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            let mut native = native::Runtime::default();
            serve_admitted_with_producer(
                &mut server,
                &mut store,
                NativeExecutableRole::Daemon,
                None,
                Some(&mut native),
            )
            .unwrap();
        });
        let result = io::request::<voboost_contract::runtime_owner::Outcome>(
            &mut client,
            Command::ReadNativeCan { cursor: 0 },
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap();
        let Outcome::NativeCan { value } = result else {
            panic!("wrong outcome")
        };
        assert_eq!(value["producer"], "actual_kernel_rx");
        assert_eq!(value["status"], "unavailable");
        assert_eq!(value["writerId"], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        worker.join().unwrap();
    }
    #[test]
    fn electric_click_owner_wire_binds_producer_and_replay() {
        use voboost_contract::runtime_owner::ElectricClickStatus;
        let root = tempfile::Builder::new()
            .prefix(".fev-owner-wire-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut store = server::Store::new(root.path(), &"d".repeat(32)).unwrap();
        store
            .initialize_native("11111111-1111-4111-8111-111111111111")
            .unwrap();
        let mut pairs = Vec::new();
        for _ in 0..3 {
            pairs.push(UnixStream::pair().unwrap());
        }
        let (clients, servers): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
        let worker = std::thread::spawn(move || {
            let mut native = native::Runtime::default();
            for mut server in servers {
                serve_admitted_with_producer(
                    &mut server,
                    &mut store,
                    NativeExecutableRole::Inject,
                    Some((42, 100)),
                    Some(&mut native),
                )
                .unwrap();
            }
        });
        for (index, mut client) in clients.into_iter().enumerate() {
            let input = voboost_contract::desired::Input {
                boot_id: "11111111-1111-4111-8111-111111111111".into(),
                endpoint_epoch: if index == 2 { 8 } else { 7 },
                request_id: 10,
                injector_pid: 0,
                injector_starttime: 0,
            };
            let result = io::request::<voboost_contract::runtime_owner::Outcome>(
                &mut client,
                Command::ElectricClick {
                    input,
                    poll: index != 0,
                    cancel: false,
                },
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
            let Outcome::ElectricClick { result } = result else {
                panic!("wrong outcome")
            };
            assert_eq!(
                result,
                if index == 2 {
                    ElectricClickStatus::Drained
                } else {
                    ElectricClickStatus::NotSubmitted
                }
            );
        }
        worker.join().unwrap();
    }

    /// Exercises the real framed owner dispatcher and controller hooks. Host
    /// fixture bypasses peer signature admission and Android marker authority.
    #[test]
    fn native_outage_wire_hooks_release_and_replay_are_one_owner_session() {
        use crate::native::Host;
        use crate::native_api::{Lease, Progress, Read, Wait};
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut store = server::Store::new(root.path(), &"d".repeat(32)).unwrap();
        store.arm_outage_fixture();
        fn exchange(store: &mut server::Store, command: Command, producer: (i32, u64)) -> Outcome {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            std::thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    let mut native = native::Runtime::default();
                    serve_admitted_with_producer(
                        &mut server,
                        store,
                        NativeExecutableRole::Inject,
                        Some(producer),
                        Some(&mut native),
                    )
                    .unwrap();
                });
                let result = io::request::<voboost_contract::runtime_owner::Outcome>(
                    &mut client,
                    command,
                    Instant::now() + Duration::from_secs(2),
                )
                .unwrap();
                worker.join().unwrap();
                result
            })
        }
        let token = "a".repeat(64);
        let snapshot = || Command::SnapshotNativeStateOutage {
            token: token.clone(),
        };
        assert!(matches!(
            exchange(&mut store, snapshot(), (42, 101)),
            Outcome::Unavailable {}
        ));
        assert!(matches!(
            exchange(
                &mut store,
                Command::CloseNativeStateOutage {
                    token: token.clone()
                },
                (42, 100)
            ),
            Outcome::Unavailable {}
        ));
        for _ in 0..2 {
            assert!(store.diagnostic_state_read(
                "vehicle-drive-pedestrian-warning",
                Lease { revision: 7 },
                "pedestrian-warning-disarm-pending"
            ));
            store.diagnostic_progress(
                "vehicle-drive-pedestrian-warning",
                Lease { revision: 7 },
                Ok(Progress::Waiting(Wait::State)),
            );
        }
        let Outcome::NativeStateOutage { receipt: pending } =
            exchange(&mut store, snapshot(), (42, 100))
        else {
            panic!("missing pending receipt")
        };
        assert_eq!(
            (
                pending.reads,
                pending.dropped_reads,
                pending.wait_state_steps
            ),
            (2, 2, 2)
        );
        store.diagnostic_stopped("vehicle-drive-pedestrian-warning");
        let Outcome::NativeStateOutage { receipt: stopped } =
            exchange(&mut store, snapshot(), (42, 100))
        else {
            panic!("missing stop receipt")
        };
        assert!(stopped.stopped);
        let Outcome::NativeStateOutage { receipt: released } = exchange(
            &mut store,
            Command::ReleaseNativeStateOutage {
                token: token.clone(),
            },
            (42, 100),
        ) else {
            panic!("missing release")
        };
        assert!(released.released);
        assert!(!store.diagnostic_state_read(
            "vehicle-drive-pedestrian-warning",
            Lease { revision: 8 },
            "pedestrian-warning-armed"
        ));
        store.diagnostic_state_read_complete(
            "vehicle-drive-pedestrian-warning",
            Lease { revision: 8 },
            "pedestrian-warning-armed",
            &Read::Value(false),
        );
        let Outcome::NativeStateOutage { receipt: recovered } =
            exchange(&mut store, snapshot(), (42, 100))
        else {
            panic!("missing recovery")
        };
        assert_eq!(
            (recovered.recovered_values, recovered.recovered_value),
            (1, Some(false))
        );
        let Outcome::NativeStateOutage { receipt: terminal } = exchange(
            &mut store,
            Command::CloseNativeStateOutage {
                token: token.clone(),
            },
            (42, 100),
        ) else {
            panic!("missing terminal")
        };
        assert!(terminal.closed);
        assert!(matches!(
            exchange(&mut store, snapshot(), (42, 100)),
            Outcome::Unavailable {}
        ));
        assert!(matches!(
            exchange(
                &mut store,
                Command::BeginNativeStateOutage {
                    token: token.clone()
                },
                (42, 100)
            ),
            Outcome::Unavailable {}
        ));
        assert!(!client_command_allowed(
            NativeExecutableRole::Daemon,
            &snapshot()
        ));
    }

    #[test]
    fn daemon_cli_has_only_declared_log_and_startup_authority() {
        assert!(client_command_allowed(
            NativeExecutableRole::Daemon,
            &Command::ReadLogSession {}
        ));
        assert!(client_command_allowed(
            NativeExecutableRole::Daemon,
            &Command::SetStartup {
                startup: "none".into()
            }
        ));
        assert!(!client_command_allowed(
            NativeExecutableRole::Inject,
            &Command::SetStartup {
                startup: "none".into()
            }
        ));
        let captured = voboost_contract::runtime_owner::CapturedIntent {
            schema_version: 1,
            boot_id: "11111111-1111-4111-8111-111111111111".into(),
            capture_ns: 1,
            pid: 10,
            request_id: 1,
            choice: "off".into(),
            pending: true,
        };
        assert!(!client_command_allowed(
            NativeExecutableRole::Daemon,
            &Command::PrepareIntent {
                source: "agent".into(),
                key: "intent".into(),
                record: captured.clone(),
            }
        ));
        let mut completed = captured;
        completed.pending = false;
        assert!(!client_command_allowed(
            NativeExecutableRole::Daemon,
            &Command::FinishIntent {
                source: "agent".into(),
                key: "intent".into(),
                record: completed,
            }
        ));
        for command in [
            Command::ReadConfig {},
            Command::RecoverIntent {
                source: "agent".into(),
                key: "intent".into(),
            },
            Command::WriteState {
                source: "agent".into(),
                key: "value".into(),
                value: true.into(),
            },
            Command::ReplaceConfig {
                expected: None,
                next: "{}".into(),
            },
            Command::PublishInjectionStatus { bytes: "{}".into() },
        ] {
            assert!(!client_command_allowed(
                NativeExecutableRole::Daemon,
                &command
            ));
            assert!(client_command_allowed(
                NativeExecutableRole::Inject,
                &command
            ));
        }
        assert!(!client_command_allowed(
            NativeExecutableRole::Install,
            &Command::ReadLogSession {}
        ));
    }

    /// The admission hold is owner-written state: only the signed daemon CLI
    /// may request it, and it binds no producer incarnation.
    #[test]
    fn injection_admission_is_a_daemon_cli_command_without_producer_binding() {
        for paused in [true, false] {
            let command = Command::SetInjectionAdmission { paused };
            assert!(client_command_allowed(
                NativeExecutableRole::Daemon,
                &command
            ));
            assert!(!client_command_allowed(
                NativeExecutableRole::Inject,
                &command
            ));
            for role in [
                NativeExecutableRole::Install,
                NativeExecutableRole::Restore,
                NativeExecutableRole::Uninstall,
                NativeExecutableRole::Selinux,
            ] {
                assert!(!client_command_allowed(role, &command));
            }
            assert!(!producer_required(&command));
            assert!(Request::decode(
                &serde_json::to_vec(&serde_json::json!({
                    "schemaVersion": SCHEMA,
                    "session": "a".repeat(32),
                    "requestId": 1,
                    "command": { "operation": "set-injection-admission", "paused": paused }
                }))
                .unwrap()
            )
            .is_ok());
        }
        assert!(producer_required(&Command::SetStartup {
            startup: "none".into()
        }));
    }
}

/// The production event sink writing into the real owner log.
#[cfg(test)]
mod native_event_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use voboost_contract::runtime_log::Event as LogEvent;

    const SESSION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const BOOT: &str = "11111111-1111-4111-8111-111111111111";

    fn owner() -> (tempfile::TempDir, server::Store, native::Runtime) {
        let root = tempfile::tempdir().unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let logs = root.path().join("logs");
        std::fs::create_dir(&logs).unwrap();
        std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = server::Store::new(root.path(), SESSION)
            .unwrap()
            .with_logger(log::Log::create(&logs, BOOT, SESSION).unwrap())
            .unwrap();
        (root, store, native::Runtime::default())
    }

    fn tier(root: &tempfile::TempDir, tier: &str) -> Vec<LogEvent> {
        std::fs::read_to_string(
            root.path()
                .join("logs")
                .join(SESSION)
                .join(format!("{tier}-00000000000000000000.jsonl")),
        )
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
    }

    #[test]
    fn a_stream_of_acc_frames_is_bounded_in_the_real_log() {
        // P1: each edge is one Info fact; a thousand steady frames in the same
        // second leave at most one Debug sample, whichever the machine's pace.
        let (root, mut store, mut runtime) = owner();
        let on = [0x6a, 8, 2, 0, 0, 0, 0, 0, 0, 0];
        let off = [0x6a, 8, 1, 0, 0, 0, 0, 0, 0, 0];
        let mut events = Vec::new();
        runtime.record_at(&on, &mut events, Some(1000));
        for _ in 0..1000 {
            runtime.record_at(&on, &mut events, Some(1000));
        }
        runtime.record_at(&off, &mut events, Some(2000));
        runtime.record_at(&off, &mut events, Some(2000));
        for event in events {
            write_native_event(&mut store, event);
        }
        let frames: Vec<_> = tier(&root, "debug")
            .into_iter()
            .filter(|event| event.message == "native CAN power frame")
            .collect();
        let steady = frames
            .iter()
            .filter(|event| event.fields["edge"] == "false")
            .count();
        assert!(steady <= 2, "{steady} steady records for a thousand frames");
        assert_eq!(frames.len(), steady + 2);
        let edges: Vec<_> = frames
            .iter()
            .filter(|event| event.fields["edge"] == "true")
            .collect();
        assert_eq!(edges[0].level, log::Level::Info);
        assert_eq!(edges[0].fields["on"], "true");
        assert_eq!(edges[0].fields["activated"], "1");
        assert_eq!(edges[0].fields["frameHex"], "6a080200000000000000");
        assert_eq!(edges[0].fields["receiveBootMs"], "1000");
        assert_eq!(edges[1].fields["on"], "false");
        assert_eq!(edges[1].fields["activated"], "1", "ACC OFF opens no epoch");
        assert!(frames[1..].iter().all(|event| {
            (event.level == log::Level::Debug) == (event.fields["edge"] == "false")
        }));
        // The info tier holds exactly the edges, whatever the debug tier sampled.
        let info: Vec<_> = tier(&root, "info")
            .into_iter()
            .filter(|event| event.message == "native CAN power frame")
            .collect();
        assert_eq!(info.len(), 2);
        assert!(info.iter().all(|event| event.fields["edge"] == "true"));
    }

    #[test]
    fn one_time_facts_are_info_and_rate_limited_detail_is_debug() {
        let (root, mut store, _runtime) = owner();
        write_native_event(
            &mut store,
            native::Event::Controller {
                source: "vehicle-drive-forced-ev",
                result: Ok(native_api::Progress::Waiting(native_api::Wait::Feedback)),
                epoch: None,
                power: Some(true),
                late: false,
                transport: true,
            },
        );
        write_native_event(
            &mut store,
            native::Event::Late {
                reason: "transport-ready",
                activated: 1,
                power_observed: true,
                inputs_ready: false,
                sender_ready: false,
            },
        );
        write_native_event(
            &mut store,
            native::Event::ServiceSeen {
                pid: Some(4242),
                scan_ms: Some(7),
                scans: 9,
            },
        );
        write_native_event(
            &mut store,
            native::Event::ScanFailed {
                stage: "process label",
                errno: Some(13),
                scans: 3,
            },
        );
        write_native_event(
            &mut store,
            native::Event::SettingsObserved {
                facts: Default::default(),
                sampled_boot_ms: Some(5),
            },
        );
        let debug = tier(&root, "debug");
        assert_eq!(
            debug
                .iter()
                .map(|event| (event.level.clone(), event.message.as_str()))
                .collect::<Vec<_>>(),
            [
                (log::Level::Info, "native controller state changed"),
                (log::Level::Info, "native bootstrap retired"),
                (log::Level::Info, "native OEM CAN service seen"),
                (log::Level::Error, "native OEM service scan failed"),
                (log::Level::Debug, "native OEM settings observed"),
            ]
        );
        assert_eq!(tier(&root, "info").len(), 4);
        assert_eq!(tier(&root, "error").len(), 1);
        // P10 explains the wait without any sample text.
        let controller = &debug[0].fields;
        assert_eq!(
            (
                &controller["epoch"],
                &controller["power"],
                &controller["late"],
                &controller["transport"],
            ),
            (
                &"none".to_string(),
                &"true".to_string(),
                &"false".to_string(),
                &"true".to_string()
            )
        );
        let late = &debug[1].fields;
        assert_eq!(late["reason"], "transport-ready");
        assert_eq!(late["powerObserved"], "true");
        assert_eq!(late["inputsReady"], "false");
        assert_eq!(debug[2].fields["pid"], "4242");
        assert_eq!(debug[3].fields["errno"], "13");
        // The kernel boot clock exists only on Android/Linux; a host names its absence.
        let boot_clock = cfg!(any(target_os = "android", target_os = "linux"));
        assert!(debug.iter().all(|event| {
            event.fields.contains_key("observedBootMs") == boot_clock
                && event.fields.contains_key("observationClockUnavailable") != boot_clock
        }));
        // Nanoseconds exist only where the kernel boot clock has them.
        let nanoseconds = cfg!(any(target_os = "android", target_os = "linux"));
        for (index, event) in debug.iter().enumerate() {
            assert_eq!(
                event.fields.contains_key("bootNs"),
                nanoseconds && index < 3
            );
        }
        // P6 names categories and integers only.
        let settings = &debug[4].fields;
        assert_eq!(settings["multiuser"], "unknown");
        assert_eq!(settings["account"], "unknown");
        assert_eq!(settings["dbBranch"], "none");
        assert_eq!(settings["dbState"], "unknown");
        assert_eq!(settings["userIdSet"], "false");
        assert_eq!(settings["HUM_TBOX_DAILY_REPEAT"], "unknown");
        assert_eq!(settings["sampledBootMs"], "5");
    }
}
