//! Target-independent phases of the signed QNX lifecycle.
use serde::Deserialize;
use std::time::{Duration, Instant};
use voboost_contract_core::{
    ascii_json, digest,
    domain_operation::{verify_qnx_install_pending, QnxInstallAuthority, QnxInstallPending},
    qnx_install::QnxInstallStage,
};

/// Backend connection used by the product lifecycle.
pub trait Transport {
    fn recovery_progress(&mut self, _phase: &'static str) {}
    fn recovery_diagnostic(&mut self, _level: &'static str, _message: &str) {}
    fn protect_bootstrap_staging(&mut self) -> Result<(), String> {
        Err("QNX protected bootstrap staging unavailable".into())
    }
    fn remove_owned_file(&mut self, _path: &str) -> Result<(), String> {
        Err("Typed QNX owned-file retirement unavailable".into())
    }
    fn probe_absent(&mut self, _path: &str) -> Result<bool, String> {
        Err("Typed QNX absence probe unavailable".into())
    }
    fn read(&mut self, path: &str, maximum: usize) -> Result<Vec<u8>, String>;
    fn read_boot_identity(&mut self, path: &str) -> Result<Vec<u8>, String> {
        self.read(path, 65)
    }
    fn upload(&mut self, path: &str, bytes: &[u8], mode: u32) -> Result<(), String>;
    fn rename(&mut self, from: &str, to: &str) -> Result<(), String>;
    fn launch(&mut self, executable: &str, argv: &[&str]) -> Result<(), String>;
    fn dispatch_reboot(&mut self) -> Result<(), String> {
        Err("Typed QNX reboot dispatch unavailable".into())
    }
    fn launch_receipt(&mut self, executable: &str, argv: &[&str]) -> Result<Vec<u8>, String>;
    fn cancelled(&self) -> bool {
        false
    }
}

/// Run the signed helper, then obtain its exact preparation from protected storage.
/// The caller supplies the helper bytes already verified against its product.
pub fn prepare<T: Transport>(
    transport: &mut T,
    transaction: &str,
    helper_bytes: &[u8],
    retained_pairing: bool,
    check_stdout: impl FnOnce(&[u8], &str) -> Result<(), String>,
) -> Result<(String, QnxInstallStage), String> {
    if !digest(transaction) {
        return Err("QNX bootstrap transaction is invalid".into());
    }
    let helper = format!("/var/voboost-bootstrap-{transaction}");
    transport.protect_bootstrap_staging()?;
    transport.upload(&helper, helper_bytes, 0o700)?;
    let launched = transport.launch_receipt(&helper, &[&helper, "prepare-stage", transaction]);
    let output = launched.as_deref().unwrap_or_default();
    if !retained_pairing {
        check_stdout(output, transaction)?;
    }
    let report = poll(
        transport,
        &format!("/var/voboost-stage-{transaction}/prepare.json"),
    )
    .map_err(|observation| launch_observation_error(launched.as_ref().err(), observation))?;
    let stage = verify_preparation(output, &report, transaction, retained_pairing)?;
    Ok((helper, stage))
}

pub fn verify_preparation(
    stdout: &[u8],
    report: &[u8],
    transaction: &str,
    retained_pairing: bool,
) -> Result<QnxInstallStage, String> {
    let stage = QnxInstallStage::parse_mode(report, transaction, retained_pairing)?;
    if !stdout.is_empty() && stdout != report {
        return Err("QNX prepare-stage stdout differs from durable observation".into());
    }
    Ok(stage)
}

// Never overwrite a committed native pairing during forward recovery.
pub fn publish_original_bootfile<T: Transport>(
    transport: &mut T,
    stage: &QnxInstallStage,
    bytes: &[u8],
    retained: bool,
) -> Result<(), String> {
    if stage.existing_bootfile {
        if !retained {
            return Err("existing native authority requires retained pairing".into());
        }
        let mut observed = transport.read(&stage.bootfile, bytes.len())?;
        let equal = observed == bytes;
        observed.fill(0);
        if !equal {
            return Err("retained QNX bootfile authority differs".into());
        }
        Ok(())
    } else {
        transport.upload(&stage.bootfile, bytes, 0o600)
    }
}

/// The verified pending receipt is kept before temporary QNX files are retired.
pub struct AppliedInstall {
    pub signed_receipt: Vec<u8>,
    pub pending: QnxInstallPending,
}

pub fn apply<T: Transport>(
    transport: &mut T,
    stage: &QnxInstallStage,
    authority: &QnxInstallAuthority<'_>,
    boot_config: &[u8],
    retained_pairing: bool,
    mut read_credential: impl FnMut(&str) -> Result<Vec<u8>, String>,
) -> Result<AppliedInstall, String> {
    if stage.transaction_id != authority.transaction_id || !digest(authority.challenge) {
        return Err("QNX prepared transaction differs from install authority".into());
    }
    let helper = format!("/var/voboost-bootstrap-{}", authority.transaction_id);
    publish_original_bootfile(transport, stage, boot_config, retained_pairing)?;
    for name in [
        "qnx-signing.seed",
        "server.crt",
        "server.key",
        "client-ca.crt",
    ] {
        let mut bytes = read_credential(name)?;
        let result = transport.upload(
            &format!("{}/{name}", stage.provision_directory),
            &bytes,
            0o600,
        );
        bytes.fill(0);
        result?;
    }
    let integration = stage.integration(authority.challenge.to_owned());
    let bytes = ascii_json(&integration)?;
    transport.upload(&stage.integration_file, &bytes, 0o600)?;
    let launched = transport.launch(&helper, &[&helper, "install", &stage.integration_file]);
    let signed_receipt = poll(transport, &stage.receipt_file)
        .map_err(|observation| launch_observation_error(launched.as_ref().err(), observation))?;
    verify_install_receipt(signed_receipt, authority)
}

fn launch_observation_error(launch: Option<&String>, observation: String) -> String {
    match launch {
        Some(launch) => format!("QNX launch acknowledgement unavailable: {launch}; {observation}"),
        None => observation,
    }
}

pub fn verify_install_receipt(
    signed_receipt: Vec<u8>,
    authority: &QnxInstallAuthority<'_>,
) -> Result<AppliedInstall, String> {
    let pending = verify_qnx_install_pending(&signed_receipt, authority)?;
    Ok(AppliedInstall {
        signed_receipt,
        pending,
    })
}

/// Only typed absence permits a new launch. An unreadable or mismatched receipt
/// is an unresolved operation, including after a successful earlier install.
pub fn observe_install_receipt<T: Transport>(
    transport: &mut T,
    path: &str,
    authority: &QnxInstallAuthority<'_>,
) -> Result<Option<AppliedInstall>, String> {
    if transport.probe_absent(path)? {
        return Ok(None);
    }
    verify_install_receipt(transport.read(path, 16384)?, authority).map(Some)
}

fn poll<T: Transport>(transport: &mut T, path: &str) -> Result<Vec<u8>, String> {
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        if transport.cancelled() {
            return Err("QNX bootstrap cancelled".into());
        }
        match transport.read(path, 16384) {
            Ok(bytes) => return Ok(bytes),
            Err(error) => {
                if Instant::now() >= until {
                    return Err(format!(
                        "QNX bootstrap observation not available before deadline: {error}"
                    ));
                }
            }
        }
        // Every retry follows an actual read; no PID or elapsed delay proves success.
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn boot_token(bytes: &[u8]) -> Option<&str> {
    let token = std::str::from_utf8(bytes).ok()?.strip_suffix('\n')?;
    digest(token).then_some(token)
}

fn installed_service_boot<T: Transport>(
    transport: &mut T,
    pair_id: &str,
) -> Result<Option<String>, String> {
    installed_service(transport, pair_id, None)
}

/// Corroborate signed resident evidence against the current protected service
/// record, its start arguments and the paired RAM boot token.
pub fn confirm_installed_service<T: Transport>(
    transport: &mut T,
    pair_id: &str,
    boot: &str,
    daemon_epoch: &str,
) -> Result<bool, String> {
    if !digest(pair_id) || !digest(boot) || !digest(daemon_epoch) {
        return Err("QNX update service observation authority invalid".into());
    }
    Ok(installed_service(transport, pair_id, Some(daemon_epoch))?.as_deref() == Some(boot))
}

fn installed_service<T: Transport>(
    transport: &mut T,
    pair_id: &str,
    daemon_epoch: Option<&str>,
) -> Result<Option<String>, String> {
    let pair_boot = transport.read_boot_identity(&format!("/dev/shmem/voboost-boot-{pair_id}"))?;
    let pair_boot = boot_token(&pair_boot).ok_or("QNX paired boot identity invalid")?;
    let delivery = transport.read("/var/voboost/supervisor.delivery", 2048)?;
    let mut delivery = std::str::from_utf8(&delivery)
        .map_err(|_| "QNX startup delivery is invalid")?
        .lines();
    if delivery.next() != Some("VBCSUP1") || delivery.next() != Some(pair_boot) {
        return Ok(None);
    }
    let service: serde_json::Value =
        serde_json::from_slice(&transport.read("/var/voboost/service.json", 2048)?)
            .map_err(|_| "QNX service record is invalid")?;
    let Some(pid) = service["pid"].as_u64().filter(|pid| *pid > 0) else {
        return Ok(None);
    };
    if service["schemaVersion"] != 1
        || service["running"] != true
        || service["bootId"].as_str() != Some(pair_boot)
        || daemon_epoch.is_some_and(|epoch| service["daemonEpoch"].as_str() != Some(epoch))
    {
        return Ok(None);
    }
    let pid = pid.to_string();
    let processes = transport.launch_receipt("/bin/pidin", &["/bin/pidin", "-p", &pid, "ar"])?;
    let running = String::from_utf8_lossy(&processes).lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some(pid.as_str())
            && words.next() == Some("/var/voboost/bin/voboost-cluster-daemon")
            && words.next() == Some("daemon")
            && words.next() == Some("/var/voboost/boot.json")
    });
    if running && daemon_epoch.is_some() {
        let current: serde_json::Value =
            serde_json::from_slice(&transport.read("/var/voboost/service.json", 2048)?)
                .map_err(|_| "QNX service record changed during observation")?;
        if ["pid", "schemaVersion", "running", "bootId", "daemonEpoch"]
            .iter()
            .any(|field| current[*field] != service[*field])
        {
            return Ok(None);
        }
    }
    Ok(running.then(|| pair_boot.to_owned()))
}

pub fn activate_after_install<T: Transport>(
    transport: &mut T,
    pair_id: &str,
) -> Result<String, String> {
    activate_after_install_with(transport, pair_id, |current| Ok(current.to_owned()))
}

/// The device owner remembers the first boot before dispatch. If the boot has
/// changed but the daemon has not started yet, only continue observing.
pub fn activate_after_install_with<T: Transport>(
    transport: &mut T,
    pair_id: &str,
    activation_base: impl FnOnce(&str) -> Result<String, String>,
) -> Result<String, String> {
    const SUPERVISOR_BOOT: &str = "/dev/shmem/voboost-supervisor-boot";
    if !digest(pair_id) {
        return Err("QNX activation pairing invalid".into());
    }
    if let Ok(Some(boot)) = installed_service_boot(transport, pair_id) {
        return Ok(boot);
    }
    let current = transport.read_boot_identity(SUPERVISOR_BOOT)?;
    let current = boot_token(&current).ok_or("QNX activation initial boot identity invalid")?;
    let prior = activation_base(current)?;
    if !digest(&prior) {
        return Err("QNX activation retained boot identity invalid".into());
    }
    if transport.cancelled() {
        return Err("QNX activation cancelled; installation retained".into());
    }
    if current == prior {
        transport.recovery_progress("restarting QNX to activate the installed service");
        // A reboot can disconnect its own launcher. Only fresh boot evidence
        // authorizes success; do not send another reboot on a missing reply.
        let _ = transport.dispatch_reboot();
    }
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut new_boot = current != prior;
    while !transport.cancelled() && Instant::now() < deadline {
        if let Ok(current) = transport.read_boot_identity(SUPERVISOR_BOOT) {
            new_boot = boot_token(&current).is_some_and(|identity| identity != prior);
            if new_boot {
                if let Ok(Some(boot)) = installed_service_boot(transport, pair_id) {
                    return Ok(boot);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(if new_boot {
        "QNX rebooted, but the installed service did not become ready; installation retained"
    } else {
        "QNX did not confirm a fresh boot for activation; installation retained"
    }
    .into())
}

pub fn retire_bootstrap_helper<T: Transport>(
    transport: &mut T,
    helper: &str,
    bytes: &[u8],
) -> Result<(), String> {
    let failure = |step| format!("QNX bootstrap helper {step}: {helper}");
    if transport
        .read(helper, bytes.len())
        .map_err(|error| format!("{}: {error}", failure("identity unreadable")))?
        != bytes
    {
        return Err(failure("identity changed"));
    }
    // Removal may finish after its launcher disconnects. Only a fresh
    // protected absence observation can resolve a missing acknowledgement.
    let removal = transport.remove_owned_file(helper);
    if !transport
        .probe_absent(helper)
        .map_err(|error| format!("{}: {error}", failure("absence unreadable")))?
    {
        return Err(failure(if removal.is_ok() {
            "absence unproved"
        } else {
            "retirement unacknowledged"
        }));
    }
    Ok(())
}

/// The native journal makes this exact transaction retryable after a lost ACK.
/// Never infer retirement from transport EOF or a generic missing-file error.
pub fn finish_install<T: Transport>(
    transport: &mut T,
    helper: &str,
    transaction: &str,
) -> Result<(), String> {
    for _ in 0..3 {
        if let Ok(bytes) =
            transport.launch_receipt(helper, &[helper, "finish-install", transaction])
        {
            if verify_removed_stage(&bytes, transaction).is_ok() {
                return Ok(());
            }
        }
    }
    Err("Cluster installed successfully but bootstrap stage retirement was not acknowledged; pairing retained".into())
}

pub fn verify_removed_stage(bytes: &[u8], transaction: &str) -> Result<(), String> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Removed {
        schema_version: u32,
        transaction_id: String,
        stage_absent: bool,
    }
    let removed: Removed = serde_json::from_slice(bytes)
        .map_err(|_| "Cluster finalization stage cleanup acknowledgement unavailable")?;
    if removed.schema_version != 1 || removed.transaction_id != transaction || !removed.stage_absent
    {
        return Err("Cluster finalization stage was not removed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct ActivationTransport {
        boot: String,
        checks: Cell<usize>,
        reboots: usize,
    }

    impl Transport for ActivationTransport {
        fn read(&mut self, _path: &str, _maximum: usize) -> Result<Vec<u8>, String> {
            Err("paired service is not ready".into())
        }
        fn read_boot_identity(&mut self, path: &str) -> Result<Vec<u8>, String> {
            if path == "/dev/shmem/voboost-supervisor-boot" {
                return Ok(format!("{}\n", self.boot).into_bytes());
            }
            Err("paired service is not ready".into())
        }
        fn dispatch_reboot(&mut self) -> Result<(), String> {
            self.reboots += 1;
            Err("lost reboot acknowledgement".into())
        }
        fn launch(&mut self, _executable: &str, _argv: &[&str]) -> Result<(), String> {
            panic!("activation must not launch an installer")
        }
        fn launch_receipt(&mut self, _executable: &str, _argv: &[&str]) -> Result<Vec<u8>, String> {
            panic!("no PID has been reported")
        }
        fn upload(&mut self, _path: &str, _bytes: &[u8], _mode: u32) -> Result<(), String> {
            panic!("activation must not upload files")
        }
        fn rename(&mut self, _from: &str, _to: &str) -> Result<(), String> {
            panic!("activation must not rename files")
        }
        fn cancelled(&self) -> bool {
            let seen = self.checks.get();
            self.checks.set(seen + 1);
            seen > 0
        }
    }

    #[test]
    fn helper_retirement_reports_why_protected_read_failed() {
        let mut transport = ActivationTransport {
            boot: "1".repeat(64),
            checks: Cell::new(0),
            reboots: 0,
        };
        let error =
            retire_bootstrap_helper(&mut transport, "/var/voboost-stock-example", b"helper")
                .unwrap_err();
        assert!(error.contains("identity unreadable"));
        assert!(error.contains("paired service is not ready"));
    }

    #[test]
    fn pending_service_after_a_new_boot_does_not_trigger_another_reboot() {
        let initial = "1".repeat(64);
        let next = "2".repeat(64);
        for (current, reboots) in [(&initial, 1), (&next, 0)] {
            let mut transport = ActivationTransport {
                boot: current.clone(),
                checks: Cell::new(0),
                reboots: 0,
            };
            let result = activate_after_install_with(&mut transport, &"3".repeat(64), |boot| {
                assert_eq!(boot, current);
                Ok(initial.clone())
            });
            assert!(result.is_err());
            assert_eq!(transport.reboots, reboots);
        }
    }

    #[test]
    fn update_service_observation_requires_live_matching_daemon_incarnation() {
        struct Observed {
            boot: String,
            epoch: String,
            live: bool,
            changed: bool,
        }
        impl Transport for Observed {
            fn read(&mut self, path: &str, _maximum: usize) -> Result<Vec<u8>, String> {
                match path {
                    "/var/voboost/supervisor.delivery" => {
                        Ok(format!("VBCSUP1\n{}\n", self.boot).into_bytes())
                    }
                    "/var/voboost/service.json" => Ok(serde_json::to_vec(&serde_json::json!({
                        "schemaVersion": 1, "pid": 42, "running": true,
                        "bootId": self.boot, "daemonEpoch": self.epoch,
                    }))
                    .unwrap()),
                    _ => panic!("unexpected file {path}"),
                }
            }
            fn read_boot_identity(&mut self, _: &str) -> Result<Vec<u8>, String> {
                Ok(format!("{}\n", self.boot).into_bytes())
            }
            fn launch_receipt(
                &mut self,
                executable: &str,
                argv: &[&str],
            ) -> Result<Vec<u8>, String> {
                assert_eq!(executable, "/bin/pidin");
                assert_eq!(argv, ["/bin/pidin", "-p", "42", "ar"]);
                if self.changed {
                    self.epoch = "4".repeat(64);
                }
                Ok(if self.live {
                    b"42 /var/voboost/bin/voboost-cluster-daemon daemon /var/voboost/boot.json\n"
                        .to_vec()
                } else {
                    Vec::new()
                })
            }
            fn upload(&mut self, _: &str, _: &[u8], _: u32) -> Result<(), String> {
                panic!("observation only")
            }
            fn rename(&mut self, _: &str, _: &str) -> Result<(), String> {
                panic!("observation only")
            }
            fn launch(&mut self, _: &str, _: &[&str]) -> Result<(), String> {
                panic!("observation only")
            }
        }

        let boot = "1".repeat(64);
        let epoch = "2".repeat(64);
        let pair = "3".repeat(64);
        for (live, changed, accepted) in [
            (true, false, true),
            (false, false, false),
            (true, true, false),
        ] {
            let mut transport = Observed {
                boot: boot.clone(),
                epoch: epoch.clone(),
                live,
                changed,
            };
            assert_eq!(
                confirm_installed_service(&mut transport, &pair, &boot, &epoch).unwrap(),
                accepted
            );
        }
    }
}
